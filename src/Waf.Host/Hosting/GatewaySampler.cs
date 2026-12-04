using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Samples the gateway's own metrics (<see cref="GatewayMetrics"/>) every <see cref="GatewaySample.IntervalSeconds"/>
/// seconds with a <see cref="MeterListener"/> in the process, for the built-in dashboards of the Performance page:
/// the newest values in memory, and per minute in metrics.db when the traffic history is on. A minute is kept in memory
/// and written once, when it is over (few writes, for SD cards).
/// </summary>
/// <remarks>
/// A gauge (or up-down counter) is sampled as its value; an observable counter as its increase since the sample
/// before; a counter that is added to (<c>waf.configuration.failures</c>) as what was added since. Labels other than
/// the instrument's series labels are added up.
/// </remarks>
internal sealed partial class GatewaySampler : BackgroundService, IGatewayVitals
{
    /// <summary>The .NET runtime's meter (one per process).</summary>
    public const string RuntimeMeter = "System.Runtime";

    private readonly SqliteMetricsStore? _store;
    private readonly TimeProvider _time;
    private readonly ILogger<GatewaySampler> _logger;
    private readonly Meter _own;
    private readonly MeterListener _listener = new();
    private readonly Lock _gate = new();

    // Filled by the listener's callbacks: observed values of this round and what counters added since the last round.
    private readonly Dictionary<(string Metric, string Series), double> _observed = [];
    private readonly ConcurrentDictionary<(string Metric, string Series), double> _added = new();
    private readonly ConcurrentDictionary<string, SampleKind> _kinds = new(StringComparer.Ordinal);

    private readonly Dictionary<(string Metric, string Series), double> _previous = [];
    private readonly Dictionary<(long Minute, string Metric, string Series), GatewaySample> _pending = [];
    private volatile Dictionary<string, Dictionary<string, double>> _latest = new(StringComparer.Ordinal);
    private DateTimeOffset? _previousAt;
    private bool _initialized;

    /// <param name="own">This gateway's meter (several gateways in one process, as in the tests, each have their own).</param>
    public GatewaySampler(Meter own, SqliteMetricsStore? store, TimeProvider time, ILogger<GatewaySampler> logger)
    {
        _own = own;
        _store = store;
        _time = time;
        _logger = logger;
        Started = time.GetUtcNow();

        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if ((instrument.Meter == _own || instrument.Meter.Name == RuntimeMeter) && GatewayMetrics.All.ContainsKey(instrument.Name))
            {
                _kinds[instrument.Name] = KindOf(instrument);
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>((i, v, tags, _) => Measured(i, v, tags));
        _listener.SetMeasurementEventCallback<int>((i, v, tags, _) => Measured(i, v, tags));
        _listener.SetMeasurementEventCallback<double>((i, v, tags, _) => Measured(i, v, tags));
        _listener.Start();
    }

    private enum SampleKind
    {
        Gauge,
        Cumulative,
        Added,
    }

    public DateTimeOffset Started { get; }

    public IReadOnlyDictionary<string, double> Latest(string metric) =>
        _latest.TryGetValue(metric, out var series) ? series : new Dictionary<string, double>();

    /// <summary>Takes one sample of every instrument at <paramref name="now"/>, and writes the minutes that are over.</summary>
    public async Task SampleAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            _observed.Clear();
            _listener.RecordObservableInstruments();
            var seconds = _previousAt is { } before ? Math.Max(1, (now - before).TotalSeconds) : GatewaySample.IntervalSeconds;
            var latest = new Dictionary<string, Dictionary<string, double>>(StringComparer.Ordinal);
            var minute = MetricsBuckets.Start(MetricsTier.Minute, now.ToUnixTimeSeconds());

            void Add(string metric, string series, double value, double shown)
            {
                var key = (minute, metric, series);
                _pending[key] = _pending.TryGetValue(key, out var seen)
                    ? seen with { Sum = seen.Sum + value, Count = seen.Count + 1, Min = Math.Min(seen.Min, value), Max = Math.Max(seen.Max, value) }
                    : new GatewaySample(minute, metric, series, value, 1, value, value);
                if (!latest.TryGetValue(metric, out var values))
                {
                    latest[metric] = values = new Dictionary<string, double>(StringComparer.Ordinal);
                }

                values[series] = shown;
            }

            foreach (var ((metric, series), value) in _observed)
            {
                if (_kinds.GetValueOrDefault(metric) != SampleKind.Cumulative)
                {
                    Add(metric, series, value, value);
                    continue;
                }

                // A counter's increase; the first sample only sets the start (and a counter that went down started again).
                if (_previous.TryGetValue((metric, series), out var previous))
                {
                    var increase = value >= previous ? value - previous : value;
                    Add(metric, series, increase, increase / seconds);
                }

                _previous[(metric, series)] = value;
            }

            foreach (var key in _added.Keys)
            {
                if (_added.TryRemove(key, out var added))
                {
                    Add(key.Metric, key.Series, added, added / seconds);
                }
            }

            // Counters that are added to: a round without additions is a sample of 0.
            foreach (var (metric, kind) in _kinds)
            {
                if (kind == SampleKind.Added && !latest.ContainsKey(metric))
                {
                    Add(metric, "", 0, 0);
                }
            }

            _latest = latest;
            _previousAt = now;
        }

        await WriteAsync(MetricsBuckets.Start(MetricsTier.Minute, now.ToUnixTimeSeconds()), cancellationToken).ConfigureAwait(false);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);

        // The running minute too: a restart in the same minute adds to it.
        await WriteAsync(long.MaxValue, cancellationToken).ConfigureAwait(false);
    }

    public override void Dispose()
    {
        _listener.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(GatewaySample.IntervalSeconds), _time);
        try
        {
            do
            {
                await SampleAsync(_time.GetUtcNow(), stoppingToken).ConfigureAwait(false);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    private static SampleKind KindOf(Instrument instrument)
    {
        var type = instrument.GetType();
        var generic = type.IsGenericType ? type.GetGenericTypeDefinition() : type;
        return generic == typeof(ObservableCounter<>) ? SampleKind.Cumulative
            : generic == typeof(Counter<>) ? SampleKind.Added
            : SampleKind.Gauge;
    }

    private void Measured<T>(Instrument instrument, T value, ReadOnlySpan<KeyValuePair<string, object?>> tags)
        where T : struct
    {
        if (!GatewayMetrics.All.TryGetValue(instrument.Name, out var labels))
        {
            return;
        }

        var series = SeriesOf(labels, tags);
        var number = Convert.ToDouble(value, System.Globalization.CultureInfo.InvariantCulture);
        if (_kinds.GetValueOrDefault(instrument.Name) == SampleKind.Added)
        {
            _added.AddOrUpdate((instrument.Name, series), number, (_, sum) => sum + number);
            return;
        }

        // Observable instruments report while SampleAsync holds the lock, on its thread.
        var key = (instrument.Name, series);
        _observed[key] = _observed.GetValueOrDefault(key) + number;
    }

    private static string SeriesOf(string[] labels, ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        if (labels.Length == 0)
        {
            return "";
        }

        var parts = new string[labels.Length];
        foreach (var tag in tags)
        {
            var index = Array.IndexOf(labels, tag.Key);
            if (index >= 0)
            {
                parts[index] = tag.Value?.ToString() ?? "";
            }
        }

        return string.Join('/', parts.Select(p => p ?? ""));
    }

    /// <summary>Writes the minutes before <paramref name="before"/> to metrics.db (dropped when that fails: they are only samples).</summary>
    private async Task WriteAsync(long before, CancellationToken cancellationToken)
    {
        List<GatewaySample> done;
        lock (_gate)
        {
            done = [.. _pending.Where(p => p.Key.Minute < before).Select(p => p.Value)];
            foreach (var sample in done)
            {
                _pending.Remove((sample.BucketStart, sample.Metric, sample.Series));
            }
        }

        if (_store is null || done.Count == 0)
        {
            return;
        }

        try
        {
            if (!_initialized)
            {
                await _store.InitializeAsync(cancellationToken).ConfigureAwait(false);
                _initialized = true;
            }

            await _store.WriteSamplesAsync(done, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            LogWriteFailed(_logger, ex);
        }
    }

    [LoggerMessage(EventId = 498, Level = LogLevel.Warning, Message = "Gateway health history: writing the samples of a minute to metrics.db failed; they are left out.")]
    private static partial void LogWriteFailed(ILogger logger, Exception exception);
}
