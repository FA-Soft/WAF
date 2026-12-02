using System.Diagnostics.Metrics;
using BenchmarkDotNet.Attributes;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Benchmarks;

/// <summary>
/// Cost of counting one request for Prometheus / OpenTelemetry (step 75): classification plus the counters and the
/// histogram of <see cref="WafMeters"/>, with a listener collecting them as an exporter would.
/// Run: <c>dotnet run -c Release --project tests/Waf.Benchmarks -- --filter *WafMeters* --inProcess</c>
/// </summary>
[MemoryDiagnoser]
public class WafMetersBenchmarks : IDisposable
{
    private readonly WafMeters _meters = new();
    private readonly MeterListener _listener = new();
    private long _sum;

    private readonly RequestLogEntry _forwarded = new(
        DateTimeOffset.UtcNow, "203.0.113.7", "GET", "www.example.com", "/shop", "website",
        RequestAction.Forwarded, null, null, null, "http://10.0.0.5:8080/", 200, 2.5, BackendMs: 1.8);

    private readonly RequestLogEntry _blocked = new(
        DateTimeOffset.UtcNow, "203.0.113.7", "GET", "www.example.com", "/search", "website",
        RequestAction.Blocked, WafEventKind.RuleBlocked, "block-admin", null, null, 403, 0.4);

    public WafMetersBenchmarks()
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == WafMeters.MeterName)
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>((_, value, _, _) => _sum += value);
        _listener.SetMeasurementEventCallback<double>((_, value, _, _) => _sum += (long)value);
        _listener.Start();
    }

    /// <summary>A forwarded request: the request counter and the backend histogram.</summary>
    [Benchmark(Baseline = true)]
    public long Forwarded() => Count(_forwarded);

    /// <summary>A request refused by a rule: the request counter and the block counter.</summary>
    [Benchmark]
    public long Blocked() => Count(_blocked);

    private long Count(RequestLogEntry entry)
    {
        var (kind, name) = TrafficClassifier.Classify(entry, failed: false);
        _meters.Record(entry, kind, name);
        return _sum;
    }

    public void Dispose()
    {
        _listener.Dispose();
        _meters.Dispose();
        GC.SuppressFinalize(this);
    }
}
