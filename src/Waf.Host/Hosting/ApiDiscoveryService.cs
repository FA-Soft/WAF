using System.Collections.Concurrent;
using System.Threading.Channels;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Discovery;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>API discovery settings, bound from <c>Gateway:Discovery</c> (host settings; which routes learn is in the configuration).</summary>
public sealed class DiscoveryOptions
{
    public const string SectionName = "Gateway:Discovery";

    /// <summary>Learn the endpoints of routes that have API discovery on. On by default (each route is off by default).</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>The database file. Empty: <c>discovery.db</c> in the data folder; a relative path is relative to the data folder.</summary>
    public string? DatabasePath { get; set; }

    /// <summary>Days an endpoint that is not called any more stays in the inventory.</summary>
    public int RetentionDays { get; set; } = 90;

    /// <summary>The most endpoints learned per route; beyond it requests to new endpoints are counted, not learned.</summary>
    public int MaxEndpointsPerRoute { get; set; } = 5_000;

    /// <summary>Seconds between writes to the database.</summary>
    public int FlushIntervalSeconds { get; set; } = 10;

    /// <summary>The most requests waiting to be learned; beyond it they are dropped (and counted).</summary>
    public int MaxPending { get; set; } = 10_000;

    /// <summary>Body samples (for the shapes) per route and second.</summary>
    public int ShapeSamplesPerSecond { get; set; } = 10;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (RetentionDays is < 1 or > 3650)
        {
            errors.Add($"{SectionName}:RetentionDays must be between 1 and 3650 (is {RetentionDays}).");
        }

        if (MaxEndpointsPerRoute is < 10 or > 100_000)
        {
            errors.Add($"{SectionName}:MaxEndpointsPerRoute must be between 10 and 100000 (is {MaxEndpointsPerRoute}).");
        }

        if (FlushIntervalSeconds is < 1 or > 300)
        {
            errors.Add($"{SectionName}:FlushIntervalSeconds must be between 1 and 300 (is {FlushIntervalSeconds}).");
        }

        if (MaxPending is < 100 or > 1_000_000)
        {
            errors.Add($"{SectionName}:MaxPending must be between 100 and 1000000 (is {MaxPending}).");
        }

        if (ShapeSamplesPerSecond is < 0 or > 1_000)
        {
            errors.Add($"{SectionName}:ShapeSamplesPerSecond must be between 0 and 1000 (is {ShapeSamplesPerSecond}).");
        }

        if (DatabasePath is { } path && path.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
        {
            errors.Add($"{SectionName}:DatabasePath is not a valid path.");
        }

        return errors;
    }
}

/// <summary>
/// Learns the API endpoints of the routes with API discovery (step 82). The request path only queues an observation
/// (<see cref="Observe"/>: a channel write that never waits); this service adds them to the in-memory
/// <see cref="EndpointInventory"/>, writes what changed to <c>discovery.db</c> every few seconds, removes endpoints past
/// the retention period every hour, and raises the alerts of routes marked stable.
/// </summary>
internal sealed partial class ApiDiscoveryService : BackgroundService, IApiDiscovery, IApiInventory
{
    /// <summary>The most body bytes waiting in the queue; beyond it no new samples are taken.</summary>
    private const long MaxPendingBodyBytes = 16 * 1024 * 1024;

    private static readonly TimeSpan PruneInterval = TimeSpan.FromHours(1);

    private readonly DiscoveryStore _store;
    private readonly DiscoveryOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<ApiDiscoveryService> _logger;
    private readonly AlertService? _alerts;
    private readonly EndpointInventory _inventory;
    private readonly Channel<ApiObservation> _queue;
    private readonly ConcurrentDictionary<string, (long Second, int Count)> _samples = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly TaskCompletionSource _loaded = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private long _queued;
    private long _learned;
    private long _dropped;
    private long _pendingBytes;
    private DateTimeOffset _lastPrune;

    public ApiDiscoveryService(DiscoveryStore store, DiscoveryOptions options, TimeProvider time, ILogger<ApiDiscoveryService> logger, AlertService? alerts = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _store = store;
        _options = options;
        _time = time;
        _logger = logger;
        _alerts = alerts;
        _inventory = new EndpointInventory(options.MaxEndpointsPerRoute, options.RetentionDays);
        _queue = Channel.CreateBounded<ApiObservation>(new BoundedChannelOptions(options.MaxPending)
        {
            FullMode = BoundedChannelFullMode.Wait, // TryWrite fails when full: the request is dropped, never delayed
            SingleReader = true,
        });
    }

    public bool Enabled => true;

    public int RetentionDays => _options.RetentionDays;

    public int MaxEndpointsPerRoute => _options.MaxEndpointsPerRoute;

    public long Dropped => Interlocked.Read(ref _dropped);

    public void Observe(ApiObservation observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        var bytes = (observation.RequestJson?.Length ?? 0) + (observation.ResponseJson?.Length ?? 0);
        if (_queue.Writer.TryWrite(observation))
        {
            Interlocked.Increment(ref _queued);
            Interlocked.Add(ref _pendingBytes, bytes);
        }
        else
        {
            Interlocked.Increment(ref _dropped);
        }
    }

    public bool TakeShapeSample(string route)
    {
        ArgumentNullException.ThrowIfNull(route);
        if (_options.ShapeSamplesPerSecond == 0 || Interlocked.Read(ref _pendingBytes) > MaxPendingBodyBytes)
        {
            return false;
        }

        var second = _time.GetUtcNow().ToUnixTimeSeconds();
        var taken = false;
        _samples.AddOrUpdate(route, _ => { taken = true; return (second, 1); }, (_, current) =>
        {
            if (current.Second != second)
            {
                taken = true;
                return (second, 1);
            }

            taken = current.Count < _options.ShapeSamplesPerSecond;
            return taken ? (second, current.Count + 1) : current;
        });
        return taken;
    }

    public IReadOnlyList<RouteInventory> Routes() => _inventory.Routes();

    public IReadOnlyList<EndpointData> Endpoints(string route) => _inventory.Endpoints(route);

    public EndpointData? Endpoint(string route, string method, string pathTemplate) => _inventory.Endpoint(route, method, pathTemplate);

    public bool MarkReviewed(string route, string method, string pathTemplate) => _inventory.MarkReviewed(route, method, pathTemplate);

    public void Forget(string route) => _inventory.Forget(route);

    public async Task FlushAsync(CancellationToken cancellationToken)
    {
        await _loaded.Task.WaitAsync(TimeSpan.FromSeconds(10), _time, cancellationToken).ConfigureAwait(false);
        var deadline = _time.GetUtcNow().AddSeconds(10);
        while (Interlocked.Read(ref _learned) < Interlocked.Read(ref _queued) && _time.GetUtcNow() < deadline)
        {
            await Task.Delay(20, cancellationToken).ConfigureAwait(false);
        }

        await WriteAsync(cancellationToken).ConfigureAwait(false);
    }

    public override void Dispose()
    {
        _writeLock.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await _store.InitializeAsync(stoppingToken).ConfigureAwait(false);
            foreach (var (route, data) in await _store.LoadAsync(stoppingToken).ConfigureAwait(false))
            {
                _inventory.Load(route, data);
            }
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            LogLoadFailed(_logger, ex, _store.DatabasePath);
        }
        finally
        {
            _loaded.TrySetResult();
        }

        _lastPrune = _time.GetUtcNow();
        var writer = WriteLoopAsync(stoppingToken);
        try
        {
            await foreach (var observation in _queue.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
            {
                Learn(observation);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down: what was queued is learned and written below.
        }

        while (_queue.Reader.TryRead(out var rest))
        {
            Learn(rest);
        }

        await writer.ConfigureAwait(false);
        await WriteAsync(CancellationToken.None).ConfigureAwait(false);
    }

    private void Learn(ApiObservation observation)
    {
        try
        {
            foreach (var found in _inventory.Add(observation))
            {
                Raise(found);
            }
        }
#pragma warning disable CA1031 // A request that cannot be learned is skipped; learning never stops for one.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogLearnFailed(_logger, ex, observation.Route);
        }
        finally
        {
            Interlocked.Add(ref _pendingBytes, -((observation.RequestJson?.Length ?? 0) + (observation.ResponseJson?.Length ?? 0)));
            Interlocked.Increment(ref _learned);
        }
    }

    private async Task WriteLoopAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(_options.FlushIntervalSeconds), _time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                if (_time.GetUtcNow() - _lastPrune >= PruneInterval)
                {
                    _lastPrune = _time.GetUtcNow();
                    if (_inventory.Prune(_lastPrune) is > 0 and var removed)
                    {
                        LogPruned(_logger, removed, _options.RetentionDays);
                    }
                }

                await WriteAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    private async Task WriteAsync(CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (changed, removed) = _inventory.TakeChanges();
            await _store.WriteAsync(changed, removed, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException)
        {
            LogWriteFailed(_logger, ex, _store.DatabasePath); // the inventory stays in memory; the next change writes it
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private void Raise(DiscoveryEvent found)
    {
        var facts = new List<KeyValuePair<string, string>>
        {
            new("Route", found.Route), new("Endpoint", $"{found.Method} {found.Template}"),
        };
        var alert = found.Kind == DiscoveryEventKind.NewEndpoint
            ? new Alert(AlertKinds.ApiDiscovery, "discovery.new-endpoint", AlertSeverity.Warning, $"New API endpoint on route {found.Route}",
                $"{found.Method} {found.Template} was called for the first time on route '{found.Route}', whose API is marked stable. Check on the API inventory page whether it should exist (a shadow API), then mark it as reviewed or block it.",
                found.Time, facts)
            : new Alert(AlertKinds.ApiDiscovery, "discovery.unexpected-anonymous", AlertSeverity.Warning, $"Call without credentials answered on route {found.Route}",
                $"{found.Method} {found.Template} answered a call without credentials (an Authorization header or a session cookie), although every earlier call had them. Check whether the endpoint checks access.",
                found.Time, facts);
        LogEvent(_logger, alert.Title, found.Method, found.Template);
        _alerts?.Raise(alert);
    }

    [LoggerMessage(EventId = 510, Level = LogLevel.Warning, Message = "API discovery: {Title}: {Method} {Template}.")]
    private static partial void LogEvent(ILogger logger, string title, string method, string template);

    [LoggerMessage(EventId = 511, Level = LogLevel.Error, Message = "API discovery: {Path} could not be read; the inventory is learned again from new traffic.")]
    private static partial void LogLoadFailed(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 512, Level = LogLevel.Error, Message = "API discovery: writing {Path} failed; it is tried again at the next change.")]
    private static partial void LogWriteFailed(ILogger logger, Exception exception, string path);

    [LoggerMessage(EventId = 513, Level = LogLevel.Information, Message = "API discovery: removed {Count} endpoints not called for {Days} days.")]
    private static partial void LogPruned(ILogger logger, int count, int days);

    [LoggerMessage(EventId = 514, Level = LogLevel.Warning, Message = "API discovery: a request of route {Route} could not be learned.")]
    private static partial void LogLearnFailed(ILogger logger, Exception exception, string route);
}
