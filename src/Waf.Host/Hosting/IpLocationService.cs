using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Threading.Channels;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>Client location host settings, bound from <c>Gateway:Locations</c> (not part of the configuration versions).</summary>
public sealed class LocationOptions
{
    public const string SectionName = "Gateway:Locations";

    /// <summary>The location service. Another address only for tests or an own proxy.</summary>
    public string BaseUrl { get; set; } = "https://api.ip2location.io/";

    /// <summary>Most lookups per second, so a burst of new addresses does not use the day's budget in a minute.</summary>
    public int LookupsPerSecond { get; set; } = 5;

    /// <summary>Most addresses kept in memory (the most recently seen).</summary>
    public int MaxCached { get; set; } = 100_000;

    /// <summary>Most addresses waiting for a lookup; beyond it new ones wait for their next request.</summary>
    public int QueueLength { get; set; } = 10_000;

    /// <summary>A stored location older than this is looked up again.</summary>
    public int RefreshAfterDays { get; set; } = 30;

    /// <summary>A failed lookup is tried again after this.</summary>
    public int RetryFailedAfterMinutes { get; set; } = 60;

    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (!Uri.TryCreate(BaseUrl, UriKind.Absolute, out var url) || (url.Scheme != Uri.UriSchemeHttps && url.Scheme != Uri.UriSchemeHttp))
        {
            errors.Add($"{SectionName}:BaseUrl must be an http or https address (is '{BaseUrl}').");
        }

        if (LookupsPerSecond is < 1 or > 100)
        {
            errors.Add($"{SectionName}:LookupsPerSecond must be between 1 and 100 (is {LookupsPerSecond}).");
        }

        if (MaxCached is < 1_000 or > 10_000_000)
        {
            errors.Add($"{SectionName}:MaxCached must be between 1000 and 10000000 (is {MaxCached}).");
        }

        if (QueueLength is < 10 or > 1_000_000)
        {
            errors.Add($"{SectionName}:QueueLength must be between 10 and 1000000 (is {QueueLength}).");
        }

        if (RefreshAfterDays is < 1 or > 3650)
        {
            errors.Add($"{SectionName}:RefreshAfterDays must be between 1 and 3650 (is {RefreshAfterDays}).");
        }

        if (RetryFailedAfterMinutes is < 1 or > 10_080)
        {
            errors.Add($"{SectionName}:RetryFailedAfterMinutes must be between 1 and 10080 (is {RetryFailedAfterMinutes}).");
        }

        return errors;
    }
}

/// <summary>
/// The locations of client addresses: each public address the gateway has not seen before (or not for a month) is
/// looked up at ip2location.io in the background, and the answer is stored in <c>locations.db</c> and kept in memory.
/// The request path only reads memory (<see cref="Find"/>) and queues (<see cref="Observe"/>); it never waits.
/// </summary>
/// <remarks>
/// Off until the admin switches it on (client addresses go to a third party). Local and special addresses
/// (<see cref="LocalAddress"/>) are never sent. Lookups keep to a daily budget (kept in <c>locations.db</c>, so a
/// restart does not reset it) and a few per second; when the budget is used or the service reports its limit, they
/// pause until 00:00 UTC. Without a looked-up location the country comes from the offline country file, when one is
/// configured. Locations of addresses not seen for longer than the request log keeps entries are deleted.
/// </remarks>
internal sealed partial class IpLocationService : BackgroundService, IClientLocations, IClientLocationAdmin
{
    private static readonly TimeSpan MaintenanceInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan CleanupInterval = TimeSpan.FromHours(6);

    private readonly LocationStore _store;
    private readonly LocationSettingsStore _settingsStore;
    private readonly AuditLogStore _audit;
    private readonly ConfigurationStore _configurations;
    private readonly LocationOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<IpLocationService> _logger;
    private readonly Func<CountryLookup?> _countries;
    private readonly Ip2LocationClient _client;
    private readonly HttpClient _http;
    private readonly ConcurrentDictionary<string, CachedLocation> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _queued = new(StringComparer.Ordinal);
    private readonly Channel<string> _queue;
    private readonly TimeSpan _refreshAfter;
    private readonly TimeSpan _retryFailedAfter;
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private volatile LocationSettingsInfo _settings = LocationSettingsInfo.Off;
    private volatile string? _apiKey;
    private int _lookupsToday;
    private long _lookupDay = -1;
    private long _pausedUntil; // Unix seconds; 0 when not paused
    private long _lastLookupAt;
    private string? _lastError;
    private DateTimeOffset _lastCleanup = DateTimeOffset.MinValue;

    public IpLocationService(
        LocationStore store,
        LocationSettingsStore settingsStore,
        AuditLogStore audit,
        ConfigurationStore configurations,
        LocationOptions options,
        TimeProvider time,
        ILogger<IpLocationService> logger,
        Func<CountryLookup?>? countries = null,
        HttpMessageHandler? handler = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        _store = store;
        _settingsStore = settingsStore;
        _audit = audit;
        _configurations = configurations;
        _options = options;
        _time = time;
        _logger = logger;
        _countries = countries ?? (() => null);
        _refreshAfter = TimeSpan.FromDays(options.RefreshAfterDays);
        _retryFailedAfter = TimeSpan.FromMinutes(options.RetryFailedAfterMinutes);
        _queue = Channel.CreateBounded<string>(new BoundedChannelOptions(options.QueueLength)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = true,
        });
        _http = new HttpClient(handler ?? new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(15) }, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(5),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("WafGateway");
        _client = new Ip2LocationClient(_http, new Uri(options.BaseUrl));
    }

    /// <summary>Completes when the stored locations are loaded (tests wait for it).</summary>
    public Task Ready => _ready.Task;

    // ---------------------------------------------------------------------------------------------------------------
    // The request path: memory only.
    // ---------------------------------------------------------------------------------------------------------------

    public ClientLocation? Find(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var ip = Normalize(address);
        if (LocalAddress.IsLocal(ip))
        {
            return ClientLocation.Local;
        }

        if (_cache.TryGetValue(ip.ToString(), out var cached) && cached.Location?.CountryCode is not null)
        {
            return cached.Location;
        }

        // Not looked up (yet), or the service did not know it: the country from the offline file, when there is one.
        var country = _countries()?.Find(ip);
        if (country is not null)
        {
            return cached?.Location is { } known ? known with { CountryCode = country } : new ClientLocation(country);
        }

        return cached?.Location;
    }

    public void Observe(IPAddress address)
    {
        try
        {
            var ip = Normalize(address);
            if (LocalAddress.IsLocal(ip))
            {
                return;
            }

            var key = ip.ToString();
            var now = _time.GetUtcNow();
            if (_cache.TryGetValue(key, out var cached))
            {
                cached.Seen(now);
                if (!NeedsLookup(cached.Status, cached.LookedUpAt, now))
                {
                    return;
                }
            }

            if (!_settings.Enabled || IsPaused(now))
            {
                return;
            }

            if (_queued.TryAdd(key, 0) && !_queue.Writer.TryWrite(key))
            {
                _queued.TryRemove(key, out _); // queue full: its next request tries again
            }
        }
#pragma warning disable CA1031 // Never fails a request.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogObserveFailed(_logger, ex);
        }
    }

    private bool NeedsLookup(LocationStatus status, DateTimeOffset lookedUpAt, DateTimeOffset now) =>
        IsDue(status, lookedUpAt, now, _refreshAfter, _retryFailedAfter);

    /// <summary>
    /// True when a stored lookup result is due again: <paramref name="refreshAfter"/> (a month) after a lookup that
    /// was answered, <paramref name="retryFailedAfter"/> (an hour) after one that failed.
    /// </summary>
    internal static bool IsDue(LocationStatus status, DateTimeOffset lookedUpAt, DateTimeOffset now, TimeSpan refreshAfter, TimeSpan retryFailedAfter) =>
        now - lookedUpAt >= (status == LocationStatus.Failed ? retryFailedAfter : refreshAfter);

    // ---------------------------------------------------------------------------------------------------------------
    // Admin UI
    // ---------------------------------------------------------------------------------------------------------------

    public ClientLocationStatus Status
    {
        get
        {
            var now = _time.GetUtcNow();
            var paused = Interlocked.Read(ref _pausedUntil);
            var last = Interlocked.Read(ref _lastLookupAt);
            return new ClientLocationStatus(
                _cache.Count,
                Volatile.Read(ref _lookupsToday),
                _settings.DailyBudget,
                _queued.Count,
                paused > now.ToUnixTimeSeconds() ? DateTimeOffset.FromUnixTimeSeconds(paused) : null,
                last == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(last),
                Volatile.Read(ref _lastError));
        }
    }

    public Task<LocationSettingsInfo> GetSettingsAsync(CancellationToken cancellationToken) => _settingsStore.GetAsync(cancellationToken);

    public async Task<IReadOnlyList<string>> SaveSettingsAsync(
        bool enabled, int dailyBudget, string? apiKey, bool removeKey, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var problems = new List<string>();
        if (dailyBudget is < 1 or > LocationSettings.MaxDailyBudget)
        {
            problems.Add(Text.F("The daily number of lookups must be between 1 and {0}.", LocationSettings.MaxDailyBudget));
        }

        var key = string.IsNullOrWhiteSpace(apiKey) ? null : apiKey.Trim();
        if (key is not null && (key.Length is < 8 or > 200 || key.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))))
        {
            problems.Add(Text.N("The API key does not look like an ip2location.io key."));
        }

        if (problems.Count > 0)
        {
            return problems;
        }

        var before = await _settingsStore.GetAsync(cancellationToken).ConfigureAwait(false);
        await _settingsStore.SaveAsync(enabled, dailyBudget, key, removeKey, actor.UserName, cancellationToken).ConfigureAwait(false);
        await ReloadSettingsAsync(cancellationToken).ConfigureAwait(false);
        var after = _settings;

        var changes = new List<string>();
        if (before.Enabled != after.Enabled)
        {
            changes.Add(after.Enabled ? "lookups switched on" : "lookups switched off");
        }

        if (before.DailyBudget != after.DailyBudget)
        {
            changes.Add(string.Create(CultureInfo.InvariantCulture, $"daily budget {before.DailyBudget} → {after.DailyBudget}"));
        }

        if (removeKey && before.HasKey)
        {
            changes.Add("API key removed");
        }
        else if (key is not null)
        {
            changes.Add(after.KeyHint.Length > 0 ? $"API key saved (ending in {after.KeyHint})" : "API key saved");
        }

        await _audit.RecordAsync(AuditCategory.Security, AuditActions.LocationSettingsChanged, actor,
            "Client locations (ip2location.io): " + (changes.Count == 0 ? "saved without changes" : string.Join(", ", changes)) + ".",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (after.Enabled && !before.Enabled)
        {
            Interlocked.Exchange(ref _pausedUntil, 0); // switched on again: try at once
        }

        return [];
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Background work
    // ---------------------------------------------------------------------------------------------------------------

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        try
        {
            await _store.InitializeAsync(stoppingToken).ConfigureAwait(false);
            await ReloadSettingsAsync(stoppingToken).ConfigureAwait(false);
            foreach (var row in await _store.LoadRecentAsync(_options.MaxCached, stoppingToken).ConfigureAwait(false))
            {
                _cache[row.Ip] = new CachedLocation(row.Location, row.Status, row.LookedUpAt, row.LastSeenAt);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }
#pragma warning disable CA1031 // Without locations.db the gateway runs on; locations stay unknown.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogStartFailed(_logger, ex);
            Volatile.Write(ref _lastError, "locations.db could not be opened: " + ex.Message);
        }
        finally
        {
            _ready.TrySetResult();
        }

        await Task.WhenAll(LookupLoopAsync(stoppingToken), MaintenanceLoopAsync(stoppingToken)).ConfigureAwait(false);
    }

    public override void Dispose()
    {
        _http.Dispose();
        base.Dispose();
    }

    private async Task ReloadSettingsAsync(CancellationToken cancellationToken)
    {
        var settings = await _settingsStore.GetAsync(cancellationToken).ConfigureAwait(false);
        _apiKey = settings.HasKey ? await _settingsStore.GetKeyAsync(cancellationToken).ConfigureAwait(false) : null;
        _settings = settings;
    }

    private async Task LookupLoopAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(1.0 / _options.LookupsPerSecond);
        try
        {
            await foreach (var ip in _queue.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    if (await LookupAsync(ip, stoppingToken).ConfigureAwait(false))
                    {
                        await Task.Delay(interval, _time, stoppingToken).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    return;
                }
#pragma warning disable CA1031 // One failed lookup never stops the others.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    Volatile.Write(ref _lastError, ex.Message);
                    LogLookupFailed(_logger, ex);
                }
                finally
                {
                    _queued.TryRemove(ip, out _);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>Looks up one queued address; false when nothing was sent (off, paused, budget used, known meanwhile).</summary>
    private async Task<bool> LookupAsync(string ip, CancellationToken cancellationToken)
    {
        var now = _time.GetUtcNow();
        var settings = _settings;
        if (!settings.Enabled || IsPaused(now))
        {
            return false;
        }

        if (_cache.TryGetValue(ip, out var cached) && !NeedsLookup(cached.Status, cached.LookedUpAt, now))
        {
            return false;
        }

        var day = now.ToUnixTimeSeconds() / 86_400;
        if (Interlocked.Exchange(ref _lookupDay, day) != day)
        {
            Volatile.Write(ref _lookupsToday, await _store.GetLookupsAsync(now, cancellationToken).ConfigureAwait(false));
        }

        if (Volatile.Read(ref _lookupsToday) >= settings.DailyBudget)
        {
            PauseUntilTomorrow(now, null);
            return false;
        }

        var result = await _client.LookupAsync(ip, _apiKey, now, cancellationToken).ConfigureAwait(false);
        Interlocked.Increment(ref _lookupsToday);
        Interlocked.Exchange(ref _lastLookupAt, now.ToUnixTimeSeconds());
        await _store.AddLookupAsync(now, cancellationToken).ConfigureAwait(false);
        if (result.LimitReached)
        {
            PauseUntilTomorrow(now, result.Error);
            return true;
        }

        Volatile.Write(ref _lastError, result.Error);
        if (result.Error is not null)
        {
            LogServiceError(_logger, ip, result.Error);
        }

        var lastSeen = cached?.LastSeen ?? now;
        await _store.SaveAsync(new StoredLocation(ip, result.Location, result.Status, now, lastSeen), cancellationToken).ConfigureAwait(false);
        _cache[ip] = new CachedLocation(result.Location ?? cached?.Location, result.Status, now, lastSeen);
        TrimCache();
        return true;
    }

    private void PauseUntilTomorrow(DateTimeOffset now, string? error)
    {
        var tomorrow = (now.ToUnixTimeSeconds() / 86_400 + 1) * 86_400;
        if (Interlocked.Exchange(ref _pausedUntil, tomorrow) != tomorrow)
        {
            var reason = error ?? string.Create(CultureInfo.InvariantCulture, $"The daily budget of {_settings.DailyBudget} lookups is used.");
            Volatile.Write(ref _lastError, reason);
            LogPaused(_logger, reason, DateTimeOffset.FromUnixTimeSeconds(tomorrow));
        }
    }

    private bool IsPaused(DateTimeOffset now) => Interlocked.Read(ref _pausedUntil) > now.ToUnixTimeSeconds();

    private async Task MaintenanceLoopAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(MaintenanceInterval, _time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    await RunMaintenanceAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    return;
                }
#pragma warning disable CA1031 // Retried at the next tick.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    LogMaintenanceFailed(_logger, ex);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>
    /// Writes when addresses were last seen, picks up settings changed elsewhere, and a few times a day deletes the
    /// locations of addresses not seen for longer than the request log keeps entries.
    /// </summary>
    internal async Task RunMaintenanceAsync(CancellationToken cancellationToken)
    {
        await ReloadSettingsAsync(cancellationToken).ConfigureAwait(false);
        var seen = new List<(string, DateTimeOffset)>();
        foreach (var (ip, cached) in _cache)
        {
            if (cached.TakeUnwrittenSeen() is { } at)
            {
                seen.Add((ip, at));
            }
        }

        await _store.TouchAsync(seen, cancellationToken).ConfigureAwait(false);

        var now = _time.GetUtcNow();
        if (now - _lastCleanup < CleanupInterval)
        {
            return;
        }

        _lastCleanup = now;
        var retention = (await _configurations.GetLastKnownGoodAsync(cancellationToken).ConfigureAwait(false))?.Configuration.Settings.LogRetention
            ?? new FASoft.Waf.Core.Configuration.LogRetentionSettings();
        var cutoff = now - TimeSpan.FromDays(Math.Max(1, retention.MaxAgeDays));
        await _store.DeleteNotSeenSinceAsync(cutoff, cancellationToken).ConfigureAwait(false);
        foreach (var (ip, cached) in _cache)
        {
            if (cached.LastSeen < cutoff)
            {
                _cache.TryRemove(ip, out _);
            }
        }
    }

    /// <summary>Above the limit: forgets the least recently seen tenth (they stay in locations.db).</summary>
    private void TrimCache()
    {
        if (_cache.Count <= _options.MaxCached)
        {
            return;
        }

        foreach (var (ip, _) in _cache.OrderBy(p => p.Value.LastSeen).Take(Math.Max(1, _cache.Count - _options.MaxCached * 9 / 10)).ToList())
        {
            _cache.TryRemove(ip, out _);
        }
    }

    private static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    /// <summary>One address in memory; when a request was last seen from it is updated without locks.</summary>
    private sealed class CachedLocation(ClientLocation? location, LocationStatus status, DateTimeOffset lookedUpAt, DateTimeOffset lastSeen)
    {
        private long _lastSeen = lastSeen.ToUnixTimeSeconds();
        private long _written = lastSeen.ToUnixTimeSeconds();

        public ClientLocation? Location { get; } = location;

        public LocationStatus Status { get; } = status;

        public DateTimeOffset LookedUpAt { get; } = lookedUpAt;

        public DateTimeOffset LastSeen => DateTimeOffset.FromUnixTimeSeconds(Interlocked.Read(ref _lastSeen));

        public void Seen(DateTimeOffset now)
        {
            var seconds = now.ToUnixTimeSeconds();
            if (seconds > Interlocked.Read(ref _lastSeen))
            {
                Interlocked.Exchange(ref _lastSeen, seconds);
            }
        }

        /// <summary>The last seen time when it is newer than what was written; marks it written.</summary>
        public DateTimeOffset? TakeUnwrittenSeen()
        {
            var seen = Interlocked.Read(ref _lastSeen);
            return Interlocked.Exchange(ref _written, seen) < seen ? DateTimeOffset.FromUnixTimeSeconds(seen) : null;
        }
    }

    [LoggerMessage(EventId = 900, Level = LogLevel.Warning, Message = "Client locations: locations.db could not be opened; locations stay unknown.")]
    private static partial void LogStartFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 901, Level = LogLevel.Warning, Message = "Client locations: a lookup failed.")]
    private static partial void LogLookupFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 902, Level = LogLevel.Warning, Message = "Client locations: the lookup of {Ip} failed: {Error}")]
    private static partial void LogServiceError(ILogger logger, string ip, string error);

    [LoggerMessage(EventId = 903, Level = LogLevel.Warning, Message = "Client locations: lookups pause until {Until:u}: {Reason}")]
    private static partial void LogPaused(ILogger logger, string reason, DateTimeOffset until);

    [LoggerMessage(EventId = 904, Level = LogLevel.Warning, Message = "Client locations: maintenance failed; retried in a few minutes.")]
    private static partial void LogMaintenanceFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 905, Level = LogLevel.Error, Message = "Client locations: an address could not be queued.")]
    private static partial void LogObserveFailed(ILogger logger, Exception exception);
}
