using System.Net;
using System.Net.Http.Headers;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>Makes the HTTP client that downloads IP lists (tests give a fake handler).</summary>
public sealed class IpListHttp(HttpMessageHandler? handler = null)
{
    public HttpClient CreateClient()
    {
        var client = handler is null
            ? new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.All }, disposeHandler: true)
            : new HttpClient(handler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(60);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WafGateway-ip-lists"); // no version, no identifiers
        return client;
    }
}

/// <summary>
/// Downloads and refreshes the subscribed IP lists (step 70): at start from <c>lists.db</c> (no internet needed), then
/// each list when its interval has passed, with If-None-Match / If-Modified-Since, over HTTPS, at most 10 MB and
/// 500,000 entries. A download that fails, or has no addresses at all (an error page), keeps the last good list. The
/// lists are built off the request path and swapped as a whole into <see cref="IpListHolder"/>, which the rules read.
/// </summary>
internal sealed partial class IpListService(
    IpListCache cache,
    IpListHolder holder,
    GatewayConfigurationService configurations,
    AuditLogStore audit,
    IpListHttp http,
    TimeProvider time,
    ILogger<IpListService> logger) : BackgroundService, IIpLists
{
    /// <summary>Largest download.</summary>
    public const int MaxDownloadBytes = 10 * 1024 * 1024;

    /// <summary>How often the subscriptions are checked for a list that is due.</summary>
    public static readonly TimeSpan CheckInterval = TimeSpan.FromMinutes(1);

    /// <summary>The shortest time between two attempts of a list whose download failed.</summary>
    public static readonly TimeSpan RetryAfterFailure = TimeSpan.FromMinutes(15);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private volatile IReadOnlyList<IpListStatus> _status = [];
    private readonly Dictionary<string, (int Invalid, bool Truncated)> _parsed = new(StringComparer.Ordinal);

    public IReadOnlyList<IpListStatus> Status => _status;

    /// <summary>The subscriptions of the running configuration.</summary>
    private async Task<IReadOnlyList<IpListSubscription>> SubscriptionsAsync(CancellationToken cancellationToken) =>
        (await configurations.GetActiveAsync(cancellationToken).ConfigureAwait(false))?.Configuration.IpLists.ToList() ?? [];

    /// <summary>Loads the downloaded lists from <c>lists.db</c> (at start, before the engine serves traffic).</summary>
    public async Task LoadAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var subscriptions = await SubscriptionsAsync(cancellationToken).ConfigureAwait(false);
            var cached = (await cache.GetAllAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(c => c.Name, StringComparer.Ordinal);
            var lists = new Dictionary<string, IpRangeSet>(StringComparer.Ordinal);
            foreach (var subscription in subscriptions)
            {
                if (cached.TryGetValue(subscription.Name, out var entry) && entry.Text is { } text && entry.Url == subscription.Url)
                {
                    lists[subscription.Name] = Build(subscription, text);
                }
            }

            holder.Set(lists);
            await UpdateStatusAsync(subscriptions, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private IpRangeSet Build(IpListSubscription subscription, string text)
    {
        var parsed = IpListParser.Parse(text);
        lock (_parsed)
        {
            _parsed[subscription.Name] = (parsed.InvalidLines, parsed.Truncated);
        }

        return IpRangeSet.Create([.. parsed.Networks], subscription.IncludeLocalAddresses);
    }

    public async Task<string?> RefreshAsync(string name, AuditActor actor, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var subscriptions = await SubscriptionsAsync(cancellationToken).ConfigureAwait(false);
            var subscription = subscriptions.FirstOrDefault(s => s.Name == name);
            if (subscription is null)
            {
                return $"There is no IP list '{name}'.";
            }

            var error = await RefreshCoreAsync(subscription, cancellationToken).ConfigureAwait(false);
            await UpdateStatusAsync(subscriptions, cancellationToken).ConfigureAwait(false);
            var entries = holder.Find(name)?.Entries ?? 0;
            await audit.RecordAsync(AuditCategory.Configuration, "blocklist.refreshed", actor,
                error is null ? $"IP list '{name}' refreshed: {entries} entries." : $"IP list '{name}' could not be refreshed.", error, cancellationToken)
                .ConfigureAwait(false);
            return error;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Refreshes the lists that are due, and drops lists no longer subscribed to.</summary>
    public async Task RefreshDueAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var subscriptions = await SubscriptionsAsync(cancellationToken).ConfigureAwait(false);
            var cached = (await cache.GetAllAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(c => c.Name, StringComparer.Ordinal);
            var now = time.GetUtcNow();
            foreach (var subscription in subscriptions)
            {
                cached.TryGetValue(subscription.Name, out var entry);
                var changedUrl = entry is not null && entry.Url != subscription.Url;
                var due = entry?.FetchedAt is not { } fetched || changedUrl || now - fetched >= TimeSpan.FromHours(subscription.RefreshHours);
                var waiting = entry?.LastError is not null && entry.AttemptedAt is { } attempted && now - attempted < RetryAfterFailure;
                if (due && !waiting)
                {
                    await RefreshCoreAsync(subscription, cancellationToken).ConfigureAwait(false);
                }
                else if (holder.Find(subscription.Name) is { } set && set.IncludeLocalAddresses != subscription.IncludeLocalAddresses && entry?.Text is { } text)
                {
                    holder.Set(subscription.Name, Build(subscription, text)); // the setting changed
                }
            }

            var names = subscriptions.Select(s => s.Name).ToHashSet(StringComparer.Ordinal);
            if (holder.Lists.Keys.Any(k => !names.Contains(k)) || cached.Keys.Any(k => !names.Contains(k)))
            {
                holder.Set(holder.Lists.Where(l => names.Contains(l.Key)).ToDictionary(l => l.Key, l => l.Value, StringComparer.Ordinal));
                await cache.RemoveExceptAsync(names, cancellationToken).ConfigureAwait(false);
            }

            await UpdateStatusAsync(subscriptions, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Downloads one list; null when it worked. On failure the last good list stays in use.</summary>
    private async Task<string?> RefreshCoreAsync(IpListSubscription subscription, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        try
        {
            if (!Uri.TryCreate(subscription.Url, UriKind.Absolute, out var url) || url.Scheme != Uri.UriSchemeHttps)
            {
                throw new InvalidDataException("Only https:// addresses are downloaded.");
            }

            // A conditional request whenever there is a good list from the same address (a new address downloads in full).
            var cached = (await cache.GetAllAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(c => c.Name == subscription.Name && c.Url == subscription.Url);
            using var client = http.CreateClient();
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            if (cached?.Text is not null && holder.Find(subscription.Name) is not null)
            {
                if (cached.ETag is { } etag && EntityTagHeaderValue.TryParse(etag, out var tag))
                {
                    request.Headers.IfNoneMatch.Add(tag);
                }

                if (cached.LastModified is { } modified && DateTimeOffset.TryParse(modified, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var since))
                {
                    request.Headers.IfModifiedSince = since;
                }
            }

            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                await cache.SaveAsync(subscription.Name, subscription.Url, null, null, null, now, cancellationToken).ConfigureAwait(false);
                return null;
            }

            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength > MaxDownloadBytes)
            {
                throw new InvalidDataException($"The list is larger than {MaxDownloadBytes / 1024 / 1024} MB.");
            }

            var text = await ReadLimitedAsync(response, cancellationToken).ConfigureAwait(false);
            var parsed = IpListParser.Parse(text);
            if (parsed.Networks.Count == 0)
            {
                throw new InvalidDataException("The download has no addresses (an error page, or an empty list).");
            }

            holder.Set(subscription.Name, Build(subscription, text));
            await cache.SaveAsync(subscription.Name, subscription.Url, text, response.Headers.ETag?.ToString(),
                response.Content.Headers.LastModified?.ToString("R", System.Globalization.CultureInfo.InvariantCulture), now, cancellationToken).ConfigureAwait(false);
            LogRefreshed(logger, subscription.Name, parsed.Networks.Count, parsed.InvalidLines);
            return null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidDataException or IOException)
        {
            if (ex is TaskCanceledException && cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            var error = ex.Message;
            await cache.RecordFailureAsync(subscription.Name, subscription.Url, error, now, cancellationToken).ConfigureAwait(false);
            LogRefreshFailed(logger, subscription.Name, error);
            return $"The IP list '{subscription.Name}' could not be downloaded: {error} The last good list stays in use.";
        }
    }

    private static async Task<string> ReadLimitedAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > MaxDownloadBytes)
            {
                throw new InvalidDataException($"The list is larger than {MaxDownloadBytes / 1024 / 1024} MB.");
            }
        }

        return System.Text.Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private async Task UpdateStatusAsync(IReadOnlyList<IpListSubscription> subscriptions, CancellationToken cancellationToken)
    {
        var cached = (await cache.GetAllAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(c => c.Name, StringComparer.Ordinal);
        var now = time.GetUtcNow();
        var status = new List<IpListStatus>();
        foreach (var subscription in subscriptions)
        {
            cached.TryGetValue(subscription.Name, out var entry);
            (int Invalid, bool Truncated) parsed;
            lock (_parsed)
            {
                parsed = _parsed.GetValueOrDefault(subscription.Name);
            }

            var stale = entry?.FetchedAt is not { } fetched
                ? entry?.AttemptedAt is not null
                : now - fetched > TimeSpan.FromHours(3 * subscription.RefreshHours);
            status.Add(new IpListStatus(subscription.Name, holder.Find(subscription.Name)?.Entries ?? 0, parsed.Invalid, parsed.Truncated,
                entry?.FetchedAt, entry?.AttemptedAt, entry?.LastError, stale));
        }

        _status = status;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(CheckInterval, time);
        try
        {
            do
            {
                try
                {
                    await RefreshDueAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
#pragma warning disable CA1031 // IP lists must never stop the gateway.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    LogLoopFailed(logger, ex);
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutting down
        }
    }

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    [LoggerMessage(EventId = 410, Level = LogLevel.Information, Message = "IP list '{Name}' refreshed: {Entries} entries ({Invalid} lines skipped).")]
    private static partial void LogRefreshed(ILogger logger, string name, int entries, int invalid);

    [LoggerMessage(EventId = 411, Level = LogLevel.Warning, Message = "IP list '{Name}' could not be refreshed; the last good list stays in use: {Reason}")]
    private static partial void LogRefreshFailed(ILogger logger, string name, string reason);

    [LoggerMessage(EventId = 412, Level = LogLevel.Error, Message = "Refreshing the IP lists failed; retrying.")]
    private static partial void LogLoopFailed(ILogger logger, Exception exception);
}
