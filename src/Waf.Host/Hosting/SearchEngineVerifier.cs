using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Host.Hosting;

/// <summary>The DNS lookups of the search engine verification; replaceable in tests.</summary>
internal interface ICrawlerDns
{
    /// <summary>The host name of <paramref name="address"/> (reverse DNS, PTR); null when it has none.</summary>
    Task<string?> HostNameOfAsync(IPAddress address, CancellationToken cancellationToken);

    /// <summary>The addresses of <paramref name="hostName"/> (forward DNS, A and AAAA).</summary>
    Task<IPAddress[]> AddressesOfAsync(string hostName, CancellationToken cancellationToken);
}

/// <summary>The system's DNS resolver.</summary>
internal sealed class SystemCrawlerDns : ICrawlerDns
{
    public async Task<string?> HostNameOfAsync(IPAddress address, CancellationToken cancellationToken)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(address.ToString(), cancellationToken).ConfigureAwait(false);
            return string.IsNullOrEmpty(entry.HostName) || entry.HostName == address.ToString() ? null : entry.HostName;
        }
        catch (SocketException)
        {
            return null; // no PTR record
        }
    }

    public async Task<IPAddress[]> AddressesOfAsync(string hostName, CancellationToken cancellationToken)
    {
        try
        {
            return await Dns.GetHostAddressesAsync(hostName, cancellationToken).ConfigureAwait(false);
        }
        catch (SocketException)
        {
            return [];
        }
    }
}

/// <summary>
/// Verifies search engine crawlers (step 71) the way the search engines document it: the reverse DNS name of the address
/// must be under the crawler's domain (<c>crawl-66-249-66-1.googlebot.com</c>), and that name must resolve back to the
/// same address. Only addresses whose User-Agent claims to be a known crawler are checked, in the background; the
/// request path only reads memory. Results are kept in memory (verified for a day, not verified for six hours, a failed
/// lookup is retried after ten minutes); nothing is stored on disk.
/// </summary>
internal sealed partial class SearchEngineVerifier : BackgroundService, ISearchEngineVerifier
{
    /// <summary>Most addresses remembered; past that, the oldest results are forgotten.</summary>
    public const int MaxCached = 50_000;

    /// <summary>Longest a check of one address may take.</summary>
    public static readonly TimeSpan LookupTimeout = TimeSpan.FromSeconds(5);

    internal static readonly TimeSpan VerifiedFor = TimeSpan.FromHours(24);
    internal static readonly TimeSpan NotVerifiedFor = TimeSpan.FromHours(6);
    internal static readonly TimeSpan RetryFailedAfter = TimeSpan.FromMinutes(10);

    private readonly ICrawlerDns _dns;
    private readonly TimeProvider _time;
    private readonly ILogger<SearchEngineVerifier> _logger;
    private readonly ConcurrentDictionary<IPAddress, Result> _results = new();
    private readonly ConcurrentDictionary<IPAddress, string[]> _queued = new();
    private readonly Channel<IPAddress> _queue = Channel.CreateBounded<IPAddress>(new BoundedChannelOptions(1_000)
    {
        FullMode = BoundedChannelFullMode.DropWrite,
        SingleReader = true,
    });

    public SearchEngineVerifier(ICrawlerDns dns, TimeProvider time, ILogger<SearchEngineVerifier> logger)
    {
        _dns = dns;
        _time = time;
        _logger = logger;
    }

    public bool? IsVerified(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return _results.TryGetValue(ClientIpResolver.Normalize(address), out var result) && result.Verified is { } verified ? verified : null;
    }

    public void Observe(IPAddress address, string? userAgent)
    {
        try
        {
            if (SearchEngineCrawlers.Claimed(userAgent) is not { } crawler)
            {
                return;
            }

            var ip = ClientIpResolver.Normalize(address);
            if (LocalAddress.IsLocal(ip))
            {
                return;
            }

            if (_results.TryGetValue(ip, out var known) && _time.GetUtcNow() < known.DueAt)
            {
                return;
            }

            if (_queued.TryAdd(ip, crawler.Domains) && !_queue.Writer.TryWrite(ip))
            {
                _queued.TryRemove(ip, out _); // queue full: its next request tries again
            }
        }
#pragma warning disable CA1031 // Never fails a request.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogObserveFailed(_logger, ex);
        }
    }

    /// <summary>Checks one address now (the background loop, and tests).</summary>
    internal async Task CheckAsync(IPAddress address, string[] domains, CancellationToken cancellationToken)
    {
        bool? verified;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(LookupTimeout);
            verified = await VerifyAsync(_dns, address, domains, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            verified = null; // timed out
        }
#pragma warning disable CA1031 // A failed lookup is retried later.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogLookupFailed(_logger, address, ex.Message);
            verified = null;
        }

        var now = _time.GetUtcNow();
        if (_results.Count >= MaxCached)
        {
            foreach (var (ip, result) in _results)
            {
                if (result.DueAt <= now)
                {
                    _results.TryRemove(ip, out _);
                }
            }

            if (_results.Count >= MaxCached)
            {
                _results.Clear();
            }
        }

        _results[address] = new Result(verified, now + (verified switch { true => VerifiedFor, false => NotVerifiedFor, null => RetryFailedAfter }));
        if (verified == true)
        {
            LogVerified(_logger, address);
        }
    }

    /// <summary>
    /// True when the reverse name of <paramref name="address"/> is under one of <paramref name="domains"/> and resolves back
    /// to <paramref name="address"/>; false when not.
    /// </summary>
    internal static async Task<bool> VerifyAsync(ICrawlerDns dns, IPAddress address, string[] domains, CancellationToken cancellationToken)
    {
        var name = await dns.HostNameOfAsync(address, cancellationToken).ConfigureAwait(false);
        if (name is null || !SearchEngineCrawlers.IsUnder(name, domains))
        {
            return false;
        }

        var addresses = await dns.AddressesOfAsync(name.TrimEnd('.'), cancellationToken).ConfigureAwait(false);
        return addresses.Any(a => ClientIpResolver.Normalize(a).Equals(address));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var address in _queue.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
            {
                if (_queued.TryRemove(address, out var domains))
                {
                    await CheckAsync(address, domains, stoppingToken).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutting down
        }
    }

    private sealed record Result(bool? Verified, DateTimeOffset DueAt);

    [LoggerMessage(EventId = 420, Level = LogLevel.Information, Message = "Search engine crawler verified: {Address}.")]
    private static partial void LogVerified(ILogger logger, IPAddress address);

    [LoggerMessage(EventId = 421, Level = LogLevel.Warning, Message = "Verifying the search engine crawler {Address} failed; it is tried again later: {Reason}")]
    private static partial void LogLookupFailed(ILogger logger, IPAddress address, string reason);

    [LoggerMessage(EventId = 422, Level = LogLevel.Error, Message = "Queueing a search engine verification failed.")]
    private static partial void LogObserveFailed(ILogger logger, Exception exception);
}
