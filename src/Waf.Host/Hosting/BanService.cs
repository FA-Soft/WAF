using System.Globalization;
using System.Net;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Proxy;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Keeps <c>bans.db</c> in step with the bans in memory (step 72): restores the bans that have not ended at start,
/// stores every new ban and lift in the background (never on the request path), and lifts the bans that
/// <c>wafctl bans remove</c> marked within <see cref="PollInterval"/>. Also the admin UI's view of bans and connections.
/// </summary>
internal sealed partial class BanService : BackgroundService, IBans
{
    /// <summary>How often <c>bans.db</c> is checked for bans lifted by <c>wafctl</c>.</summary>
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);

    /// <summary>Most automatic bans written to the service log per minute; the rest are counted in one line.</summary>
    public const int MaxLogLinesPerMinute = 30;

    private readonly BanList _bans;
    private readonly AutoBans _autoBans;
    private readonly BanStore _store;
    private readonly AuditLogStore _audit;
    private readonly ConnectionGuard _guard;
    private readonly TimeProvider _time;
    private readonly ILogger<BanService> _logger;
    private readonly Channel<(Ban Ban, bool Lifted)> _writes = Channel.CreateBounded<(Ban, bool)>(
        new BoundedChannelOptions(10_000) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private DateTimeOffset _lastPoll;
    private DateTimeOffset _lastCleanup = DateTimeOffset.MinValue;
    private long _logMinute;
    private int _loggedThisMinute;
    private int _unloggedThisMinute;

    public BanService(BanList bans, AutoBans autoBans, BanStore store, AuditLogStore audit, ConnectionGuard guard, TimeProvider time, ILogger<BanService> logger)
    {
        _bans = bans;
        _autoBans = autoBans;
        _store = store;
        _audit = audit;
        _guard = guard;
        _time = time;
        _logger = logger;
        _lastPoll = time.GetUtcNow();
        bans.Banned += ban =>
        {
            _writes.Writer.TryWrite((ban, false));
            if (!ban.Manual)
            {
                LogAutomaticBan(ban);
            }
        };
        bans.Unbanned += ban => _writes.Writer.TryWrite((ban, true));
    }

    public IReadOnlyList<Ban> Active => _bans.Active();

    public ConnectionStatistics Connections
    {
        get
        {
            var (open, clients, total, perClient, rate, banned, lastMinute) = _guard.Statistics;
            return new ConnectionStatistics(open, clients, total, perClient, rate, banned, lastMinute, _guard.StartedWith);
        }
    }

    public string? WhyExempt(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var ip = ClientIpResolver.Normalize(address);
        return IPAddress.IsLoopback(ip) ? "This is the gateway's own address."
            : _bans.IsProtected(ip) ? "An administrator signed in from this address."
            : _autoBans.IsExempt(ip) ? "This address is a trusted proxy or allowed by an Allow rule."
            : null;
    }

    public async Task<Ban> BanAsync(IPAddress address, TimeSpan duration, string reason, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var ban = _bans.BanNow(address, duration, reason, actor.UserName);
        await _store.SaveAsync(ban, cancellationToken).ConfigureAwait(false);
        await _audit.RecordAsync(AuditCategory.Security, "ban.added", actor,
            string.Create(CultureInfo.InvariantCulture, $"Banned {ban.Network} until {ban.Until:u}."), ban.Reason, cancellationToken).ConfigureAwait(false);
        return ban;
    }

    public async Task<Ban?> UnbanAsync(IPAddress address, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (_bans.Unban(address) is not { } ban)
        {
            return null;
        }

        await _store.MarkRemovedAsync(ban.Network, actor.UserName, _time.GetUtcNow(), cancellationToken).ConfigureAwait(false);
        await _audit.RecordAsync(AuditCategory.Security, "ban.removed", actor, $"Lifted the ban of {ban.Network}.", ban.Reason, cancellationToken)
            .ConfigureAwait(false);
        return ban;
    }

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            _bans.Restore(await _store.GetActiveAsync(_time.GetUtcNow(), cancellationToken).ConfigureAwait(false));
        }
#pragma warning disable CA1031 // A damaged bans.db must not stop the gateway: it starts without bans.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogStoreFailed(_logger, ex);
        }

        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(PollInterval, _time);
        var writer = WriteAsync(stoppingToken);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await PollAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // shutting down
        }

        _writes.Writer.TryComplete();
        await writer.ConfigureAwait(false);
    }

    /// <summary>Lifts the bans marked in <c>bans.db</c> since the last poll, and cleans up now and then.</summary>
    internal async Task PollAsync(CancellationToken cancellationToken)
    {
        try
        {
            var since = _lastPoll - TimeSpan.FromSeconds(1); // overlap: a row written in the same millisecond is not missed
            _lastPoll = _time.GetUtcNow();
            foreach (var (network, at) in await _store.GetRemovedSinceAsync(since, cancellationToken).ConfigureAwait(false))
            {
                if (BanList.TryParseNetwork(network, out var address) && _bans.Find(address) is { } ban && ban.Since <= at)
                {
                    _bans.Unban(address);
                }
            }

            if (_time.GetUtcNow() - _lastCleanup > TimeSpan.FromHours(1))
            {
                _lastCleanup = _time.GetUtcNow();
                await _store.DeleteOldAsync(_lastCleanup, cancellationToken).ConfigureAwait(false);
            }

            FlushLogSummary();
        }
#pragma warning disable CA1031 // Retried at the next poll.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogStoreFailed(_logger, ex);
        }
    }

    private async Task WriteAsync(CancellationToken stoppingToken)
    {
        _ = stoppingToken; // the queue is written to the end after a stop, then the loop ends with the completed channel
        await foreach (var (ban, lifted) in _writes.Reader.ReadAllAsync(CancellationToken.None).ConfigureAwait(false))
        {
            try
            {
                if (lifted)
                {
                    await _store.MarkRemovedAsync(ban.Network, "gateway", _time.GetUtcNow(), CancellationToken.None).ConfigureAwait(false);
                }
                else
                {
                    await _store.SaveAsync(ban, CancellationToken.None).ConfigureAwait(false);
                }
            }
#pragma warning disable CA1031 // The ban is enforced from memory; only its copy is missing.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogStoreFailed(_logger, ex);
            }

        }
    }

    private void LogAutomaticBan(Ban ban)
    {
        var minute = _time.GetUtcNow().ToUnixTimeSeconds() / 60;
        if (Interlocked.Exchange(ref _logMinute, minute) != minute)
        {
            FlushLogSummary();
            Interlocked.Exchange(ref _loggedThisMinute, 0);
        }

        if (Interlocked.Increment(ref _loggedThisMinute) <= MaxLogLinesPerMinute)
        {
            LogBanned(_logger, ban.Network, ban.Until, ban.Reason, ban.Offence);
        }
        else
        {
            Interlocked.Increment(ref _unloggedThisMinute);
        }
    }

    private void FlushLogSummary()
    {
        var unlogged = Interlocked.Exchange(ref _unloggedThisMinute, 0);
        if (unlogged > 0)
        {
            LogMoreBanned(_logger, unlogged, MaxLogLinesPerMinute);
        }
    }

    [LoggerMessage(EventId = 431, Level = LogLevel.Warning, Message = "Banned {Network} until {Until:u}: {Reason} (ban {Offence} of this address).")]
    private static partial void LogBanned(ILogger logger, string network, DateTimeOffset until, string reason, int offence);

    [LoggerMessage(EventId = 432, Level = LogLevel.Warning, Message = "{Count} more addresses were banned (at most {Limit} a minute are written here); the Banned addresses page lists them all.")]
    private static partial void LogMoreBanned(ILogger logger, int count, int limit);

    [LoggerMessage(EventId = 433, Level = LogLevel.Error, Message = "The copy of the bans in bans.db could not be read or written; the bans in memory still apply.")]
    private static partial void LogStoreFailed(ILogger logger, Exception exception);
}
