using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Host.Hosting;

/// <summary>Why a connection was refused.</summary>
internal enum ConnectionRefusal
{
    /// <summary>All public connections together are at <see cref="ConnectionSettings.MaxConnections"/>.</summary>
    TooManyInTotal,

    /// <summary>The client address has <see cref="ConnectionSettings.PerClientConnections"/> open.</summary>
    TooManyFromClient,

    /// <summary>The client address opened <see cref="ConnectionSettings.PerClientNewPerSecond"/> this second.</summary>
    TooFast,

    /// <summary>The client address is banned (step 72).</summary>
    Banned,
}

/// <summary>
/// Limits the connections of the public listeners (step 72), in Kestrel's connection pipeline before TLS, so a flood
/// costs as little as possible: all connections together, open connections and new connections per second from one
/// client address (IPv6: its /64), and connections from banned addresses. A trusted proxy carries many clients, so it
/// has its own, higher limit of open connections and no limit per second. A refused connection is closed at once; it is
/// counted, not logged one by one, with a summary line per minute. The admin listener does not use this guard.
/// </summary>
internal sealed partial class ConnectionGuard : IDisposable
{
    /// <summary>Most client addresses tracked; past that, the idle ones are forgotten.</summary>
    public const int MaxTracked = 200_000;

    private static readonly TimeSpan SummaryInterval = TimeSpan.FromMinutes(1);

    private readonly Func<WafEngine?> _engine;
    private readonly BanList _bans;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<UInt128, Slot> _slots = new();
    private readonly ITimer _summary;
    private int _open;
    private long _refusedTotal;
    private long _refusedPerClient;
    private long _refusedRate;
    private long _refusedBanned;
    private long _refusedAtLastSummary;
    private long _refusedLastMinute;

    public ConnectionGuard(Func<WafEngine?> engine, BanList bans, TimeProvider time, ILogger<ConnectionGuard> logger)
    {
        _engine = engine;
        _bans = bans;
        _time = time;
        _logger = logger;
        _summary = time.CreateTimer(_ => Summarize(), null, SummaryInterval, SummaryInterval);
    }

    /// <summary>The connection settings the gateway started with (the Kestrel ones only change at the next start).</summary>
    public ConnectionSettings StartedWith { get; init; } = new();

    /// <summary>
    /// The counts now: open connections, tracked client addresses, refused since start (over the total, over the limit
    /// per client, too fast, banned) and refused in the last full minute.
    /// </summary>
    public (int Open, int Clients, long RefusedTotal, long RefusedPerClient, long RefusedRate, long RefusedBanned, long RefusedLastMinute) Statistics => (
        Volatile.Read(ref _open), _slots.Count, Interlocked.Read(ref _refusedTotal), Interlocked.Read(ref _refusedPerClient),
        Interlocked.Read(ref _refusedRate), Interlocked.Read(ref _refusedBanned), Interlocked.Read(ref _refusedLastMinute));

    /// <summary>The Kestrel connection middleware: refuses or passes a new connection, and counts it while it is open.</summary>
    public Func<ConnectionDelegate, ConnectionDelegate> Middleware => next => async connection =>
    {
        var address = (connection.RemoteEndPoint as IPEndPoint)?.Address;
        if (address is null)
        {
            await next(connection).ConfigureAwait(false);
            return;
        }

        if (TryAccept(address, out var key) is { } refusal)
        {
            Count(refusal);
            connection.Abort();
            return;
        }

        try
        {
            await next(connection).ConfigureAwait(false);
        }
        finally
        {
            Release(key);
        }
    };

    /// <summary>Accepts a connection from <paramref name="address"/> (null) or says why not; an accepted one must be <see cref="Release"/>d.</summary>
    internal ConnectionRefusal? TryAccept(IPAddress address, out UInt128 key)
    {
        var ip = ClientIpResolver.Normalize(address);
        key = BanList.KeyOf(ip);
        var engine = _engine();
        var settings = engine?.Connections ?? new ConnectionSettings();
        var trusted = engine?.TrustedProxies.Contains(ip) == true;

        // A trusted proxy is not banned by its own address: its clients are banned one by one, after X-Forwarded-For.
        if (!trusted && _bans.Find(ip) is not null)
        {
            return ConnectionRefusal.Banned;
        }

        if (Interlocked.Increment(ref _open) > settings.MaxConnections)
        {
            Interlocked.Decrement(ref _open);
            return ConnectionRefusal.TooManyInTotal;
        }

        if (_slots.Count >= MaxTracked && !_slots.ContainsKey(key))
        {
            ForgetIdle();
        }

        var now = _time.GetUtcNow().UtcTicks;
        var slot = _slots.GetOrAdd(key, _ => new Slot());
        lock (slot)
        {
            if (now - slot.SecondStart >= TimeSpan.TicksPerSecond)
            {
                slot.SecondStart = now;
                slot.NewThisSecond = 0;
            }

            ConnectionRefusal? refusal =
                slot.Open >= (trusted ? settings.TrustedProxyConnections : settings.PerClientConnections) ? ConnectionRefusal.TooManyFromClient
                : !trusted && slot.NewThisSecond >= settings.PerClientNewPerSecond ? ConnectionRefusal.TooFast
                : null;
            if (refusal is not null)
            {
                Interlocked.Decrement(ref _open);
                return refusal;
            }

            slot.Open++;
            slot.NewThisSecond++;
            slot.LastUsed = now;
        }

        return null;
    }

    /// <summary>A connection of <paramref name="key"/> closed.</summary>
    internal void Release(UInt128 key)
    {
        Interlocked.Decrement(ref _open);
        if (_slots.TryGetValue(key, out var slot))
        {
            lock (slot)
            {
                slot.Open = Math.Max(0, slot.Open - 1);
                slot.LastUsed = _time.GetUtcNow().UtcTicks;
            }
        }
    }

    internal void Count(ConnectionRefusal refusal)
    {
        switch (refusal)
        {
            case ConnectionRefusal.TooManyInTotal:
                Interlocked.Increment(ref _refusedTotal);
                break;
            case ConnectionRefusal.TooManyFromClient:
                Interlocked.Increment(ref _refusedPerClient);
                break;
            case ConnectionRefusal.TooFast:
                Interlocked.Increment(ref _refusedRate);
                break;
            default:
                Interlocked.Increment(ref _refusedBanned);
                break;
        }
    }

    /// <summary>Writes one line for the refused connections of the last minute, and forgets idle addresses.</summary>
    internal void Summarize()
    {
        var all = Interlocked.Read(ref _refusedTotal) + Interlocked.Read(ref _refusedPerClient) + Interlocked.Read(ref _refusedRate)
            + Interlocked.Read(ref _refusedBanned);
        var lastMinute = all - Interlocked.Exchange(ref _refusedAtLastSummary, all);
        Interlocked.Exchange(ref _refusedLastMinute, lastMinute);
        if (lastMinute > 0)
        {
            LogRefused(_logger, lastMinute, Interlocked.Read(ref _refusedTotal), Interlocked.Read(ref _refusedPerClient),
                Interlocked.Read(ref _refusedRate), Interlocked.Read(ref _refusedBanned));
        }

        ForgetIdle();
        _bans.Prune();
    }

    private void ForgetIdle()
    {
        var cutoff = _time.GetUtcNow().UtcTicks - TimeSpan.TicksPerSecond;
        foreach (var (key, slot) in _slots)
        {
            lock (slot)
            {
                if (slot.Open <= 0 && slot.LastUsed < cutoff)
                {
                    _slots.TryRemove(KeyValuePair.Create(key, slot));
                }
            }
        }
    }

    public void Dispose() => _summary.Dispose();

    private sealed class Slot
    {
        public int Open;
        public int NewThisSecond;
        public long SecondStart = long.MinValue / 2;
        public long LastUsed;
    }

    [LoggerMessage(EventId = 430, Level = LogLevel.Warning,
        Message = "{Count} connections refused in the last minute (since start: {Total} over the total limit, {PerClient} over the limit per client, {Rate} too fast, {Banned} banned).")]
    private static partial void LogRefused(ILogger logger, long count, long total, long perClient, long rate, long banned);
}
