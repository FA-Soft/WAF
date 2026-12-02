using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Engine.RateLimiting;

namespace FASoft.Waf.Engine;

/// <summary>A banned client address (step 72).</summary>
/// <param name="Network">What is banned: the IPv4 address, or the /64 network of an IPv6 address.</param>
/// <param name="Since">When the ban started.</param>
/// <param name="Until">When it ends.</param>
/// <param name="Reason">Why, in English (e.g. "20 blocked requests within 5 minutes").</param>
/// <param name="Offence">The how-manieth ban of this address (each one lasts twice as long, up to the maximum).</param>
/// <param name="By">The administrator who banned it by hand; null for an automatic ban.</param>
public sealed record Ban(string Network, DateTimeOffset Since, DateTimeOffset Until, string Reason, int Offence, string? By)
{
    /// <summary>True for a ban an administrator made.</summary>
    public bool Manual => By is not null;
}

/// <summary>
/// The banned client addresses and the counts that lead to a ban (step 72). Memory-bounded and thread-safe; the request
/// path only does a dictionary lookup. An IPv4 address is banned by itself, an IPv6 address with its /64 network (a host
/// can use any address in its /64).
/// </summary>
/// <remarks>
/// Automatic bans: <see cref="AutoBanSettings.BlockedRequests"/> blocked requests within
/// <see cref="AutoBanSettings.WindowMinutes"/> start a ban of <see cref="AutoBanSettings.BanMinutes"/>; every next ban
/// of the same address lasts twice as long, up to <see cref="AutoBanSettings.MaxBanHours"/>. An address is forgiven (its
/// next ban is the first again) when a day passes after its last ban without a new one.
/// </remarks>
public sealed class BanList(TimeProvider time)
{
    /// <summary>Most bans at the same time; past that, a new automatic ban waits until older ones end.</summary>
    public const int MaxBans = 100_000;

    /// <summary>Most addresses whose blocked requests are counted; past that, the oldest counts are forgotten.</summary>
    public const int MaxTracked = 100_000;

    /// <summary>How long after its last ban ends an address is still a repeat offender.</summary>
    public static readonly TimeSpan ForgiveAfter = TimeSpan.FromDays(1);

    private readonly ConcurrentDictionary<UInt128, Ban> _bans = new();
    private readonly ConcurrentDictionary<UInt128, Tally> _tallies = new();
    private readonly ConcurrentDictionary<UInt128, Offender> _offenders = new();
    private readonly ConcurrentDictionary<UInt128, long> _protected = new();

    /// <summary>A ban started or was changed (to store it).</summary>
    public event Action<Ban>? Banned;

    /// <summary>A ban was lifted before it ended (to store it).</summary>
    public event Action<Ban>? Unbanned;

    /// <summary>Number of bans now (including ones that just ended and are not cleaned up yet).</summary>
    public int Count => _bans.Count;

    /// <summary>The key of an address: the IPv4 address, or the /64 network of an IPv6 address.</summary>
    public static UInt128 KeyOf(IPAddress address) => RateLimiter.ClientNetwork(address);

    /// <summary>What is banned for <paramref name="address"/>: the IPv4 address, or its IPv6 /64 network ("2001:db8:1:2::/64").</summary>
    public static string NetworkOf(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var ip = ClientIpResolver.Normalize(address);
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return ip.ToString();
        }

        var bytes = ip.GetAddressBytes();
        Array.Clear(bytes, 8, 8);
        return new IPAddress(bytes) + "/64";
    }

    /// <summary>The address (or the first address of the network) of <paramref name="network"/> as <see cref="NetworkOf"/> writes it.</summary>
    public static bool TryParseNetwork(string? network, out IPAddress address)
    {
        address = IPAddress.None;
        var text = network?.Trim() ?? string.Empty;
        if (text.EndsWith("/64", StringComparison.Ordinal))
        {
            text = text[..^3];
        }

        if (!StrictIpAddress.TryParse(text, out var parsed))
        {
            return false;
        }

        address = parsed;
        return true;
    }

    /// <summary>The ban of <paramref name="address"/> while it lasts; null when it is not banned.</summary>
    public Ban? Find(IPAddress address)
    {
        if (_bans.IsEmpty)
        {
            return null;
        }

        var key = KeyOf(address);
        if (!_bans.TryGetValue(key, out var ban))
        {
            return null;
        }

        if (ban.Until > time.GetUtcNow())
        {
            return ban;
        }

        _bans.TryRemove(KeyValuePair.Create(key, ban));
        return null;
    }

    /// <summary>Every ban that has not ended, the newest first.</summary>
    public IReadOnlyList<Ban> Active()
    {
        var now = time.GetUtcNow();
        return [.. _bans.Values.Where(b => b.Until > now).OrderByDescending(b => b.Since)];
    }

    /// <summary>
    /// Never bans <paramref name="address"/> automatically for <paramref name="duration"/> (an administrator signed in
    /// from it), and lifts an automatic ban of it.
    /// </summary>
    public void Protect(IPAddress address, TimeSpan duration)
    {
        ArgumentNullException.ThrowIfNull(address);
        var key = KeyOf(address);
        if (_protected.Count >= MaxTracked)
        {
            Prune(_protected, until => until < time.GetUtcNow().UtcTicks);
        }

        _protected[key] = (time.GetUtcNow() + duration).UtcTicks;
        if (_bans.TryGetValue(key, out var ban) && !ban.Manual && _bans.TryRemove(KeyValuePair.Create(key, ban)))
        {
            Unbanned?.Invoke(ban);
        }
    }

    /// <summary>True while <paramref name="address"/> is protected by <see cref="Protect"/>.</summary>
    public bool IsProtected(IPAddress address) =>
        _protected.TryGetValue(KeyOf(address), out var until) && until > time.GetUtcNow().UtcTicks;

    /// <summary>
    /// Counts a blocked request of <paramref name="address"/>; returns the ban it started, or null. Exempt addresses
    /// (<paramref name="isExempt"/>, and those protected by <see cref="Protect"/>) are never counted.
    /// </summary>
    public Ban? RecordBlocked(IPAddress address, AutoBanSettings settings, Func<IPAddress, bool> isExempt)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(isExempt);
        if (!settings.Enabled || IsProtected(address) || isExempt(address))
        {
            return null;
        }

        var key = KeyOf(address);
        var now = time.GetUtcNow();
        if (Find(address) is not null)
        {
            return null; // already banned: its requests are refused, not counted
        }

        if (_tallies.Count >= MaxTracked && !_tallies.ContainsKey(key))
        {
            Prune(_tallies, t => now.UtcTicks - t.Start > TimeSpan.FromMinutes(settings.WindowMinutes).Ticks);
            if (_tallies.Count >= MaxTracked)
            {
                _tallies.Clear();
            }
        }

        var tally = _tallies.GetOrAdd(key, _ => new Tally());
        bool reached;
        lock (tally)
        {
            if (now.UtcTicks - tally.Start > TimeSpan.FromMinutes(settings.WindowMinutes).Ticks)
            {
                tally.Start = now.UtcTicks;
                tally.Count = 0;
            }

            tally.Count++;
            reached = tally.Count >= settings.BlockedRequests;
            if (reached)
            {
                tally.Count = 0;
            }
        }

        if (!reached || _bans.Count >= MaxBans)
        {
            return null;
        }

        _tallies.TryRemove(key, out _);
        var offence = NextOffence(key, now);
        var minutes = Math.Min(settings.BanMinutes * Math.Pow(2, Math.Min(offence - 1, 20)), settings.MaxBanHours * 60.0);
        var ban = new Ban(
            NetworkOf(address), now, now.AddMinutes(minutes),
            $"{settings.BlockedRequests} blocked requests within {settings.WindowMinutes} minutes", offence, By: null);
        Remember(key, ban);
        return ban;
    }

    /// <summary>Bans <paramref name="address"/> by hand for <paramref name="duration"/>, replacing a ban it already has.</summary>
    public Ban BanNow(IPAddress address, TimeSpan duration, string reason, string by)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(by);
        var key = KeyOf(address);
        var now = time.GetUtcNow();
        var ban = new Ban(NetworkOf(address), now, now + duration, string.IsNullOrWhiteSpace(reason) ? "Banned by hand" : reason.Trim(), NextOffence(key, now), by);
        Remember(key, ban);
        return ban;
    }

    /// <summary>Lifts the ban of <paramref name="address"/>; returns it, or null when it was not banned.</summary>
    public Ban? Unban(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var key = KeyOf(address);
        if (!_bans.TryRemove(key, out var ban))
        {
            return null;
        }

        _tallies.TryRemove(key, out _);
        Unbanned?.Invoke(ban);
        return ban;
    }

    /// <summary>Takes over stored bans that have not ended (at start), without raising <see cref="Banned"/>.</summary>
    public void Restore(IEnumerable<Ban> bans)
    {
        ArgumentNullException.ThrowIfNull(bans);
        var now = time.GetUtcNow();
        foreach (var ban in bans)
        {
            if (ban.Until > now && TryParseNetwork(ban.Network, out var address) && _bans.Count < MaxBans)
            {
                var key = KeyOf(address);
                _bans[key] = ban;
                _offenders[key] = new Offender(ban.Offence, ban.Until);
            }
        }
    }

    /// <summary>
    /// Makes the bans here those of <paramref name="bans"/> (the standby of a high-availability pair takes over the
    /// primary's, step 74): new and changed ones are added, others lifted, with <see cref="Banned"/> and
    /// <see cref="Unbanned"/> raised so they are stored. Returns how many changed.
    /// </summary>
    public int Synchronize(IReadOnlyCollection<Ban> bans)
    {
        ArgumentNullException.ThrowIfNull(bans);
        var now = time.GetUtcNow();
        var wanted = new Dictionary<UInt128, Ban>();
        foreach (var ban in bans)
        {
            if (ban.Until > now && TryParseNetwork(ban.Network, out var address))
            {
                wanted[KeyOf(address)] = ban;
            }
        }

        var changed = 0;
        foreach (var (key, ban) in _bans)
        {
            if (!wanted.ContainsKey(key) && _bans.TryRemove(KeyValuePair.Create(key, ban)))
            {
                Unbanned?.Invoke(ban);
                changed++;
            }
        }

        foreach (var (key, ban) in wanted)
        {
            if (!_bans.TryGetValue(key, out var current) || current != ban)
            {
                if (_bans.Count >= MaxBans && current is null)
                {
                    break;
                }

                Remember(key, ban);
                changed++;
            }
        }

        return changed;
    }

    /// <summary>Removes ended bans and old counts (call now and then).</summary>
    public void Prune()
    {
        var now = time.GetUtcNow();
        Prune(_bans, b => b.Until <= now);
        Prune(_offenders, o => o.LastUntil + ForgiveAfter < now);
        Prune(_protected, until => until < now.UtcTicks);
    }

    private void Remember(UInt128 key, Ban ban)
    {
        _bans[key] = ban;
        _offenders[key] = new Offender(ban.Offence, ban.Until);
        Banned?.Invoke(ban);
    }

    private int NextOffence(UInt128 key, DateTimeOffset now) =>
        _offenders.TryGetValue(key, out var offender) && offender.LastUntil + ForgiveAfter > now ? offender.Count + 1 : 1;

    private static void Prune<TValue>(ConcurrentDictionary<UInt128, TValue> items, Func<TValue, bool> expired)
    {
        foreach (var (key, value) in items)
        {
            if (expired(value))
            {
                items.TryRemove(KeyValuePair.Create(key, value));
            }
        }
    }

    private sealed class Tally
    {
        public long Start = long.MinValue / 2;
        public int Count;
    }

    private sealed record Offender(int Count, DateTimeOffset LastUntil);
}
