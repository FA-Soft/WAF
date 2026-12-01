using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using FASoft.Waf.Core.Net;

namespace FASoft.Waf.Engine;

/// <summary>
/// The addresses of one IP list (step 70), as sorted, merged ranges: a lookup is a binary search (about 20 steps for
/// 500,000 entries, well under a microsecond) and allocates nothing. Immutable and thread-safe.
/// </summary>
public sealed class IpRangeSet
{
    private readonly uint[] _v4Starts;
    private readonly uint[] _v4Ends;
    private readonly UInt128[] _v6Starts;
    private readonly UInt128[] _v6Ends;

    private IpRangeSet(uint[] v4Starts, uint[] v4Ends, UInt128[] v6Starts, UInt128[] v6Ends, int entries, bool includeLocal)
    {
        _v4Starts = v4Starts;
        _v4Ends = v4Ends;
        _v6Starts = v6Starts;
        _v6Ends = v6Ends;
        Entries = entries;
        IncludeLocalAddresses = includeLocal;
    }

    /// <summary>An empty list.</summary>
    public static IpRangeSet Empty { get; } = new([], [], [], [], 0, false);

    /// <summary>How many addresses and ranges the list had (before merging).</summary>
    public int Entries { get; }

    /// <summary>Local and private addresses are matched too (see <see cref="FASoft.Waf.Core.Configuration.IpListSubscription.IncludeLocalAddresses"/>).</summary>
    public bool IncludeLocalAddresses { get; }

    /// <summary>Builds the set from parsed networks.</summary>
    public static IpRangeSet Create(IReadOnlyCollection<IPNetwork> networks, bool includeLocalAddresses)
    {
        ArgumentNullException.ThrowIfNull(networks);

        var v4 = new List<(uint Start, uint End)>();
        var v6 = new List<(UInt128 Start, UInt128 End)>();
        foreach (var network in networks)
        {
            var bytes = network.BaseAddress.GetAddressBytes();
            if (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork)
            {
                var start = BinaryPrimitives.ReadUInt32BigEndian(bytes);
                var size = network.PrefixLength == 0 ? uint.MaxValue : (1u << (32 - network.PrefixLength)) - 1;
                v4.Add((start, start | size));
            }
            else
            {
                var start = BinaryPrimitives.ReadUInt128BigEndian(bytes);
                var size = network.PrefixLength == 0 ? UInt128.MaxValue : (UInt128.One << (128 - network.PrefixLength)) - 1;
                v6.Add((start, start | size));
            }
        }

        var (v4Starts, v4Ends) = Merge(v4);
        var (v6Starts, v6Ends) = Merge(v6);
        return new IpRangeSet(v4Starts, v4Ends, v6Starts, v6Ends, networks.Count, includeLocalAddresses);
    }

    private static (T[] Starts, T[] Ends) Merge<T>(List<(T Start, T End)> ranges)
        where T : struct, System.Numerics.IBinaryInteger<T>, System.Numerics.IMinMaxValue<T>
    {
        ranges.Sort((a, b) => a.Start.CompareTo(b.Start));
        var starts = new List<T>(ranges.Count);
        var ends = new List<T>(ranges.Count);
        foreach (var (start, end) in ranges)
        {
            // Overlapping or adjacent to the previous range: extend it.
            if (ends.Count > 0 && (ends[^1].CompareTo(T.MaxValue) == 0 || start.CompareTo(ends[^1] + T.One) <= 0))
            {
                if (end.CompareTo(ends[^1]) > 0)
                {
                    ends[^1] = end;
                }

                continue;
            }

            starts.Add(start);
            ends.Add(end);
        }

        return ([.. starts], [.. ends]);
    }

    /// <summary>True when <paramref name="address"/> is on the list (IPv4-mapped IPv6 addresses as IPv4).</summary>
    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (!IncludeLocalAddresses && LocalAddress.IsLocal(address))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out var written))
        {
            return false;
        }

        return written == 4
            ? Find(_v4Starts, _v4Ends, BinaryPrimitives.ReadUInt32BigEndian(bytes))
            : Find(_v6Starts, _v6Ends, BinaryPrimitives.ReadUInt128BigEndian(bytes));
    }

    private static bool Find<T>(T[] starts, T[] ends, T value)
        where T : struct, IComparable<T>
    {
        // The last range that starts at or before the value.
        int low = 0, high = starts.Length - 1, found = -1;
        while (low <= high)
        {
            var middle = low + ((high - low) >> 1);
            if (starts[middle].CompareTo(value) <= 0)
            {
                found = middle;
                low = middle + 1;
            }
            else
            {
                high = middle - 1;
            }
        }

        return found >= 0 && value.CompareTo(ends[found]) <= 0;
    }
}

/// <summary>A parsed list: its networks, and how many lines could not be read.</summary>
public sealed record ParsedIpList(IReadOnlyList<IPNetwork> Networks, int InvalidLines, bool Truncated);

/// <summary>Reads IP lists in the plain-text format of Spamhaus, FireHOL, Tor and abuse.ch (step 70).</summary>
public static class IpListParser
{
    /// <summary>Most entries kept per list.</summary>
    public const int MaxEntries = 500_000;

    /// <summary>
    /// One address or range (CIDR) per line; <c>#</c> and <c>;</c> start a comment, and only the first word of a line
    /// counts (<c>1.2.3.0/24 ; SBL123</c>). Lines that are not an address or range are counted and skipped. At most
    /// <see cref="MaxEntries"/> entries are read.
    /// </summary>
    public static ParsedIpList Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        var networks = new List<IPNetwork>();
        var invalid = 0;
        foreach (var rawLine in text.AsSpan().EnumerateLines())
        {
            var line = rawLine;
            var comment = line.IndexOfAny('#', ';');
            if (comment >= 0)
            {
                line = line[..comment];
            }

            line = line.Trim();
            if (line.IsEmpty)
            {
                continue;
            }

            var space = line.IndexOfAny(' ', '\t');
            var word = (space >= 0 ? line[..space] : line).ToString();
            if (StrictCidr.TryParse(word, out var network))
            {
                if (networks.Count >= MaxEntries)
                {
                    return new ParsedIpList(networks, invalid, Truncated: true);
                }

                networks.Add(network);
            }
            else
            {
                invalid++;
            }
        }

        return new ParsedIpList(networks, invalid, Truncated: false);
    }
}

/// <summary>Where rules find the IP lists by name (step 70). The lists change in place when they are refreshed.</summary>
public interface IIpListSource
{
    /// <summary>The list of that name; null while it has not been downloaded (then nothing is on it).</summary>
    IpRangeSet? Find(string name);
}

/// <summary>
/// The IP lists in use, swapped as a whole when one is refreshed (off the request path). Rules read it on every
/// request, so a refreshed list takes effect without a new engine.
/// </summary>
public sealed class IpListHolder : IIpListSource
{
    private volatile Dictionary<string, IpRangeSet> _lists = new(StringComparer.Ordinal);

    public IReadOnlyDictionary<string, IpRangeSet> Lists => _lists;

    public IpRangeSet? Find(string name) => _lists.TryGetValue(name, out var set) ? set : null;

    /// <summary>Replaces the lists.</summary>
    public void Set(IReadOnlyDictionary<string, IpRangeSet> lists) =>
        _lists = new Dictionary<string, IpRangeSet>(lists, StringComparer.Ordinal);

    /// <summary>Replaces (or adds) one list.</summary>
    public void Set(string name, IpRangeSet set)
    {
        var copy = new Dictionary<string, IpRangeSet>(_lists, StringComparer.Ordinal) { [name] = set };
        _lists = copy;
    }
}
