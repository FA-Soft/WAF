using System.Collections.Concurrent;

namespace FASoft.Waf.Engine;

/// <summary>One second of live traffic, as sent to the dashboards.</summary>
/// <param name="Second">The second, in Unix seconds (UTC); requests are counted in the second they completed.</param>
/// <param name="Route">The route the snapshot is narrowed to; null for all traffic.</param>
/// <param name="Total">Requests completed in that second.</param>
/// <param name="Good">Of which good.</param>
/// <param name="Bad">Of which bad.</param>
/// <param name="Failed">Of which failed.</param>
/// <param name="Kinds">Requests per kind and name (rule, attack category, rate limit), most first.</param>
/// <param name="TopSources">The sources with the most bad requests in the last minute, most first.</param>
/// <param name="Window">The breakdowns of the last <see cref="LiveTraffic.Window"/> (the Performance page's pie charts); null when not built.</param>
/// <param name="Totals">The request log's and the traffic counts' totals since the start (the dashboard's cards); null when not sent.</param>
public sealed record LiveTrafficSnapshot(
    long Second, string? Route, long Total, long Good, long Bad, long Failed, IReadOnlyList<LiveKindCount> Kinds, IReadOnlyList<LiveSourceCount> TopSources,
    LiveBreakdown? Window = null, LiveTotals? Totals = null);

/// <summary>
/// The totals since the gateway started, sent with the newest second so the dashboard's Request log and Traffic counts
/// cards update every second too. Each is null when that store is switched off.
/// </summary>
public sealed record LiveTotals(RequestLogStatistics? Log, RequestMetricsStatistics? Counts);

/// <summary>
/// The traffic of the last <see cref="LiveTraffic.Window"/>, broken down like the Performance page's history: by the
/// country of the client, by kind, and the bad requests by source, network, source country and requested destination.
/// Each list is most first and at most <see cref="LiveTraffic.TopRows"/> long; the totals include what is left out.
/// </summary>
/// <param name="Seconds">How many seconds it covers.</param>
/// <param name="Origins">All requests by the country of the client (a code, "unknown" or "local"), good, bad and failed.</param>
/// <param name="Kinds">All requests by kind and name.</param>
public sealed record LiveBreakdown(
    int Seconds,
    IReadOnlyList<LiveOrigin> Origins,
    IReadOnlyList<LiveKindCount> Kinds,
    IReadOnlyList<LiveSourceCount> Sources,
    long SourceTotal,
    IReadOnlyList<LiveSourceCount> Networks,
    long NetworkTotal,
    IReadOnlyList<LiveSourceCount> Countries,
    long CountryTotal,
    IReadOnlyList<LiveSourceCount> Destinations,
    long DestinationTotal)
{
    public static LiveBreakdown Empty { get; } = new(0, [], [], [], 0, [], 0, [], 0, [], 0);
}

/// <summary>Requests from one country (or "unknown", "local") in the live window, by outcome.</summary>
public sealed record LiveOrigin(string Country, long Good, long Bad, long Failed);

/// <summary>Requests of one kind and name in a live snapshot.</summary>
public sealed record LiveKindCount(TrafficKind Kind, TrafficOutcome Outcome, string Name, long Count);

/// <summary>Bad requests from one source in the last minute.</summary>
public sealed record LiveSourceCount(string Source, long Count);

/// <summary>Bad requests from one source on one route within one second.</summary>
public sealed record LiveSourceHit(long Second, string Source, string Route, long Count);

/// <summary>
/// Counts requests per second for the live dashboards, but only while someone watches
/// (<see cref="AddWatcher"/>): with no dashboard open, nothing is kept for them. Adding is lock-free, like
/// <see cref="TrafficCounter"/>.
/// </summary>
/// <remarks>
/// The breakdowns of the last <see cref="Window"/> (countries, kinds, sources, destinations) are kept always, so a
/// Performance page opened in Live shows the last minutes at once: a few counts per request, per second, with the
/// seconds older than the window removed every second (<see cref="TrimWindow"/>) and a limit on the number of counts.
/// </remarks>
public sealed class LiveTraffic(TimeProvider time)
{
    /// <summary>Sources shown in a snapshot.</summary>
    public const int TopSources = 10;

    /// <summary>Rows of each breakdown of the live window.</summary>
    public const int TopRows = 20;

    /// <summary>The period the top sources are counted over.</summary>
    public static readonly TimeSpan SourceWindow = TimeSpan.FromMinutes(1);

    /// <summary>The period the breakdowns are counted over: the live chart's five minutes.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(5);

    private const int MaxCells = 20_000;
    private const int MaxSourceCells = 20_000;
    private const int MaxWindowCells = 100_000;

    private readonly ConcurrentDictionary<CountKey, TrafficCounter.Cell> _counts = new();
    private readonly ConcurrentDictionary<SourceKey, TrafficCounter.Cell> _sources = new();
    private readonly ConcurrentDictionary<WindowKey, TrafficCounter.Cell> _window = new();
    private int _watchers;
    private int _countCells;
    private int _sourceCells;
    private int _windowCells;

    /// <summary>True while at least one dashboard watches.</summary>
    public bool IsWatched => Volatile.Read(ref _watchers) > 0;

    public void AddWatcher() => Interlocked.Increment(ref _watchers);

    public void RemoveWatcher()
    {
        if (Interlocked.Decrement(ref _watchers) <= 0)
        {
            Interlocked.Exchange(ref _watchers, 0);
            Clear(); // nobody watches: forget what was counted
        }
    }

    /// <summary>
    /// Counts a completed request: in the live window always, per second only if someone watches. Never blocks or
    /// throws. <paramref name="origin"/>: the client's country code, <see cref="TrafficCounter.LocalCountry"/> or
    /// <see cref="TrafficCounter.UnknownCountry"/>; null takes the entry's country, else unknown.
    /// </summary>
    public void Record(RequestLogEntry entry, bool failed, string? origin = null)
    {
        if (entry is null)
        {
            return;
        }

        var second = time.GetUtcNow().ToUnixTimeSeconds();
        var (kind, name) = TrafficClassifier.Classify(entry, failed);
        var route = TrafficClassifier.Name(entry.RouteName);
        RecordWindow(second, route, kind, name, entry, origin ?? entry.Country ?? TrafficCounter.UnknownCountry);
        if (!IsWatched)
        {
            return;
        }

        TrafficCounter.Increment(_counts, new CountKey(second, kind, name, route), ref _countCells, MaxCells);
        if (TrafficClassifier.OutcomeOf(kind) == TrafficOutcome.Bad
            && !TrafficCounter.Increment(_sources, new SourceKey(second, entry.ClientIp, route), ref _sourceCells, MaxSourceCells))
        {
            TrafficCounter.Increment(_sources, new SourceKey(second, TrafficCounter.OtherSource, route), ref _sourceCells, int.MaxValue);
        }
    }

    /// <summary>Takes the counts of the seconds before <paramref name="beforeSecond"/>.</summary>
    public (List<TrafficCount> Counts, List<LiveSourceHit> Sources) TakeCompleted(long beforeSecond)
    {
        var counts = new List<TrafficCount>();
        foreach (var key in _counts.Keys)
        {
            if (key.Second < beforeSecond && TrafficCounter.Take(_counts, key, ref _countCells) is { } value)
            {
                counts.Add(new TrafficCount(key.Second, key.Kind, key.Name, key.Route, value));
            }
        }

        var sources = new List<LiveSourceHit>();
        foreach (var key in _sources.Keys)
        {
            if (key.Second < beforeSecond && TrafficCounter.Take(_sources, key, ref _sourceCells) is { } value)
            {
                sources.Add(new LiveSourceHit(key.Second, key.Source, key.Route, value));
            }
        }

        return (counts, sources);
    }

    /// <summary>
    /// The snapshot of <paramref name="second"/>, from that second's <paramref name="counts"/> and the
    /// <paramref name="sources"/> of the last minute; narrowed to <paramref name="route"/> unless it is null.
    /// </summary>
    public static LiveTrafficSnapshot Build(long second, string? route, IEnumerable<TrafficCount> counts, IEnumerable<LiveSourceHit> sources, LiveBreakdown? window = null)
    {
        ArgumentNullException.ThrowIfNull(counts);
        ArgumentNullException.ThrowIfNull(sources);

        var mine = counts.Where(c => c.BucketStart == second && (route is null || c.Route == route)).ToList();
        long Sum(TrafficOutcome outcome) => mine.Where(c => c.Outcome == outcome).Sum(c => c.Count);

        var kinds = mine
            .GroupBy(c => (c.Kind, c.Name))
            .Select(g => new LiveKindCount(g.Key.Kind, TrafficClassifier.OutcomeOf(g.Key.Kind), g.Key.Name, g.Sum(c => c.Count)))
            .OrderByDescending(k => k.Count)
            .ThenBy(k => k.Kind)
            .ThenBy(k => k.Name, StringComparer.Ordinal)
            .ToList();

        var top = sources
            .Where(s => s.Second > second - (long)SourceWindow.TotalSeconds && s.Second <= second && (route is null || s.Route == route))
            .GroupBy(s => s.Source, StringComparer.Ordinal)
            .Select(g => new LiveSourceCount(g.Key, g.Sum(s => s.Count)))
            .Where(s => s.Source != TrafficCounter.OtherSource)
            .OrderByDescending(s => s.Count)
            .ThenBy(s => s.Source, StringComparer.Ordinal)
            .Take(TopSources)
            .ToList();

        return new LiveTrafficSnapshot(second, route, mine.Sum(c => c.Count), Sum(TrafficOutcome.Good), Sum(TrafficOutcome.Bad), Sum(TrafficOutcome.Failed), kinds, top, window);
    }

    private void RecordWindow(long second, string route, TrafficKind kind, string name, RequestLogEntry entry, string origin)
    {
        Add(new WindowKey(second, route, WindowPart.Origin, origin, kind));
        Add(new WindowKey(second, route, WindowPart.Kind, name, kind));
        if (TrafficClassifier.OutcomeOf(kind) != TrafficOutcome.Bad)
        {
            return;
        }

        Add(new WindowKey(second, route, WindowPart.Source, entry.ClientIp, kind));
        if (TrafficClassifier.Network(entry.ClientIp) is { } network)
        {
            Add(new WindowKey(second, route, WindowPart.Network, network, kind));
        }

        Add(new WindowKey(second, route, WindowPart.Destination, TrafficClassifier.Destination(entry), kind));

        void Add(WindowKey key)
        {
            if (!TrafficCounter.Increment(_window, key, ref _windowCells, MaxWindowCells))
            {
                // Very many values at once (a distributed attack, a scan): the request is still counted, as "other".
                TrafficCounter.Increment(_window, key with { Value = TrafficCounter.OtherSource }, ref _windowCells, int.MaxValue);
            }
        }
    }

    /// <summary>Removes the seconds older than the window before <paramref name="now"/> (Unix seconds).</summary>
    public void TrimWindow(long now)
    {
        var oldest = now - (long)Window.TotalSeconds;
        foreach (var key in _window.Keys)
        {
            if (key.Second <= oldest)
            {
                TrafficCounter.Take(_window, key, ref _windowCells);
            }
        }
    }

    /// <summary>
    /// The breakdowns of the window that ends with <paramref name="now"/> (Unix seconds, included), narrowed to
    /// <paramref name="route"/> unless it is null.
    /// </summary>
    public LiveBreakdown Breakdown(long now, string? route)
    {
        var oldest = now - (long)Window.TotalSeconds;
        var origins = new Dictionary<string, (long Good, long Bad, long Failed)>(StringComparer.Ordinal);
        var kinds = new Dictionary<(TrafficKind, string), long>();
        var parts = new Dictionary<WindowPart, Dictionary<string, long>>
        {
            [WindowPart.Source] = new(StringComparer.Ordinal),
            [WindowPart.Network] = new(StringComparer.Ordinal),
            [WindowPart.Destination] = new(StringComparer.Ordinal),
        };
        var countries = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var (key, cell) in _window)
        {
            var value = Volatile.Read(ref cell.Value);
            if (value <= 0 || key.Second <= oldest || key.Second > now || (route is not null && key.Route != route))
            {
                continue;
            }

            var outcome = TrafficClassifier.OutcomeOf(key.Kind);
            switch (key.Part)
            {
                case WindowPart.Origin:
                    var (good, bad, failed) = origins.GetValueOrDefault(key.Value);
                    origins[key.Value] = outcome switch
                    {
                        TrafficOutcome.Good => (good + value, bad, failed),
                        TrafficOutcome.Bad => (good, bad + value, failed),
                        _ => (good, bad, failed + value),
                    };
                    if (outcome == TrafficOutcome.Bad && TrafficCounter.IsCountryCode(key.Value))
                    {
                        countries[key.Value] = countries.GetValueOrDefault(key.Value) + value;
                    }

                    break;
                case WindowPart.Kind:
                    kinds[(key.Kind, key.Value)] = kinds.GetValueOrDefault((key.Kind, key.Value)) + value;
                    break;
                default:
                    var counts = parts[key.Part];
                    counts[key.Value] = counts.GetValueOrDefault(key.Value) + value;
                    break;
            }
        }

        static (IReadOnlyList<LiveSourceCount> Top, long Total) Top(Dictionary<string, long> counts) =>
            ([.. counts.Where(c => c.Key != TrafficCounter.OtherSource)
                .OrderByDescending(c => c.Value).ThenBy(c => c.Key, StringComparer.Ordinal)
                .Take(TopRows)
                .Select(c => new LiveSourceCount(c.Key, c.Value))],
             counts.Values.Sum());

        var (sources, sourceTotal) = Top(parts[WindowPart.Source]);
        var (networks, networkTotal) = Top(parts[WindowPart.Network]);
        var (destinations, destinationTotal) = Top(parts[WindowPart.Destination]);
        var (topCountries, countryTotal) = Top(countries);
        return new LiveBreakdown(
            (int)Window.TotalSeconds,
            [.. origins.Select(o => new LiveOrigin(o.Key, o.Value.Good, o.Value.Bad, o.Value.Failed))
                .OrderByDescending(o => o.Good + o.Bad + o.Failed).ThenBy(o => o.Country, StringComparer.Ordinal)],
            [.. kinds.Select(k => new LiveKindCount(k.Key.Item1, TrafficClassifier.OutcomeOf(k.Key.Item1), k.Key.Item2, k.Value))
                .OrderByDescending(k => k.Count).ThenBy(k => k.Kind).ThenBy(k => k.Name, StringComparer.Ordinal)],
            sources, sourceTotal, networks, networkTotal, topCountries, countryTotal, destinations, destinationTotal);
    }

    private void Clear()
    {
        foreach (var key in _counts.Keys)
        {
            TrafficCounter.Take(_counts, key, ref _countCells);
        }

        foreach (var key in _sources.Keys)
        {
            TrafficCounter.Take(_sources, key, ref _sourceCells);
        }
    }

    private readonly record struct CountKey(long Second, TrafficKind Kind, string Name, string Route);

    private readonly record struct SourceKey(long Second, string Source, string Route);

    private enum WindowPart
    {
        Origin,
        Kind,
        Source,
        Network,
        Destination,
    }

    private readonly record struct WindowKey(long Second, string Route, WindowPart Part, string Value, TrafficKind Kind);
}
