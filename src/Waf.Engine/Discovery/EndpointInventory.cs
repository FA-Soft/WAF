using System.Text.Json;

namespace FASoft.Waf.Engine.Discovery;

/// <summary>A query parameter of an endpoint: in how many calls it was there, the types of its values, and whether its name is sensitive.</summary>
public sealed class ParameterData
{
    public long Count { get; set; }

    public ValueTypes Types { get; set; }

    public string? Sensitive { get; set; }
}

/// <summary>
/// What the gateway learned about one endpoint (method and path template) of a route (step 82): counts, names and
/// types only. Stored as JSON in <c>discovery.db</c>.
/// </summary>
public sealed class EndpointData
{
    public string Method { get; set; } = string.Empty;

    public string Template { get; set; } = string.Empty;

    public DateTimeOffset FirstSeen { get; set; }

    public DateTimeOffset LastSeen { get; set; }

    public long Calls { get; set; }

    /// <summary>Calls answered 4xx (other than 404 and 405, which are not learned).</summary>
    public long ClientErrors { get; set; }

    /// <summary>Calls answered 5xx.</summary>
    public long ServerErrors { get; set; }

    public long WithCredentials { get; set; }

    public long WithoutCredentials { get; set; }

    public Dictionary<int, long> Statuses { get; set; } = [];

    public Dictionary<string, long> RequestTypes { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, long> ResponseTypes { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, ParameterData> Query { get; set; } = new(StringComparer.Ordinal);

    /// <summary>The template's parameters with the kinds of values seen (<see cref="SegmentKind"/>), in order.</summary>
    public Dictionary<string, SegmentKind> PathParameters { get; set; } = new(StringComparer.Ordinal);

    public ShapeData? RequestShape { get; set; }

    /// <summary>The shape of successful (2xx) JSON responses.</summary>
    public ShapeData? ResponseShape { get; set; }

    /// <summary>The client networks that called it most (at most <see cref="EndpointInventory.MaxSources"/>), with their calls.</summary>
    public Dictionary<string, long> Sources { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Calls per day (days since 1970-01-01, UTC), for the retention period.</summary>
    public Dictionary<int, long> Days { get; set; } = [];

    /// <summary>The route's API contract has it; null when the route had no contract at the last call.</summary>
    public bool? InContract { get; set; }

    /// <summary>The contract marks it deprecated.</summary>
    public bool Deprecated { get; set; }

    /// <summary>An admin marked it as reviewed: its notices are gone.</summary>
    public bool Reviewed { get; set; }

    /// <summary>When it appeared on a route whose API is marked stable (a notice until reviewed).</summary>
    public DateTimeOffset? NewOnStableAt { get; set; }

    /// <summary>When a call without credentials got a 2xx answer from it, while it normally gets credentials.</summary>
    public DateTimeOffset? UnexpectedAnonymousAt { get; set; }

    /// <summary>Some calls had credentials and some had none.</summary>
    public bool MixedCredentials => WithCredentials > 0 && WithoutCredentials > 0;

    /// <summary>A parameter, property or value of it looks like personal data or a secret.</summary>
    public bool HasSensitiveData =>
        Query.Values.Any(p => p.Sensitive is not null)
        || RequestShape?.Properties.Values.Any(p => p.Sensitive is not null) == true
        || ResponseShape?.Properties.Values.Any(p => p.Sensitive is not null) == true;

    /// <summary>A deep copy (through JSON).</summary>
    public EndpointData Clone() => JsonSerializer.Deserialize<EndpointData>(JsonSerializer.SerializeToUtf8Bytes(this))!;

    /// <summary>Adds what <paramref name="other"/> learned (two templates merged into one).</summary>
    public void MergeFrom(EndpointData other)
    {
        ArgumentNullException.ThrowIfNull(other);
        FirstSeen = other.FirstSeen < FirstSeen ? other.FirstSeen : FirstSeen;
        LastSeen = other.LastSeen > LastSeen ? other.LastSeen : LastSeen;
        Calls += other.Calls;
        ClientErrors += other.ClientErrors;
        ServerErrors += other.ServerErrors;
        WithCredentials += other.WithCredentials;
        WithoutCredentials += other.WithoutCredentials;
        Add(Statuses, other.Statuses);
        Add(RequestTypes, other.RequestTypes);
        Add(ResponseTypes, other.ResponseTypes);
        Add(Days, other.Days);
        foreach (var (name, source) in other.Sources)
        {
            EndpointInventory.AddSource(Sources, name, source);
        }

        foreach (var (name, parameter) in other.Query)
        {
            if (Query.TryGetValue(name, out var mine))
            {
                mine.Count += parameter.Count;
                mine.Types |= parameter.Types;
                mine.Sensitive ??= parameter.Sensitive;
            }
            else if (Query.Count < EndpointInventory.MaxQueryParameters)
            {
                Query[name] = new ParameterData { Count = parameter.Count, Types = parameter.Types, Sensitive = parameter.Sensitive };
            }
        }

        RequestShape = MergeShape(RequestShape, other.RequestShape);
        ResponseShape = MergeShape(ResponseShape, other.ResponseShape);
        InContract ??= other.InContract;
        Deprecated |= other.Deprecated;
        Reviewed &= other.Reviewed;
        NewOnStableAt ??= other.NewOnStableAt;
        UnexpectedAnonymousAt ??= other.UnexpectedAnonymousAt;

        static void Add<TKey>(Dictionary<TKey, long> to, Dictionary<TKey, long> from)
            where TKey : notnull
        {
            foreach (var (key, count) in from)
            {
                to[key] = to.GetValueOrDefault(key) + count;
            }
        }

        static ShapeData? MergeShape(ShapeData? mine, ShapeData? theirs)
        {
            if (theirs is null)
            {
                return mine;
            }

            mine ??= new ShapeData();
            JsonShapes.Merge(mine, theirs);
            return mine;
        }
    }
}

/// <summary>Something API discovery reports (step 82): on the dashboard and to the alert webhooks.</summary>
public enum DiscoveryEventKind
{
    /// <summary>A new endpoint on a route whose API is marked stable.</summary>
    NewEndpoint,

    /// <summary>A call without credentials got a 2xx answer from an endpoint that normally gets credentials.</summary>
    UnexpectedAnonymous,
}

public sealed record DiscoveryEvent(DiscoveryEventKind Kind, string Route, string Method, string Template, DateTimeOffset Time);

/// <summary>The endpoints of one route, for the inventory page.</summary>
/// <param name="Dropped">Requests not learned because the route has as many endpoints as allowed.</param>
public sealed record RouteInventory(string Route, int Endpoints, long Dropped);

/// <summary>An endpoint that is stored, and changed or removed since the last write.</summary>
public sealed record EndpointKey(string Route, string Method, string Template);

/// <summary>
/// The API inventory in memory (step 82): per route a tree of path segments whose leaves are the endpoints (method and
/// template). Observations are added by one background writer; pages read copies. Bounded: at most
/// <c>maxEndpointsPerRoute</c> endpoints and four times as many tree nodes per route, so a scan of random paths cannot
/// grow it; what does not fit is counted as dropped.
/// </summary>
public sealed class EndpointInventory(int maxEndpointsPerRoute, int retentionDays)
{
    public const int MaxSources = 10;
    public const int MaxQueryParameters = 100;
    public const int MaxMediaTypes = 10;
    public const int MaxStatuses = 30;

    /// <summary>Calls with credentials an endpoint must have had (and none without) before a call without them is reported.</summary>
    public const int AuthenticatedThreshold = 20;

    private readonly Lock _lock = new();
    private readonly Dictionary<string, RouteTree> _routes = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<EndpointKey> _removed = [];

    public int MaxEndpointsPerRoute => maxEndpointsPerRoute;

    public int RetentionDays => retentionDays;

    /// <summary>Learns from one observation; returns what is to be reported (usually nothing).</summary>
    public IReadOnlyList<DiscoveryEvent> Add(ApiObservation observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        if (observation.Status is 404 or 405 || PathTemplates.Segments(observation.Path) is not { } segments)
        {
            return []; // the API says the endpoint does not exist, or a static file
        }

        lock (_lock)
        {
            if (!_routes.TryGetValue(observation.Route, out var tree))
            {
                tree = new RouteTree(observation.Route);
                _routes[observation.Route] = tree;
            }

            var node = tree.Root;
            var kinds = new List<SegmentKind>();
            for (var i = 0; i < segments.Length; i++)
            {
                node = Child(tree, node, segments[i], i, kinds);
                if (node is null)
                {
                    tree.Dropped++;
                    return [];
                }
            }

            var method = observation.Method.ToUpperInvariant();
            node.Endpoints ??= new Dictionary<string, EndpointRecord>(StringComparer.Ordinal);
            var events = new List<DiscoveryEvent>(0);
            if (!node.Endpoints.TryGetValue(method, out var record))
            {
                if (tree.EndpointCount >= maxEndpointsPerRoute)
                {
                    tree.Dropped++;
                    return [];
                }

                record = new EndpointRecord(node, new EndpointData { Method = method, FirstSeen = observation.Time, LastSeen = observation.Time });
                node.Endpoints[method] = record;
                if (observation.Stable && tree.EndpointCount > 0)
                {
                    record.Data.NewOnStableAt = observation.Time;
                    events.Add(new DiscoveryEvent(DiscoveryEventKind.NewEndpoint, tree.Route, method, Template(node), observation.Time));
                }

                tree.EndpointCount++;
            }

            Learn(record.Data, observation);
            record.AddKinds(kinds);
            var data = record.Data;
            if (!observation.HasCredentials && observation.Status is >= 200 and < 300 && data.WithoutCredentials == 1
                && data.WithCredentials >= AuthenticatedThreshold && data.UnexpectedAnonymousAt is null)
            {
                data.UnexpectedAnonymousAt = observation.Time;
                data.Reviewed = false;
                events.Add(new DiscoveryEvent(DiscoveryEventKind.UnexpectedAnonymous, tree.Route, method, Template(node), observation.Time));
            }

            record.Dirty = true;
            return events;
        }
    }

    /// <summary>Puts an endpoint read from <c>discovery.db</c> back (at start).</summary>
    public void Load(string route, EndpointData data)
    {
        ArgumentNullException.ThrowIfNull(route);
        ArgumentNullException.ThrowIfNull(data);
        lock (_lock)
        {
            if (!_routes.TryGetValue(route, out var tree))
            {
                tree = new RouteTree(route);
                _routes[route] = tree;
            }

            var node = tree.Root;
            foreach (var segment in data.Template.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                if (segment.StartsWith('{') && segment.EndsWith('}'))
                {
                    var name = segment[1..^1].TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9');
                    node.Param ??= tree.NewNode(node, null, name);
                    node = node.Param;
                    node.Folded |= name == "name";
                    node.Kinds |= data.PathParameters.GetValueOrDefault(segment[1..^1]);
                }
                else
                {
                    node.Literals ??= new Dictionary<string, Node>(StringComparer.Ordinal);
                    if (!node.Literals.TryGetValue(segment, out var child))
                    {
                        child = tree.NewNode(node, segment, null);
                        node.Literals[segment] = child;
                    }

                    node = child;
                }
            }

            node.Endpoints ??= new Dictionary<string, EndpointRecord>(StringComparer.Ordinal);
            if (node.Endpoints.TryGetValue(data.Method, out var existing))
            {
                existing.Data.MergeFrom(data);
                _removed.Add(new EndpointKey(route, data.Method, data.Template));
                existing.Dirty = true;
                return;
            }

            node.Endpoints[data.Method] = new EndpointRecord(node, data) { PersistedTemplate = data.Template, Kinds = [.. data.PathParameters.Values] };
            tree.EndpointCount++;
        }
    }

    /// <summary>The endpoints changed and removed since the last call, to write to <c>discovery.db</c>.</summary>
    public (IReadOnlyList<(string Route, EndpointData Data)> Changed, IReadOnlyList<EndpointKey> Removed) TakeChanges()
    {
        lock (_lock)
        {
            var changed = new List<(string, EndpointData)>();
            foreach (var tree in _routes.Values)
            {
                foreach (var record in Records(tree.Root).Where(r => r.Dirty))
                {
                    var template = Template(record.Node);
                    if (record.PersistedTemplate is { } old && old != template)
                    {
                        _removed.Add(new EndpointKey(tree.Route, record.Data.Method, old));
                    }

                    record.Data.Template = template;
                    record.Data.PathParameters = PathParameters(record);
                    record.PersistedTemplate = template;
                    record.Dirty = false;
                    changed.Add((tree.Route, record.Data.Clone()));
                }
            }

            var removed = _removed.Distinct().Where(k => !changed.Exists(c => string.Equals(c.Item1, k.Route, StringComparison.OrdinalIgnoreCase)
                && c.Item2.Method == k.Method && c.Item2.Template == k.Template)).ToList();
            _removed.Clear();
            return (changed, removed);
        }
    }

    /// <summary>The routes with an inventory.</summary>
    public IReadOnlyList<RouteInventory> Routes()
    {
        lock (_lock)
        {
            return [.. _routes.Values.Select(t => new RouteInventory(t.Route, t.EndpointCount, t.Dropped)).OrderBy(r => r.Route, StringComparer.OrdinalIgnoreCase)];
        }
    }

    /// <summary>Copies of the endpoints of <paramref name="route"/>, by template and method.</summary>
    public IReadOnlyList<EndpointData> Endpoints(string route)
    {
        lock (_lock)
        {
            if (!_routes.TryGetValue(route, out var tree))
            {
                return [];
            }

            return [.. Records(tree.Root).Select(Snapshot).OrderBy(e => e.Template, StringComparer.Ordinal).ThenBy(e => e.Method, StringComparer.Ordinal)];
        }
    }

    /// <summary>A copy of one endpoint; null when it is not (or no longer) in the inventory.</summary>
    public EndpointData? Endpoint(string route, string method, string template)
    {
        lock (_lock)
        {
            return Find(route, method, template) is { } record ? Snapshot(record) : null;
        }
    }

    /// <summary>Marks an endpoint as reviewed (its notices go away); false when it is not in the inventory.</summary>
    public bool MarkReviewed(string route, string method, string template)
    {
        lock (_lock)
        {
            if (Find(route, method, template) is not { } record)
            {
                return false;
            }

            record.Data.Reviewed = true;
            record.Dirty = true;
            return true;
        }
    }

    /// <summary>Forgets everything learned about <paramref name="route"/>; its stored endpoints are removed at the next write.</summary>
    public void Forget(string route)
    {
        lock (_lock)
        {
            if (_routes.Remove(route, out var tree))
            {
                foreach (var record in Records(tree.Root).Where(r => r.PersistedTemplate is not null))
                {
                    _removed.Add(new EndpointKey(tree.Route, record.Data.Method, record.PersistedTemplate!));
                }
            }
        }
    }

    /// <summary>Removes endpoints not called within the retention period, and days older than it; returns how many endpoints.</summary>
    public int Prune(DateTimeOffset now)
    {
        var oldest = now.AddDays(-retentionDays);
        var oldestDay = Day(oldest);
        var count = 0;
        lock (_lock)
        {
            foreach (var tree in _routes.Values)
            {
                foreach (var record in Records(tree.Root).ToList())
                {
                    if (record.Data.LastSeen < oldest)
                    {
                        record.Node.Endpoints!.Remove(record.Data.Method);
                        tree.EndpointCount--;
                        count++;
                        if (record.PersistedTemplate is { } template)
                        {
                            _removed.Add(new EndpointKey(tree.Route, record.Data.Method, template));
                        }
                    }
                    else if (record.Data.Days.Keys.Any(d => d < oldestDay))
                    {
                        foreach (var day in record.Data.Days.Keys.Where(d => d < oldestDay).ToList())
                        {
                            record.Data.Days.Remove(day);
                        }

                        record.Dirty = true;
                    }
                }

                RemoveEmpty(tree, tree.Root);
            }
        }

        return count;
    }

    /// <summary>The day number (days since 1970-01-01, UTC) of a moment.</summary>
    public static int Day(DateTimeOffset time) => (int)(time.ToUnixTimeSeconds() / 86_400);

    /// <summary>Adds calls of a source, keeping the <see cref="MaxSources"/> busiest (space-saving: a new one replaces the least).</summary>
    internal static void AddSource(Dictionary<string, long> sources, string network, long calls)
    {
        if (sources.TryGetValue(network, out var known))
        {
            sources[network] = known + calls;
            return;
        }

        if (sources.Count < MaxSources)
        {
            sources[network] = calls;
            return;
        }

        var least = sources.MinBy(s => s.Value);
        sources.Remove(least.Key);
        sources[network] = least.Value + calls;
    }

    private void Learn(EndpointData data, ApiObservation observation)
    {
        data.Calls++;
        data.FirstSeen = observation.Time < data.FirstSeen ? observation.Time : data.FirstSeen;
        data.LastSeen = observation.Time > data.LastSeen ? observation.Time : data.LastSeen;
        if (observation.Status >= 500)
        {
            data.ServerErrors++;
        }
        else if (observation.Status >= 400)
        {
            data.ClientErrors++;
        }

        if (observation.HasCredentials)
        {
            data.WithCredentials++;
        }
        else
        {
            data.WithoutCredentials++;
        }

        if (data.Statuses.ContainsKey(observation.Status) || data.Statuses.Count < MaxStatuses)
        {
            data.Statuses[observation.Status] = data.Statuses.GetValueOrDefault(observation.Status) + 1;
        }

        Count(data.RequestTypes, observation.RequestType);
        Count(data.ResponseTypes, observation.ResponseType);
        foreach (var (name, type) in observation.Query)
        {
            if (!data.Query.TryGetValue(name, out var parameter))
            {
                if (data.Query.Count >= MaxQueryParameters)
                {
                    continue;
                }

                parameter = new ParameterData { Sensitive = JsonShapes.Name(name) };
                data.Query[name] = parameter;
            }

            parameter.Count++;
            parameter.Types |= type;
        }

        if (observation.Network is { } network)
        {
            AddSource(data.Sources, network, 1);
        }

        var day = Day(observation.Time);
        data.Days[day] = data.Days.GetValueOrDefault(day) + 1;
        if (data.Days.Count > retentionDays + 1)
        {
            data.Days.Remove(data.Days.Keys.Min());
        }

        if (observation.InContract is { } inContract)
        {
            data.InContract = inContract;
            data.Deprecated = observation.Deprecated;
        }

        if (observation.RequestJson is { } request)
        {
            data.RequestShape ??= new ShapeData();
            JsonShapes.Learn(data.RequestShape, request);
        }

        if (observation.ResponseJson is { } response && observation.Status is >= 200 and < 300)
        {
            data.ResponseShape ??= new ShapeData();
            JsonShapes.Learn(data.ResponseShape, response);
        }

        static void Count(Dictionary<string, long> types, string? type)
        {
            if (type is { Length: > 0 and <= 100 } && (types.ContainsKey(type) || types.Count < MaxMediaTypes))
            {
                types[type] = types.GetValueOrDefault(type) + 1;
            }
        }
    }

    /// <summary>The child of <paramref name="node"/> for <paramref name="segment"/>, made when needed; null when the route has no room for it.</summary>
    private Node? Child(RouteTree tree, Node node, string segment, int depth, List<SegmentKind> kinds)
    {
        var kind = PathTemplates.Classify(segment);
        if (kind != SegmentKind.Literal)
        {
            if (node.Param is null)
            {
                if (!tree.HasRoom(maxEndpointsPerRoute))
                {
                    return null;
                }

                node.Param = tree.NewNode(node, null, PathTemplates.ParameterName(kind));
            }

            node.Param.Kinds |= kind;
            kinds.Add(kind);
            return node.Param;
        }

        if (node.Literals?.TryGetValue(segment, out var literal) == true)
        {
            return literal;
        }

        if (node.Param is { Folded: true } folded && !PathTemplates.IsKnownWord(segment))
        {
            folded.Kinds |= SegmentKind.Name;
            kinds.Add(SegmentKind.Name);
            return folded;
        }

        if (depth > 0 && !PathTemplates.IsKnownWord(segment) && (node.Literals?.Keys.Count(k => !PathTemplates.IsKnownWord(k)) ?? 0) >= PathTemplates.FoldThreshold)
        {
            Fold(tree, node);
            node.Param!.Kinds |= SegmentKind.Name;
            kinds.Add(SegmentKind.Name);
            return node.Param;
        }

        if (!tree.HasRoom(maxEndpointsPerRoute))
        {
            return null;
        }

        node.Literals ??= new Dictionary<string, Node>(StringComparer.Ordinal);
        var child = tree.NewNode(node, segment, null);
        node.Literals[segment] = child;
        return child;
    }

    /// <summary>Many different words at one place: they become one parameter, and everything below them is merged.</summary>
    private void Fold(RouteTree tree, Node node)
    {
        node.Param ??= tree.NewNode(node, null, "name");
        var param = node.Param;
        param.Folded = true;
        param.Kinds |= SegmentKind.Name;
        var literals = node.Literals!;
        foreach (var (word, child) in literals.Where(l => !PathTemplates.IsKnownWord(l.Key)).ToList())
        {
            literals.Remove(word);
            Merge(tree, child, param);
        }

        foreach (var record in Records(param))
        {
            record.Dirty = true; // their templates changed
        }
    }

    private void Merge(RouteTree tree, Node source, Node target)
    {
        tree.NodeCount--;
        target.Kinds |= source.Kinds;
        foreach (var (method, record) in source.Endpoints ?? [])
        {
            target.Endpoints ??= new Dictionary<string, EndpointRecord>(StringComparer.Ordinal);
            if (target.Endpoints.TryGetValue(method, out var existing))
            {
                existing.Data.MergeFrom(record.Data);
                existing.Kinds = null; // the template changed: the kinds of its parameters are the tree's from now on
                existing.Dirty = true;
                tree.EndpointCount--;
                if (record.PersistedTemplate is { } template)
                {
                    _removed.Add(new EndpointKey(tree.Route, method, template));
                }
            }
            else
            {
                record.Node = target;
                record.Kinds = null;
                record.Dirty = true;
                target.Endpoints[method] = record;
            }
        }

        foreach (var (word, child) in source.Literals ?? [])
        {
            target.Literals ??= new Dictionary<string, Node>(StringComparer.Ordinal);
            if (target.Literals.TryGetValue(word, out var existing))
            {
                Merge(tree, child, existing);
            }
            else
            {
                child.Parent = target;
                target.Literals[word] = child;
            }
        }

        if (source.Param is { } sourceParam)
        {
            if (target.Param is { } targetParam)
            {
                targetParam.Folded |= sourceParam.Folded;
                Merge(tree, sourceParam, targetParam);
            }
            else
            {
                sourceParam.Parent = target;
                target.Param = sourceParam;
            }
        }
    }

    private static void RemoveEmpty(RouteTree tree, Node node)
    {
        foreach (var (word, child) in node.Literals?.ToList() ?? [])
        {
            RemoveEmpty(tree, child);
            if (child.IsEmpty)
            {
                node.Literals!.Remove(word);
                tree.NodeCount--;
            }
        }

        if (node.Param is { } param)
        {
            RemoveEmpty(tree, param);
            if (param.IsEmpty)
            {
                node.Param = null;
                tree.NodeCount--;
            }
        }
    }

    private EndpointRecord? Find(string route, string method, string template)
    {
        if (!_routes.TryGetValue(route, out var tree))
        {
            return null;
        }

        return Records(tree.Root).FirstOrDefault(r => r.Data.Method == method && Template(r.Node) == template);
    }

    private static EndpointData Snapshot(EndpointRecord record)
    {
        var copy = record.Data.Clone();
        copy.Template = Template(record.Node);
        copy.PathParameters = PathParameters(record);
        return copy;
    }

    private static IEnumerable<EndpointRecord> Records(Node root)
    {
        var pending = new Stack<Node>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            var node = pending.Pop();
            foreach (var record in node.Endpoints?.Values ?? (IEnumerable<EndpointRecord>)[])
            {
                yield return record;
            }

            foreach (var child in node.Literals?.Values ?? (IEnumerable<Node>)[])
            {
                pending.Push(child);
            }

            if (node.Param is { } param)
            {
                pending.Push(param);
            }
        }
    }

    /// <summary>The template of a node: <c>/orders/{id}/lines</c>; a name used twice gets a number (<c>{id}</c>, <c>{id2}</c>).</summary>
    private static string Template(Node node)
    {
        var parts = Path(node);
        if (parts.Count == 0)
        {
            return "/";
        }

        var names = ParameterNames(parts);
        return "/" + string.Join('/', parts.Select((p, i) => p.Segment ?? "{" + names[i] + "}"));
    }

    /// <summary>The parameters of the endpoint's template with the kinds of values it got (the tree's, when it has none of its own).</summary>
    private static Dictionary<string, SegmentKind> PathParameters(EndpointRecord record)
    {
        var parts = Path(record.Node);
        var names = ParameterNames(parts);
        var parameters = parts.Count(p => p.Segment is null);
        var own = record.Kinds is { } kinds && kinds.Count == parameters ? kinds : null;
        var result = new Dictionary<string, SegmentKind>(StringComparer.Ordinal);
        var index = 0;
        for (var i = 0; i < parts.Count; i++)
        {
            if (parts[i].Segment is null)
            {
                result[names[i]!] = own?[index] ?? parts[i].Kinds;
                index++;
            }
        }

        return result;
    }

    /// <summary>The nodes from the root (not included) to <paramref name="node"/>.</summary>
    private static List<Node> Path(Node node)
    {
        var parts = new List<Node>();
        var current = node;
        while (current.Parent is { } parent)
        {
            parts.Add(current);
            current = parent;
        }

        parts.Reverse();
        return parts;
    }

    private static string?[] ParameterNames(List<Node> parts)
    {
        var used = new Dictionary<string, int>(StringComparer.Ordinal);
        var names = new string?[parts.Count];
        for (var i = 0; i < parts.Count; i++)
        {
            if (parts[i].Segment is not null)
            {
                continue;
            }

            var name = parts[i].ParamName!;
            var times = used.GetValueOrDefault(name) + 1;
            used[name] = times;
            names[i] = times == 1 ? name : name + times.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        return names;
    }

    private sealed class RouteTree(string route)
    {
        public string Route { get; } = route;

        public Node Root { get; } = new(null, null, null);

        public int EndpointCount { get; set; }

        public int NodeCount { get; set; }

        public long Dropped { get; set; }

        public bool HasRoom(int maxEndpoints) => NodeCount < maxEndpoints * 4;

        public Node NewNode(Node parent, string? segment, string? paramName)
        {
            NodeCount++;
            return new Node(parent, segment, paramName);
        }
    }

    private sealed class Node(Node? parent, string? segment, string? paramName)
    {
        public Node? Parent { get; set; } = parent;

        /// <summary>The word; null for a parameter.</summary>
        public string? Segment { get; } = segment;

        public string? ParamName { get; } = paramName;

        public bool Folded { get; set; }

        public SegmentKind Kinds { get; set; }

        public Dictionary<string, Node>? Literals { get; set; }

        public Node? Param { get; set; }

        public Dictionary<string, EndpointRecord>? Endpoints { get; set; }

        public bool IsEmpty => (Endpoints?.Count ?? 0) == 0 && (Literals?.Count ?? 0) == 0 && Param is null;
    }

    private sealed class EndpointRecord(Node node, EndpointData data)
    {
        public Node Node { get; set; } = node;

        public EndpointData Data { get; } = data;

        /// <summary>The template it is stored under in <c>discovery.db</c>; null when it is not stored yet.</summary>
        public string? PersistedTemplate { get; set; }

        /// <summary>The kinds of values its own calls had in each parameter of the template; null: use the tree's.</summary>
        public List<SegmentKind>? Kinds { get; set; }

        public void AddKinds(List<SegmentKind> kinds)
        {
            if (Kinds is null || Kinds.Count != kinds.Count)
            {
                Kinds = Data.Calls <= 1 ? [.. kinds] : null;
                return;
            }

            for (var i = 0; i < kinds.Count; i++)
            {
                Kinds[i] |= kinds[i];
            }
        }

        public bool Dirty { get; set; }
    }
}
