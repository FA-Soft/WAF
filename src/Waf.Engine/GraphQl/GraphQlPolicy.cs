using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine.Detection;
using GraphQLParser;
using GraphQLParser.AST;
using GraphQLParser.Exceptions;

namespace FASoft.Waf.Engine.GraphQl;

/// <summary>One operation a GraphQL request asks for, for rate limits: its name and the root fields it runs.</summary>
/// <param name="Name">The operation's name; null for an anonymous one.</param>
/// <param name="RootFields">The names of its root fields, once per field (an aliased <c>login</c> five times is five).</param>
public sealed record GraphQlOperation(string? Name, IReadOnlyList<string> RootFields);

/// <summary>What the gateway found in a GraphQL request.</summary>
/// <param name="Problem">Why it is refused (a limit, introspection, a document that does not parse); null when it is within the route's limits.</param>
/// <param name="OperationName">How the request is named in the log: its (first) operation's name, or "anonymous".</param>
/// <param name="Operations">The operations it runs (every item of a batch).</param>
/// <param name="Values">Every argument value and variable, by name (<c>login.password</c>, <c>$input.email</c>), for attack detection.</param>
/// <param name="FromQueryString">The request came as GET <c>?query=</c>: its values are in the query string, not the body.</param>
/// <param name="AskForQuery">
/// An automatic persisted query (Apollo APQ: only the hash, no query) the gateway has not checked yet (step 81.2): in
/// Enforce it answers <c>PersistedQueryNotFound</c>, so the client sends the query along, which is then checked.
/// </param>
public sealed record GraphQlCheck(
    string? Problem, string OperationName, IReadOnlyList<GraphQlOperation> Operations, IReadOnlyList<KeyValuePair<string, string>> Values, bool FromQueryString,
    bool AskForQuery = false)
{
    /// <summary>The query-string parameters a GraphQL GET request carries its document in; inspected value by value instead.</summary>
    public static IReadOnlySet<string> QueryParameters { get; } = new HashSet<string>(StringComparer.Ordinal) { "query", "variables", "operationName", "extensions" };
}

/// <summary>
/// A route's GraphQL endpoint (step 81), compiled when the engine is built: recognizes its requests, parses them with
/// GraphQL-Parser and checks them against the route's limits, before attack detection inspects their arguments and
/// variables one by one. Hostile documents are bounded: the body up to the inspection limit, the tokens counted before
/// parsing, the parser's own nesting limit, fragments checked for cycles before they are followed, and every count
/// saturating at its limit, so a document of fragments that each spread the next twice costs no more than its size.
/// </summary>
public sealed class GraphQlPolicy
{
    /// <summary>How deep the parser itself nests (selections, values); deeper documents are refused as too deep.</summary>
    public const int ParserMaxDepth = 256;

    /// <summary>The most values handed to attack detection from one request.</summary>
    public const int MaxValues = 2_000;

    /// <summary>The most automatic persisted queries remembered as checked; when full, the memory starts again.</summary>
    public const int MaxRememberedQueries = 10_000;

    /// <summary>The arguments whose value multiplies the cost of what is selected below a field (a page of a list).</summary>
    private static readonly string[] ListArguments = ["first", "last", "limit", "pageSize"];

    private readonly string[] _paths;
    private readonly RouteGraphQlOptions _options;
    private readonly IPNetwork[] _introspectionNetworks;
    private readonly GraphQlSchema? _schema;
    private readonly Dictionary<string, int> _fieldCosts = new(StringComparer.Ordinal);
    private readonly HashSet<string> _persisted;
    private readonly ConcurrentDictionary<string, GraphQlOperation> _remembered = new(StringComparer.Ordinal);

    /// <param name="options">The route's GraphQL section.</param>
    /// <exception cref="ArgumentException">The schema cannot be used.</exception>
    public GraphQlPolicy(RouteGraphQlOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        Mode = options.Mode;
        _paths = [.. options.Paths.Select(p => p.Length > 1 ? p.TrimEnd('/') : p)];
        _introspectionNetworks = [.. options.IntrospectionNetworks.Select(n => StrictCidr.TryParse(n, out var network) ? network : (IPNetwork?)null).OfType<IPNetwork>()];
        if (options.Schema is { } sdl)
        {
            var (schema, error) = GraphQlSchema.Parse(sdl);
            _schema = schema ?? throw new ArgumentException("the GraphQL schema cannot be used: " + error, nameof(options));
        }

        foreach (var cost in options.FieldCosts)
        {
            _fieldCosts[cost.Field] = cost.Cost;
        }

        _persisted = new HashSet<string>(options.PersistedQueries, StringComparer.Ordinal);
    }

    public GraphQlMode Mode { get; }

    /// <summary>The schema the requests are checked against; null when none was uploaded.</summary>
    public GraphQlSchema? Schema => _schema;

    /// <summary>Remove "Did you mean …?" from the error messages of the endpoint's responses.</summary>
    public bool HideFieldSuggestions => _options.HideFieldSuggestions;

    /// <summary>
    /// The SHA-256 of a query's normalized form: its tokens, without comments, separated by one space, so the same query
    /// written with other white space or comments has the same hash. Null when the document cannot be read.
    /// </summary>
    public static string? NormalizedHash(string query)
    {
        ArgumentNullException.ThrowIfNull(query);
        var normalized = new StringBuilder(query.Length);
        try
        {
            var position = 0;
            while (true)
            {
                var token = Lexer.Lex(query, position);
                if (token.Kind == TokenKind.EOF)
                {
                    break;
                }

                if (token.Kind != TokenKind.COMMENT)
                {
                    normalized.Append(normalized.Length == 0 ? string.Empty : " ").Append(query.AsSpan(token.Start, token.End - token.Start));
                }

                position = token.End;
            }
        }
        catch (GraphQLParserException)
        {
            return null;
        }

        return Sha256(normalized.ToString());
    }

    /// <summary>The SHA-256 of a text (UTF-8), as 64 lowercase hexadecimal characters: how Apollo names a persisted query.</summary>
    public static string Sha256(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    /// <summary>True when <paramref name="path"/> is one of the endpoint paths.</summary>
    public bool IsEndpoint(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var trimmed = path.Length > 1 ? path.TrimEnd('/') : path;
        return _paths.Any(p => string.Equals(p, trimmed, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>True when the request is one this policy reads: a GraphQL GET with a query, or a POST to an endpoint path.</summary>
    public bool Applies(IWafRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return IsEndpoint(request.Path) && (request.Method is "POST" || request.Method is "GET" && QueryValue(request.QueryString, "query") is not null);
    }

    /// <summary>
    /// Reads and checks a request to the endpoint; null when it is not a GraphQL request this policy reads (another path,
    /// a GET without a query, a POST of another content type such as a multipart upload).
    /// </summary>
    public GraphQlCheck? Check(IWafRequest request, RequestBody? body)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!Applies(request))
        {
            return null;
        }

        List<Item> items;
        var fromQuery = request.Method == "GET";
        try
        {
            if (fromQuery)
            {
                items = [new Item(
                    QueryValue(request.QueryString, "query") ?? string.Empty, QueryValue(request.QueryString, "variables"), QueryValue(request.QueryString, "operationName"),
                    Hash: PersistedHash(QueryValue(request.QueryString, "extensions")))];
            }
            else
            {
                if (body is null)
                {
                    return Refused("the GraphQL request has no body");
                }

                if (body.IsTruncated)
                {
                    return Refused("the GraphQL request is larger than the inspection limit");
                }

                var content = body.ContentEncoding is { Length: > 0 } encoding && !string.Equals(encoding, "identity", StringComparison.OrdinalIgnoreCase)
                    ? BodyContent.Decompress(body.Content, encoding, Math.Max(body.Content.Length * 20, 1024 * 1024)).ToArray()
                    : body.Content.ToArray();
                var type = body.ContentType?.Split(';')[0].Trim().ToLowerInvariant();
                if (type == "application/graphql")
                {
                    items = [new Item(Encoding.UTF8.GetString(content), null, null)];
                }
                else if (type is "application/json" or null || type.EndsWith("+json", StringComparison.Ordinal))
                {
                    items = ReadJson(content);
                }
                else
                {
                    return null; // e.g. a multipart upload: inspected as any other body
                }
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or DecoderFallbackException)
        {
            return Refused("not a GraphQL request: " + Clip(ex.Message));
        }

        if (items.Count == 0)
        {
            return Refused("the GraphQL request has no query");
        }

        if (items.Count > _options.MaxBatch)
        {
            return Refused($"a batch of {items.Count} operations > {_options.MaxBatch}");
        }

        var operations = new List<GraphQlOperation>();
        var values = new List<KeyValuePair<string, string>>();
        string? firstName = null;
        var askForQuery = false;
        foreach (var item in items)
        {
            if (item.Query.Length == 0)
            {
                // Only the hash of a persisted query: the backend runs the query it keeps under that hash.
                firstName ??= item.OperationName;
                if (item.Hash is not { } hash)
                {
                    return new GraphQlCheck("the GraphQL request has no query", firstName ?? "anonymous", operations, values, fromQuery);
                }

                if (_remembered.TryGetValue(hash, out var known) || _persisted.Contains(hash))
                {
                    operations.Add(known ?? new GraphQlOperation(item.OperationName, []));
                }
                else if (_options.PersistedQueriesOnly)
                {
                    return new GraphQlCheck($"persisted query {hash} is not on the list", firstName ?? "anonymous", operations, values, fromQuery);
                }
                else
                {
                    askForQuery = true; // not checked by the gateway yet: the client is asked for the query
                    operations.Add(new GraphQlOperation(item.OperationName, []));
                }

                CollectVariables(item, values);
                continue;
            }

            var (problem, operation, introspection) = Analyze(item, values);
            firstName ??= operation?.Name;
            if (problem is null && _options.PersistedQueriesOnly && !IsPersisted(item.Query, out var normalizedHash))
            {
                problem = $"not a persisted query (SHA-256 {normalizedHash ?? Sha256(item.Query)})";
            }

            if (problem is not null)
            {
                return new GraphQlCheck(problem, firstName ?? "anonymous", operations, values, fromQuery);
            }

            if (introspection && !IntrospectionAllowed(request.ClientIp))
            {
                return new GraphQlCheck("introspection blocked", firstName ?? "anonymous", operations, values, fromQuery);
            }

            operations.Add(operation!);
            if (item.Hash is { } sent && sent == Sha256(item.Query))
            {
                Remember(sent, operation!);
            }
        }

        return new GraphQlCheck(null, firstName ?? "anonymous", operations, values, fromQuery, askForQuery);

        GraphQlCheck Refused(string problem) => new(problem, "anonymous", [], [], fromQuery);
    }

    private bool IntrospectionAllowed(IPAddress client) => _options.Introspection switch
    {
        GraphQlIntrospection.Allow => true,
        GraphQlIntrospection.AllowFromNetworks => _introspectionNetworks.Any(n => n.Contains(ClientIpResolver.Normalize(client))),
        _ => false,
    };

    /// <summary>True when the query's hash (of its text, or of its normalized form) is on the list.</summary>
    private bool IsPersisted(string query, out string? normalizedHash)
    {
        normalizedHash = NormalizedHash(query);
        return _persisted.Contains(Sha256(query)) || normalizedHash is not null && _persisted.Contains(normalizedHash);
    }

    /// <summary>Remembers a checked automatic persisted query, so later requests with only its hash pass.</summary>
    private void Remember(string hash, GraphQlOperation operation)
    {
        if (_remembered.Count >= MaxRememberedQueries)
        {
            _remembered.Clear(); // clients send the query again when asked
        }

        _remembered[hash] = operation;
    }

    /// <summary>The <c>sha256Hash</c> of an Apollo <c>persistedQuery</c> extension, lowercase; null without a valid one.</summary>
    private static string? PersistedHash(JsonElement? extensions)
    {
        if (extensions is { ValueKind: JsonValueKind.Object } root
            && root.TryGetProperty("persistedQuery", out var persisted) && persisted.ValueKind == JsonValueKind.Object
            && persisted.TryGetProperty("sha256Hash", out var hash) && hash.ValueKind == JsonValueKind.String
            && hash.GetString()!.ToLowerInvariant() is { Length: 64 } value && value.All(char.IsAsciiHexDigitLower))
        {
            return value;
        }

        return null;
    }

    private static string? PersistedHash(string? extensions)
    {
        if (string.IsNullOrEmpty(extensions))
        {
            return null;
        }

        try
        {
            using var parsed = JsonDocument.Parse(extensions, new JsonDocumentOptions { MaxDepth = 16 });
            return PersistedHash(parsed.RootElement);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private sealed record Item(string Query, string? Variables, string? OperationName, JsonElement? VariablesJson = null, string? Hash = null);

    /// <summary>The items of a JSON GraphQL request: one object, or an array of them (a batch).</summary>
    private List<Item> ReadJson(byte[] content)
    {
        using var document = JsonDocument.Parse(content, new JsonDocumentOptions { MaxDepth = 64 });
        var root = document.RootElement;
        var items = new List<Item>();
        if (root.ValueKind == JsonValueKind.Array)
        {
            foreach (var element in root.EnumerateArray())
            {
                if (items.Count > _options.MaxBatch)
                {
                    items.Add(new Item(string.Empty, null, null)); // counted, not read: the batch is refused anyway
                    continue;
                }

                items.Add(ItemOf(element));
            }
        }
        else
        {
            items.Add(ItemOf(root));
        }

        return items;

        static Item ItemOf(JsonElement element)
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("an item is not an object");
            }

            var hash = PersistedHash(element.TryGetProperty("extensions", out var extensions) ? extensions : null);
            string query;
            if (element.TryGetProperty("query", out var text) && text.ValueKind == JsonValueKind.String)
            {
                query = text.GetString()!;
            }
            else if (hash is not null && (!element.TryGetProperty("query", out text) || text.ValueKind == JsonValueKind.Null))
            {
                query = string.Empty; // a persisted query: only its hash
            }
            else
            {
                throw new InvalidDataException("an item has no query");
            }

            string? name = element.TryGetProperty("operationName", out var op) && op.ValueKind == JsonValueKind.String ? op.GetString() : null;
            JsonElement? variables = element.TryGetProperty("variables", out var v) && v.ValueKind == JsonValueKind.Object ? v.Clone() : null;
            return new Item(query, null, name, variables, hash);
        }
    }

    /// <summary>Checks one document against the limits; collects its values. Returns the first problem, the operation it runs, and whether it introspects.</summary>
    private (string? Problem, GraphQlOperation? Operation, bool Introspection) Analyze(Item item, List<KeyValuePair<string, string>> values)
    {
        // Tokens first, a pass that bounds everything after it; only needed when the document is longer than the limit
        // (every token is at least one character), so ordinary queries are not read twice.
        var tokens = 0;
        try
        {
            var position = 0;
            while (item.Query.Length > _options.MaxTokens)
            {
                var token = Lexer.Lex(item.Query, position);
                if (token.Kind == TokenKind.EOF)
                {
                    break;
                }

                if (++tokens > _options.MaxTokens)
                {
                    return ($"more than {_options.MaxTokens} tokens", null, false);
                }

                position = token.End;
            }

            var document = Parser.Parse(item.Query, new ParserOptions { Ignore = IgnoreOptions.All, MaxDepth = ParserMaxDepth });
            return new DocumentAnalysis(this, document, values).Run(item);
        }
        catch (GraphQLMaxDepthExceededException)
        {
            return ($"depth > {_options.MaxDepth}", null, false);
        }
        catch (GraphQLParserException ex)
        {
            return ("not a GraphQL document: " + Clip(ex.Description), null, false);
        }
    }

    /// <summary>One parsed document: its fragments, and the walk that measures an operation.</summary>
    private sealed class DocumentAnalysis(GraphQlPolicy policy, GraphQLDocument document, List<KeyValuePair<string, string>> values)
    {
        /// <summary>The deepest the walks recurse (selections, and fragments spread in fragments), whatever the limits.</summary>
        private const int MaxNesting = 512;

        /// <summary>The highest cost counted; above every cost limit.</summary>
        private const long CostCap = 1_000_000_000_000;

        private readonly RouteGraphQlOptions options = policy._options;
        private readonly GraphQlSchema? schema = policy._schema;
        private readonly Dictionary<string, GraphQLFragmentDefinition> _fragments = new(StringComparer.Ordinal);
        private readonly Dictionary<string, (long Depth, long Fields, long Aliases)> _measured = new(StringComparer.Ordinal);
        private readonly Dictionary<string, long> _fragmentCosts = new(StringComparer.Ordinal);
        private int _calls;
        private int _nesting;
        private bool _introspection;
        private int _maxDirectives;

        public (string? Problem, GraphQlOperation? Operation, bool Introspection) Run(Item item)
        {
            var operations = document.Definitions.OfType<GraphQLOperationDefinition>().ToList();
            foreach (var fragment in document.Definitions.OfType<GraphQLFragmentDefinition>())
            {
                _fragments[fragment.FragmentName.Name.StringValue] = fragment;
            }

            if (_fragments.Count > options.MaxFragments)
            {
                return ($"{_fragments.Count} fragments > {options.MaxFragments}", null, false);
            }

            if (operations.Count == 0)
            {
                return ("not a GraphQL document: no operation", null, false);
            }

            if (Cycle() is { } cycle)
            {
                return ($"fragment cycle ({cycle})", null, false);
            }

            if (schema is not null)
            {
                foreach (var fragment in _fragments.Values)
                {
                    var type = fragment.TypeCondition.Type.Name.StringValue;
                    if (!schema.HasType(type))
                    {
                        return ($"unknown type '{type}' in fragment {fragment.FragmentName.Name.StringValue}", null, false);
                    }

                    if (SchemaProblem(fragment.SelectionSet, type) is { } problem)
                    {
                        return (problem, null, false);
                    }
                }
            }

            using var variables = options.MaxCost is null ? null : VariablesOf(item); // only the cost needs them parsed

            // Every operation of the document is measured (the backend parses them all); the one asked for runs.
            GraphQlOperation? chosen = null;
            foreach (var operation in operations)
            {
                var name = operation.Name?.StringValue;
                var (depth, fields, aliases) = Measure(operation.SelectionSet, 0);
                if (depth > options.MaxDepth)
                {
                    return ($"depth {Count(depth, ParserMaxDepth + 1)} > {options.MaxDepth}", Op(name, operation), false);
                }

                if (aliases > options.MaxAliases)
                {
                    return ($"{Count(aliases, CountCap)} aliases > {options.MaxAliases}", Op(name, operation), false);
                }

                if (fields > options.MaxFields)
                {
                    return ($"{Count(fields, CountCap)} fields > {options.MaxFields}", Op(name, operation), false);
                }

                if (_maxDirectives > options.MaxDirectivesPerField)
                {
                    return ($"{_maxDirectives} directives on a field > {options.MaxDirectivesPerField}", Op(name, operation), false);
                }

                var root = schema?.RootType(operation.Operation);
                if (schema is not null)
                {
                    if (root is null)
                    {
                        return ($"the schema has no {operation.Operation.ToString().ToLowerInvariant()} type", Op(name, operation), false);
                    }

                    if (SchemaProblem(operation.SelectionSet, root) is { } problem)
                    {
                        return (problem, Op(name, operation), false);
                    }
                }

                if (options.MaxCost is { } maxCost)
                {
                    _fragmentCosts.Clear(); // list sizes can come from this operation's variables
                    var cost = Cost(operation.SelectionSet, root, new Variables(operation, variables?.RootElement));
                    if (cost > maxCost)
                    {
                        return ($"cost {Count(cost, CostCap)} > {maxCost.ToString("N0", System.Globalization.CultureInfo.InvariantCulture)}", Op(name, operation), false);
                    }
                }

                if (chosen is null && (item.OperationName is null || string.Equals(item.OperationName, name, StringComparison.Ordinal)))
                {
                    chosen = Op(name, operation);
                }

                Collect(operation);
            }

            foreach (var fragment in _fragments.Values)
            {
                CollectSelections(fragment.SelectionSet, fragment.FragmentName.Name.StringValue);
            }

            CollectVariables(item, values);
            return (null, chosen ?? Op(operations[0].Name?.StringValue, operations[0]), _introspection);
        }

        /// <summary>The most fields or aliases counted; a document with more (fragments spreading each other many times) shows "more than".</summary>
        private const long CountCap = 1_000_000;

        /// <summary>"15", or "more than 256" for a count that stopped at its cap.</summary>
        private static string Count(long value, long cap) =>
            value >= cap
                ? "more than " + (cap - 1).ToString("N0", System.Globalization.CultureInfo.InvariantCulture)
                : value.ToString("N0", System.Globalization.CultureInfo.InvariantCulture);

        private GraphQlOperation Op(string? name, GraphQLOperationDefinition operation)
        {
            var roots = new List<string>();
            RootFields(operation.SelectionSet, roots, 0);
            return new GraphQlOperation(name, roots);
        }

        private void RootFields(GraphQLSelectionSet? set, List<string> roots, int nesting)
        {
            if (set is null || nesting > 32 || roots.Count > 10_000)
            {
                return;
            }

            foreach (var selection in set.Selections)
            {
                switch (selection)
                {
                    case GraphQLField field:
                        roots.Add(field.Name.StringValue);
                        break;
                    case GraphQLInlineFragment inline:
                        RootFields(inline.SelectionSet, roots, nesting + 1);
                        break;
                    case GraphQLFragmentSpread spread when _fragments.TryGetValue(spread.FragmentName.Name.StringValue, out var fragment):
                        RootFields(fragment.SelectionSet, roots, nesting + 1);
                        break;
                }
            }
        }

        /// <summary>A fragment cycle as "A → B → A"; null when there is none.</summary>
        private string? Cycle()
        {
            var state = new Dictionary<string, int>(StringComparer.Ordinal); // 1: on the path, 2: done
            var path = new List<string>();
            foreach (var name in _fragments.Keys)
            {
                if (Visit(name) is { } cycle)
                {
                    return cycle;
                }
            }

            return null;

            string? Visit(string name)
            {
                if (state.TryGetValue(name, out var s))
                {
                    return s == 1 ? string.Join(" → ", path.SkipWhile(p => p != name).Append(name)) : null;
                }

                if (!_fragments.TryGetValue(name, out var fragment) || path.Count > MaxNesting)
                {
                    return null;
                }

                state[name] = 1;
                path.Add(name);
                foreach (var spread in Spreads(fragment.SelectionSet))
                {
                    if (Visit(spread) is { } cycle)
                    {
                        return cycle;
                    }
                }

                path.RemoveAt(path.Count - 1);
                state[name] = 2;
                return null;
            }
        }

        private static IEnumerable<string> Spreads(GraphQLSelectionSet? set)
        {
            if (set is null)
            {
                yield break;
            }

            var pending = new Stack<GraphQLSelectionSet>();
            pending.Push(set);
            while (pending.Count > 0)
            {
                foreach (var selection in pending.Pop().Selections)
                {
                    switch (selection)
                    {
                        case GraphQLFragmentSpread spread:
                            yield return spread.FragmentName.Name.StringValue;
                            break;
                        case GraphQLField { SelectionSet: { } inner }:
                            pending.Push(inner);
                            break;
                        case GraphQLInlineFragment { SelectionSet: { } inner }:
                            pending.Push(inner);
                            break;
                    }
                }
            }
        }

        /// <summary>
        /// The depth, fields and aliases below <paramref name="set"/>, fragments counted where they are spread. Counts stop
        /// at <see cref="CountCap"/> (a fragment spread twice in every fragment would otherwise double per level), depth at
        /// the parser's nesting limit, and every fragment is measured once per depth, so the walk costs no more than the
        /// document's size.
        /// </summary>
        private (long Depth, long Fields, long Aliases) Measure(GraphQLSelectionSet? set, int depth)
        {
            if (set is null)
            {
                return (0, 0, 0);
            }

            if (++_calls > 100_000 || depth > ParserMaxDepth || _nesting > MaxNesting)
            {
                return (ParserMaxDepth + 1, 0, 0); // far past any limit: refused for depth anyway
            }

            _nesting++;
            try
            {
                return MeasureSelections(set, depth);
            }
            finally
            {
                _nesting--;
            }
        }

        private (long Depth, long Fields, long Aliases) MeasureSelections(GraphQLSelectionSet set, int depth)
        {
            long maxDepth = 0, fields = 0, aliases = 0;
            foreach (var selection in set.Selections)
            {
                (long Depth, long Fields, long Aliases) inner;
                switch (selection)
                {
                    case GraphQLField field:
                        var name = field.Name.StringValue;
                        _introspection |= name is "__schema" or "__type";
                        _maxDirectives = Math.Max(_maxDirectives, field.Directives?.Items.Count ?? 0);
                        var below = Measure(field.SelectionSet, depth + 1);
                        inner = (below.Depth + 1, below.Fields + 1, below.Aliases + (field.Alias is null ? 0 : 1));
                        break;
                    case GraphQLInlineFragment inline:
                        inner = Measure(inline.SelectionSet, depth);
                        break;
                    case GraphQLFragmentSpread spread:
                        var fragmentName = spread.FragmentName.Name.StringValue;
                        if (!_fragments.TryGetValue(fragmentName, out var fragment))
                        {
                            continue; // an unknown fragment: the backend refuses the query
                        }

                        // The same fragment at the same depth measures the same: kept, so repeated spreads cost nothing.
                        var key = $"{fragmentName}@{depth}";
                        if (!_measured.TryGetValue(key, out inner))
                        {
                            inner = Measure(fragment.SelectionSet, depth);
                            _measured[key] = inner;
                        }

                        break;
                    default:
                        continue;
                }

                maxDepth = Math.Max(maxDepth, inner.Depth);
                maxDepth = Math.Min(maxDepth, ParserMaxDepth + 1);
                fields = Math.Min(fields + inner.Fields, CountCap);
                aliases = Math.Min(aliases + inner.Aliases, CountCap);
            }

            return (maxDepth, fields, aliases);
        }

        // ---- The values for attack detection ----

        private void Collect(GraphQLOperationDefinition operation)
        {
            foreach (var variable in operation.Variables?.Items ?? [])
            {
                if (variable.DefaultValue is { } value)
                {
                    AddValue("$" + variable.Variable.Name.StringValue, value);
                }
            }

            CollectSelections(operation.SelectionSet, null);
        }

        private void CollectSelections(GraphQLSelectionSet? set, string? parent)
        {
            if (set is null)
            {
                return;
            }

            var pending = new Stack<GraphQLSelectionSet>();
            pending.Push(set);
            while (pending.Count > 0 && values.Count < MaxValues)
            {
                foreach (var selection in pending.Pop().Selections)
                {
                    if (selection is GraphQLField field)
                    {
                        var name = field.Name.StringValue;
                        foreach (var argument in field.Arguments?.Items ?? [])
                        {
                            AddValue($"{name}.{argument.Name.StringValue}", argument.Value);
                        }

                        foreach (var directive in field.Directives?.Items ?? [])
                        {
                            foreach (var argument in directive.Arguments?.Items ?? [])
                            {
                                AddValue($"@{directive.Name.StringValue}.{argument.Name.StringValue}", argument.Value);
                            }
                        }

                        if (field.SelectionSet is { } inner)
                        {
                            pending.Push(inner);
                        }
                    }
                    else if (selection is GraphQLInlineFragment { SelectionSet: { } inline })
                    {
                        pending.Push(inline);
                    }
                }
            }
        }

        /// <summary>The string values in an argument (nested objects and lists included), named by their path.</summary>
        private void AddValue(string name, GraphQLValue value)
        {
            var pending = new Stack<(string Name, GraphQLValue Value)>();
            pending.Push((name, value));
            while (pending.Count > 0 && values.Count < MaxValues)
            {
                var (path, current) = pending.Pop();
                switch (current)
                {
                    case GraphQLStringValue text:
                        values.Add(new(path, new string(text.Value.Span)));
                        break;
                    case GraphQLEnumValue enumValue:
                        values.Add(new(path, enumValue.Name.StringValue));
                        break;
                    case GraphQLListValue list:
                        foreach (var element in list.Values ?? [])
                        {
                            pending.Push((path, element));
                        }

                        break;
                    case GraphQLObjectValue obj:
                        foreach (var field in obj.Fields ?? [])
                        {
                            pending.Push(($"{path}.{field.Name.StringValue}", field.Value));
                        }

                        break;
                }
            }
        }

        // ---- The schema (step 81.2) ----

        /// <summary>The first type, field or argument below <paramref name="set"/> that <paramref name="type"/> does not have; fragments spread are checked on their own.</summary>
        private string? SchemaProblem(GraphQLSelectionSet? set, string type)
        {
            if (set is null || ++_calls > 200_000 || _nesting > MaxNesting)
            {
                return null; // the other limits refuse such documents
            }

            _nesting++;
            try
            {
                foreach (var selection in set.Selections)
                {
                    switch (selection)
                    {
                        case GraphQLField field:
                            var name = field.Name.StringValue;
                            if (name == "__typename" || name is "__schema" or "__type" && type == schema!.QueryType)
                            {
                                continue; // introspection has its own setting
                            }

                            if (schema!.Field(type, name) is not { } known)
                            {
                                return $"unknown field '{type}.{name}'";
                            }

                            foreach (var argument in field.Arguments?.Items ?? [])
                            {
                                if (!known.Arguments.Contains(argument.Name.StringValue))
                                {
                                    return $"unknown argument '{type}.{name}({argument.Name.StringValue})'";
                                }
                            }

                            if (field.SelectionSet is { } inner && SchemaProblem(inner, known.Type) is { } problem) // on a union only __typename and fragments
                            {
                                return problem;
                            }

                            break;
                        case GraphQLInlineFragment inline:
                            var condition = inline.TypeCondition?.Type.Name.StringValue ?? type;
                            if (!schema!.HasType(condition))
                            {
                                return $"unknown type '{condition}'";
                            }

                            if (SchemaProblem(inline.SelectionSet, condition) is { } inlineProblem)
                            {
                                return inlineProblem;
                            }

                            break;
                    }
                }

                return null;
            }
            finally
            {
                _nesting--;
            }
        }

        // ---- The cost (step 81.2) ----

        /// <summary>The variables of one operation: their values as sent, else their defaults.</summary>
        private sealed class Variables(GraphQLOperationDefinition operation, JsonElement? sent)
        {
            public long? Number(string name)
            {
                if (sent is { ValueKind: JsonValueKind.Object } values && values.TryGetProperty(name, out var value) && value.TryGetInt64(out var number))
                {
                    return number;
                }

                var definition = operation.Variables?.Items.FirstOrDefault(v => v.Variable.Name.StringValue == name);
                return definition?.DefaultValue is GraphQLIntValue literal ? Parse(literal) : null;
            }

            public static long? Parse(GraphQLIntValue literal) =>
                long.TryParse(literal.Value.Span, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var number) ? number : null;
        }

        /// <summary>
        /// The cost of <paramref name="set"/>: every field its cost, plus what is selected below it times its list size
        /// (<c>first</c>, <c>last</c>, <c>limit</c>, <c>pageSize</c>). Linear in the list size, so a fragment's cost is
        /// worked out once and multiplied where it is spread.
        /// </summary>
        private long Cost(GraphQLSelectionSet? set, string? type, Variables variables)
        {
            if (set is null)
            {
                return 0;
            }

            if (++_calls > 200_000 || _nesting > MaxNesting)
            {
                return CostCap;
            }

            _nesting++;
            try
            {
                long total = 0;
                foreach (var selection in set.Selections)
                {
                    long cost;
                    switch (selection)
                    {
                        case GraphQLField field:
                            var name = field.Name.StringValue;
                            var known = type is null ? null : schema?.Field(type, name);
                            cost = FieldCost(type, name, known);
                            if (field.SelectionSet is { } inner)
                            {
                                var below = Cost(inner, known?.Type, variables);
                                cost = Add(cost, Multiply(ListSize(field, variables), below));
                            }

                            break;
                        case GraphQLInlineFragment inline:
                            cost = Cost(inline.SelectionSet, inline.TypeCondition?.Type.Name.StringValue ?? type, variables);
                            break;
                        case GraphQLFragmentSpread spread when _fragments.TryGetValue(spread.FragmentName.Name.StringValue, out var fragment):
                            var fragmentName = fragment.FragmentName.Name.StringValue;
                            if (!_fragmentCosts.TryGetValue(fragmentName, out cost))
                            {
                                cost = Cost(fragment.SelectionSet, schema is null ? null : fragment.TypeCondition.Type.Name.StringValue, variables);
                                _fragmentCosts[fragmentName] = cost;
                            }

                            break;
                        default:
                            continue;
                    }

                    total = Add(total, cost);
                }

                return total;
            }
            finally
            {
                _nesting--;
            }
        }

        private long FieldCost(string? type, string name, GraphQlSchemaField? known) =>
            type is not null && policy._fieldCosts.TryGetValue($"{type}.{name}", out var typed) ? typed
            : policy._fieldCosts.TryGetValue(name, out var named) ? named
            : known?.Cost ?? 1;

        /// <summary>The largest list argument of the field (a number, or a variable's value); 1 when it has none.</summary>
        private static long ListSize(GraphQLField field, Variables variables)
        {
            long? size = null;
            foreach (var argument in field.Arguments?.Items ?? [])
            {
                if (!ListArguments.Contains(argument.Name.StringValue))
                {
                    continue;
                }

                var value = argument.Value switch
                {
                    GraphQLIntValue literal => Variables.Parse(literal),
                    GraphQLVariable variable => variables.Number(variable.Name.StringValue),
                    _ => null,
                };
                if (value is { } number)
                {
                    size = Math.Max(size ?? 0, Math.Clamp(number, 0, 1_000_000_000));
                }
            }

            return size ?? 1;
        }

        private static long Add(long a, long b) => Math.Min(a + b, CostCap);

        private static long Multiply(long a, long b) => a == 0 || b == 0 ? 0 : a > CostCap / b ? CostCap : Math.Min(a * b, CostCap);

        /// <summary>The variables sent with the query, parsed once; null without them.</summary>
        private static JsonDocument? VariablesOf(Item item)
        {
            try
            {
                return item.VariablesJson is { } json ? JsonDocument.Parse(json.GetRawText())
                    : item.Variables is { Length: > 0 } text ? JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = 64 })
                    : null;
            }
            catch (JsonException)
            {
                return null;
            }
        }
    }

    /// <summary>The variables sent with the query (JSON), every string named by its path, e.g. <c>$input.email</c>.</summary>
    private static void CollectVariables(Item item, List<KeyValuePair<string, string>> values)
    {
        if (item.VariablesJson is { } json)
        {
            AddJson(values, "$", json, 0);
        }
        else if (item.Variables is { Length: > 0 } text)
        {
            try
            {
                using var parsed = JsonDocument.Parse(text, new JsonDocumentOptions { MaxDepth = 64 });
                AddJson(values, "$", parsed.RootElement, 0);
            }
            catch (JsonException)
            {
                values.Add(new("variables", text)); // not JSON: inspected as it is
            }
        }
    }

    private static void AddJson(List<KeyValuePair<string, string>> values, string path, JsonElement element, int depth)
    {
        if (values.Count >= MaxValues || depth > 64)
        {
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    AddJson(values, path == "$" ? "$" + property.Name : $"{path}.{property.Name}", property.Value, depth + 1);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    AddJson(values, path, item, depth + 1);
                }

                break;
            case JsonValueKind.String:
                values.Add(new(path, element.GetString()!));
                break;
        }
    }

    private static string? QueryValue(string queryString, string name)
    {
        foreach (var pair in queryString.Split('&'))
        {
            var equals = pair.IndexOf('=', StringComparison.Ordinal);
            var key = Uri.UnescapeDataString((equals < 0 ? pair : pair[..equals]).Replace('+', ' '));
            if (key == name)
            {
                return equals < 0 ? string.Empty : Uri.UnescapeDataString(pair[(equals + 1)..].Replace('+', ' '));
            }
        }

        return null;
    }

    private static string Clip(string? text)
    {
        var clean = new string([.. (text ?? string.Empty).Where(c => !char.IsControl(c)).Take(160)]);
        return clean.Length == 0 ? "unreadable" : clean;
    }
}
