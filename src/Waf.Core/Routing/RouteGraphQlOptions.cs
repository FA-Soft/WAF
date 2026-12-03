namespace FASoft.Waf.Core.Routing;

/// <summary>What the gateway does with a route's GraphQL limits (step 81).</summary>
public enum GraphQlMode
{
    /// <summary>Not checked (the settings are kept).</summary>
    Off,

    /// <summary>Checked; a request over a limit is forwarded and logged as "would be refused".</summary>
    LogOnly,

    /// <summary>Checked; a request over a limit is refused with 400.</summary>
    Enforce,
}

/// <summary>Who may run introspection queries (<c>__schema</c>, <c>__type</c>), which hand out the whole API.</summary>
public enum GraphQlIntrospection
{
    /// <summary>Nobody: refused like a request over a limit (the default for a new GraphQL route).</summary>
    Block,

    /// <summary>Everybody.</summary>
    Allow,

    /// <summary>Only clients from <see cref="RouteGraphQlOptions.IntrospectionNetworks"/>.</summary>
    AllowFromNetworks,
}

/// <summary>The cost of one field (step 81.2): <c>Type.field</c>, or <c>field</c> for that name in any type.</summary>
public sealed class GraphQlFieldCost
{
    public string Field { get; set; } = string.Empty;

    public int Cost { get; set; } = 1;
}

/// <summary>
/// The GraphQL API behind a route (step 81): which paths are its endpoint, and the limits that keep one request from
/// costing the backend minutes (nesting, aliases, fields, batches, fragments, directives, size) or handing out the schema.
/// Requests to those paths are parsed, and attack detection then inspects every argument and variable on its own.
/// </summary>
public sealed class RouteGraphQlOptions
{
    public const int MaxPaths = 10;

    public const int DefaultMaxDepth = 10;
    public const int DefaultMaxAliases = 30;
    public const int DefaultMaxFields = 500;
    public const int DefaultMaxBatch = 5;
    public const int DefaultMaxFragments = 100;
    public const int DefaultMaxDirectivesPerField = 5;
    public const int DefaultMaxTokens = 10_000;

    /// <summary>The largest schema accepted (characters).</summary>
    public const int MaxSchemaLength = 5 * 1024 * 1024;

    public const int MaxFieldCosts = 1_000;
    public const int MaxPersistedQueryCount = 10_000;
    public const int MaxCostLimit = 1_000_000_000;

    /// <summary>The endpoint path(s), e.g. <c>/graphql</c>; exact paths (a trailing slash does not matter).</summary>
    public IList<string> Paths { get; } = [];

    public GraphQlMode Mode { get; set; } = GraphQlMode.LogOnly;

    /// <summary>The deepest nesting of selections in an operation, fragments counted where they are spread.</summary>
    public int MaxDepth { get; set; } = DefaultMaxDepth;

    /// <summary>The most aliases in one operation (alias-based amplification and brute force).</summary>
    public int MaxAliases { get; set; } = DefaultMaxAliases;

    /// <summary>The most fields in one operation, fragments counted where they are spread.</summary>
    public int MaxFields { get; set; } = DefaultMaxFields;

    /// <summary>The most operations in one HTTP request (1: no batching).</summary>
    public int MaxBatch { get; set; } = DefaultMaxBatch;

    /// <summary>The most fragment definitions in one document. Fragments that spread each other in a cycle are always refused.</summary>
    public int MaxFragments { get; set; } = DefaultMaxFragments;

    /// <summary>The most directives on one field (directive overloading).</summary>
    public int MaxDirectivesPerField { get; set; } = DefaultMaxDirectivesPerField;

    /// <summary>The largest document, in tokens (names, punctuation, values).</summary>
    public int MaxTokens { get; set; } = DefaultMaxTokens;

    public GraphQlIntrospection Introspection { get; set; } = GraphQlIntrospection.Block;

    /// <summary>The client networks (CIDR) that may run introspection queries, with <see cref="GraphQlIntrospection.AllowFromNetworks"/>.</summary>
    public IList<string> IntrospectionNetworks { get; } = [];

    /// <summary>
    /// The highest cost of one operation (step 81.2); null: not limited. Every field costs 1 (or its cost in the schema's
    /// <c>@cost(weight:)</c> or <see cref="FieldCosts"/>), and what is selected below a field with a <c>first</c>,
    /// <c>last</c>, <c>limit</c> or <c>pageSize</c> argument counts that many times.
    /// </summary>
    public int? MaxCost { get; set; }

    /// <summary>Costs of fields other than 1, e.g. <c>Query.search = 10</c>; they take precedence over the schema's.</summary>
    public IList<GraphQlFieldCost> FieldCosts { get; } = [];

    /// <summary>
    /// The API's schema (SDL), as uploaded (step 81.2); null: none. Requests for types, fields or arguments it does not
    /// have are refused.
    /// </summary>
    public string? Schema { get; set; }

    /// <summary>The name of the uploaded schema file, for the admin UI.</summary>
    public string? SchemaFileName { get; set; }

    /// <summary>When the schema was uploaded.</summary>
    public DateTime? SchemaUploadedAtUtc { get; set; }

    /// <summary>Only queries whose SHA-256 is in <see cref="PersistedQueries"/> are allowed (apps with fixed queries).</summary>
    public bool PersistedQueriesOnly { get; set; }

    /// <summary>The SHA-256 hashes (64 hexadecimal characters) of the allowed queries: of the query text, or of its normalized form.</summary>
    public IList<string> PersistedQueries { get; } = [];

    /// <summary>Remove "Did you mean …?" from the error messages in the backend's GraphQL responses, which leak field names.</summary>
    public bool HideFieldSuggestions { get; set; }

    /// <summary>The problems of these options.</summary>
    public IEnumerable<string> Validate(string label)
    {
        if (!Enum.IsDefined(Mode) || !Enum.IsDefined(Introspection))
        {
            yield return $"{label}: the GraphQL section has an unknown mode or introspection setting.";
        }

        if (Paths.Count is 0 or > MaxPaths)
        {
            yield return $"{label}: the GraphQL section needs 1 to {MaxPaths} endpoint paths, e.g. /graphql.";
        }

        foreach (var path in Paths)
        {
            if (string.IsNullOrWhiteSpace(path) || !path.StartsWith('/') || path.Any(char.IsWhiteSpace) || path.Contains('?', StringComparison.Ordinal))
            {
                yield return $"{label}: '{path}' is not a GraphQL endpoint path: it must start with '/', e.g. /graphql.";
            }
        }

        foreach (var (name, value, max) in new[]
        {
            ("depth", MaxDepth, 100), ("aliases", MaxAliases, 10_000), ("fields", MaxFields, 100_000), ("batch size", MaxBatch, 1_000),
            ("fragments", MaxFragments, 10_000), ("directives per field", MaxDirectivesPerField, 100), ("tokens", MaxTokens, 1_000_000),
        })
        {
            if (value < 1 || value > max)
            {
                yield return $"{label}: the GraphQL limit of {name} must be between 1 and {max}.";
            }
        }

        if (Introspection == GraphQlIntrospection.AllowFromNetworks && IntrospectionNetworks.Count == 0)
        {
            yield return $"{label}: name the networks that may run GraphQL introspection queries, or choose allow or block.";
        }

        foreach (var network in IntrospectionNetworks)
        {
            if (!Net.StrictCidr.TryParse(network, out _, out _))
            {
                yield return $"{label}: '{network}' is not a network (CIDR such as 10.0.0.0/8, or one address) for GraphQL introspection.";
            }
        }

        if (MaxCost is < 1 or > MaxCostLimit)
        {
            yield return $"{label}: the GraphQL cost limit must be between 1 and {MaxCostLimit}.";
        }

        if (FieldCosts.Count > MaxFieldCosts)
        {
            yield return $"{label}: at most {MaxFieldCosts} GraphQL field costs.";
        }

        foreach (var cost in FieldCosts)
        {
            if (!IsFieldName(cost.Field) || cost.Cost is < 0 or > 1_000_000)
            {
                yield return $"{label}: '{cost.Field} = {cost.Cost}' is not a GraphQL field cost: Type.field or field, and a cost from 0 to 1000000.";
            }
        }

        if (Schema is { } schema && (string.IsNullOrWhiteSpace(schema) || schema.Length > MaxSchemaLength))
        {
            yield return $"{label}: the GraphQL schema is empty or larger than 5 MB.";
        }

        if (PersistedQueries.Count > MaxPersistedQueryCount)
        {
            yield return $"{label}: at most {MaxPersistedQueryCount} persisted GraphQL queries.";
        }

        foreach (var hash in PersistedQueries)
        {
            if (hash.Length != 64 || !hash.All(char.IsAsciiHexDigitLower))
            {
                yield return $"{label}: '{hash}' is not the SHA-256 of a persisted GraphQL query: 64 lowercase hexadecimal characters.";
            }
        }

        if (PersistedQueriesOnly && PersistedQueries.Count == 0)
        {
            yield return $"{label}: only persisted GraphQL queries are allowed, but the list of them is empty.";
        }
    }

    /// <summary>True for <c>name</c> or <c>Type.name</c> with GraphQL names (letters, digits, _).</summary>
    public static bool IsFieldName(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 200)
        {
            return false;
        }

        var parts = value.Split('.');
        return parts.Length <= 2 && parts.All(p => p.Length > 0 && (char.IsAsciiLetter(p[0]) || p[0] == '_') && p.All(c => char.IsAsciiLetterOrDigit(c) || c == '_'));
    }
}
