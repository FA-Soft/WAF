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
    }
}
