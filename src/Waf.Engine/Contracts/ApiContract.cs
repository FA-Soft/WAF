using System.Text;
using System.Text.Json;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.Engine.Contracts;

/// <summary>
/// A request that breaks a route's API contract (step 79).
/// </summary>
/// <param name="StatusCode">What the request gets when it is refused: 400, 415, or 404/403 for an unknown endpoint.</param>
/// <param name="Operation">The operation, e.g. <c>POST /pets</c>; "unknown endpoint" when none matched.</param>
/// <param name="Reason">What is wrong, e.g. "Body: property `role` is not allowed". Never a string from the request.</param>
/// <param name="Refuse">False for what is only logged (an unknown query parameter with the "log" setting).</param>
public sealed record ContractViolation(int StatusCode, string Operation, string Reason, bool Refuse = true);

/// <summary>Where a parameter is.</summary>
public enum ParameterIn
{
    Path,
    Query,
    Header,
    Cookie,
}

/// <summary>One parameter of an operation, compiled.</summary>
public sealed record ParameterRule(string Name, ParameterIn In, bool Required, SchemaCheck? Schema, SchemaCheck? ItemSchema, bool Explode)
{
    /// <summary>Path and header arrays are comma-separated ("simple"); query arrays repeat the name ("form", explode).</summary>
    public bool IsArray => ItemSchema is not null;
}

/// <summary>How a body of a media type is checked.</summary>
public enum BodyKind
{
    /// <summary>JSON: parsed and checked against the schema.</summary>
    Json,

    /// <summary>A form (<c>application/x-www-form-urlencoded</c>): every field checked as a parameter.</summary>
    Form,

    /// <summary>Only the content type is checked (multipart, text, binary).</summary>
    Other,
}

/// <summary>A media type an operation accepts, and its schema.</summary>
public sealed record MediaRule(string Type, string SubType, BodyKind Kind, SchemaCheck? Schema)
{
    public bool Matches(string type, string subType) =>
        (Type == "*" || string.Equals(Type, type, StringComparison.OrdinalIgnoreCase))
        && (SubType == "*" || string.Equals(SubType, subType, StringComparison.OrdinalIgnoreCase));

    public override string ToString() => $"{Type}/{SubType}";
}

/// <summary>Where a security scheme's credential is: a header, query parameter or cookie, or the Authorization header with a scheme.</summary>
public sealed record CredentialRule(ParameterIn In, string Name, string? AuthorizationScheme = null)
{
    public bool IsPresent(IWafRequest request, IReadOnlyList<KeyValuePair<string, string>> query, IReadOnlyList<KeyValuePair<string, string>> cookies)
    {
        if (AuthorizationScheme is { } scheme)
        {
            var authorization = request.GetHeader("Authorization");
            return authorization is not null && authorization.Length > scheme.Length + 1
                && authorization.StartsWith(scheme, StringComparison.OrdinalIgnoreCase) && authorization[scheme.Length] == ' ';
        }

        return In switch
        {
            ParameterIn.Header => !string.IsNullOrEmpty(request.GetHeader(Name)),
            ParameterIn.Query => query.Any(q => q.Key == Name && q.Value.Length > 0),
            ParameterIn.Cookie => cookies.Any(c => c.Key == Name && c.Value.Length > 0),
            _ => false,
        };
    }
}

/// <summary>A response an operation describes: its status ("200", "2XX" or "default") and media types.</summary>
public sealed record ResponseRule(string Status, IReadOnlyList<MediaRule> Media)
{
    /// <summary>Whether this rule describes <paramref name="status"/> exactly (not as a range or the default).</summary>
    public bool IsExactly(int status) => Status == status.ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Whether this rule's range ("2XX") covers <paramref name="status"/>.</summary>
    public bool CoversRange(int status) =>
        Status.Length == 3 && Status[1] is 'X' or 'x' && Status[2] is 'X' or 'x' && Status[0] - '0' == status / 100;
}

/// <summary>One operation of the contract (a method on a path template), compiled.</summary>
public sealed class ContractOperation
{
    public required string Method { get; init; }

    public required string PathTemplate { get; init; }

    public IReadOnlyList<ParameterRule> Parameters { get; init; } = [];

    public bool BodyRequired { get; init; }

    /// <summary>The media types the request body may have; null when the operation has no request body.</summary>
    public IReadOnlyList<MediaRule>? Media { get; init; }

    /// <summary>The alternatives of credentials (one must be complete); empty: none needed.</summary>
    public IReadOnlyList<IReadOnlyList<CredentialRule>> Security { get; init; } = [];

    public string Display => $"{Method} {PathTemplate}";

    /// <summary>The responses the operation describes (step 79.2); empty when it describes none.</summary>
    public IReadOnlyList<ResponseRule> Responses { get; init; } = [];

    /// <summary>The operation is marked deprecated in the document; a call to it is a zombie API call (step 82).</summary>
    public bool Deprecated { get; init; }

    /// <summary>Whether checking this operation needs the body.</summary>
    public bool NeedsBody => Media is { Count: > 0 } media && media.Any(m => m.Schema is not null) || BodyRequired;
}

/// <summary>
/// The compiled API contract of a route (step 79): the operations by method and path template, checked in this order,
/// stopping at the first problem: unknown endpoint, parameters (path, query, header, cookie), the body's content type
/// and schema, the credentials of the security schemes. Immutable and thread-safe; built by <see cref="ApiContractCompiler"/>.
/// </summary>
public sealed class ApiContract
{
    private const int MaxBodyDepth = SchemaCheck.MaxDepth;

    private readonly Dictionary<string, List<(PathMatcher Matcher, ContractOperation Operation)>> _byMethod;

    internal ApiContract(string routeName, RouteApiOptions options, string basePath, IEnumerable<ContractOperation> operations)
    {
        RouteName = routeName;
        Mode = options.Mode;
        UnknownEndpoint = options.UnknownEndpoint;
        UnknownQuery = options.UnknownQuery;
        BasePath = basePath;
        AllowedPaths = [.. options.AllowedPaths.Select(p => p.TrimEnd('/')).Where(p => p.Length > 0)];
        Operations = [.. operations];

        // The most specific template first: literal segments before parameters (OpenAPI's rule), longer before shorter.
        _byMethod = Operations
            .GroupBy(o => o.Method, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g => g.Select(o => (Matcher: PathMatcher.Parse(o.PathTemplate), Operation: o))
                    .OrderByDescending(m => m.Matcher.LiteralCount).ThenByDescending(m => m.Matcher.Segments.Count).ToList(),
                StringComparer.OrdinalIgnoreCase);
    }

    public string RouteName { get; }

    public ApiContractMode Mode { get; }

    public UnknownEndpointAnswer UnknownEndpoint { get; }

    public UnknownQueryParameters UnknownQuery { get; }

    /// <summary>The path the operations are under ("" for none).</summary>
    public string BasePath { get; }

    public IReadOnlyList<string> AllowedPaths { get; }

    public IReadOnlyList<ContractOperation> Operations { get; }

    /// <summary>The operation of a request, and whether the path is outside the contract on purpose (an allowed path).</summary>
    public (ContractOperation? Operation, IReadOnlyList<KeyValuePair<string, string>>? PathValues, bool Exempt) Match(IWafRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var path = request.Path;
        foreach (var allowed in AllowedPaths)
        {
            if (path.StartsWith(allowed, StringComparison.Ordinal) && (path.Length == allowed.Length || path[allowed.Length] == '/'))
            {
                return (null, null, true);
            }
        }

        // A CORS preflight: answered by the backend or its framework, never described in a contract.
        if (string.Equals(request.Method, "OPTIONS", StringComparison.OrdinalIgnoreCase) && request.GetHeader("Access-Control-Request-Method") is not null)
        {
            return (null, null, true);
        }

        if (BasePath.Length > 0)
        {
            if (!path.StartsWith(BasePath, StringComparison.Ordinal) || (path.Length > BasePath.Length && path[BasePath.Length] != '/'))
            {
                return (null, null, false);
            }

            path = path[BasePath.Length..];
        }

        if (path.Length == 0)
        {
            path = "/";
        }
        else if (path.Length > 1 && path[^1] == '/')
        {
            path = path[..^1];
        }

        var segments = path.Split('/', StringSplitOptions.None)[1..];
        if (Find(request.Method, segments) is { } found)
        {
            return (found.Operation, found.Values, false);
        }

        // HEAD is answered as GET when the contract has no HEAD operation (HTTP's rule).
        return string.Equals(request.Method, "HEAD", StringComparison.OrdinalIgnoreCase) && !_byMethod.ContainsKey("HEAD") && Find("GET", segments) is { } get
            ? (get.Operation, get.Values, false)
            : (null, null, false);
    }

    /// <summary>
    /// The first problem of a request; null when it keeps to the contract (or is outside it on purpose).
    /// <paramref name="body"/> is the inspected part of the body (step 63); a body that was cut off or is compressed is
    /// only checked for its content type.
    /// </summary>
    public ContractViolation? Check(IWafRequest request, RequestBody? body)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (operation, pathValues, exempt) = Match(request);
        if (exempt)
        {
            return null;
        }

        if (operation is null)
        {
            return new(UnknownEndpoint == UnknownEndpointAnswer.Forbidden ? 403 : 404, "unknown endpoint",
                $"No operation of the API contract matches {request.Method} {Truncate(request.Path, 200)}.");
        }

        var query = QueryParser.Parse(request.QueryString);
        var cookies = QueryParser.Cookies(request.GetHeader("Cookie"));
        ContractViolation? logged = null;
        foreach (var parameter in operation.Parameters)
        {
            string? problem;
            switch (parameter.In)
            {
                case ParameterIn.Path:
                    problem = CheckValues(parameter, pathValues is null ? [] : ValuesOf(pathValues, parameter.Name), "Path");
                    break;
                case ParameterIn.Query:
                    problem = CheckValues(parameter, ValuesOf(query, parameter.Name), "Query");
                    break;
                case ParameterIn.Header:
                    problem = CheckValues(parameter, request.GetHeader(parameter.Name) is { } header ? [header] : [], "Header");
                    break;
                default:
                    problem = CheckValues(parameter, ValuesOf(cookies, parameter.Name), "Cookie");
                    break;
            }

            if (problem is not null)
            {
                return new(400, operation.Display, problem);
            }
        }

        if (UnknownQuery != UnknownQueryParameters.Allow)
        {
            foreach (var (name, _) in query)
            {
                if (!operation.Parameters.Any(p => p.In == ParameterIn.Query && p.Name == name))
                {
                    var reason = $"Query `{Truncate(name, 64)}`: not a parameter of {operation.Display}";
                    if (UnknownQuery == UnknownQueryParameters.Refuse)
                    {
                        return new(400, operation.Display, reason);
                    }

                    logged ??= new(400, operation.Display, reason, Refuse: false);
                }
            }
        }

        if (CheckBody(operation, request, body) is { } bodyProblem)
        {
            return bodyProblem;
        }

        if (operation.Security.Count > 0 && !operation.Security.Any(alternative => alternative.All(c => c.IsPresent(request, query, cookies))))
        {
            var needed = string.Join(" or ", operation.Security.Select(a => string.Join(" and ", a.Select(Describe))));
            return new(400, operation.Display, $"Security: no credentials ({needed}).");
        }

        return logged;
    }

    /// <summary>
    /// The first problem of a response to <paramref name="operation"/> (step 79.2, log only); null when it keeps to the
    /// contract, or cannot be checked (no responses described, a compressed or cut-off body). A status the operation does
    /// not describe, a content type it does not list, or a JSON body against its schema in <see cref="CheckMode.Response"/>:
    /// a property that is not in the schema (a data leak such as <c>passwordHash</c>) or a write-only one is reported.
    /// </summary>
    public static string? CheckResponse(ContractOperation operation, int status, string? contentType, ReadOnlyMemory<byte> body, bool truncated, string? contentEncoding)
    {
        ArgumentNullException.ThrowIfNull(operation);
        if (operation.Responses.Count == 0)
        {
            return null;
        }

        var rule = operation.Responses.FirstOrDefault(r => r.IsExactly(status))
            ?? operation.Responses.FirstOrDefault(r => r.CoversRange(status))
            ?? operation.Responses.FirstOrDefault(r => r.Status == "default");
        if (rule is null)
        {
            return $"Response status {status} is not in the contract of {operation.Display}.";
        }

        if (body.IsEmpty || rule.Media.Count == 0 || truncated || contentEncoding is not null)
        {
            return null;
        }

        var (type, subType) = SplitMediaType(contentType ?? string.Empty);
        var media = rule.Media.FirstOrDefault(m => m.Matches(type, subType));
        if (media is null)
        {
            return $"Response {status}: content type `{Truncate(contentType ?? "(none)", 80)}` is not in the contract (described: {string.Join(", ", rule.Media.Select(m => m.ToString()))}).";
        }

        if (media.Kind != BodyKind.Json || media.Schema is not { } schema)
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = MaxBodyDepth });
            return schema.Check(document.RootElement, $"Response {status}", 0, CheckMode.Response);
        }
        catch (JsonException)
        {
            return $"Response {status}: not valid JSON.";
        }
    }

    private static string Describe(CredentialRule rule) => rule.AuthorizationScheme is { } scheme
        ? $"Authorization: {scheme}"
        : $"{rule.In.ToString().ToLowerInvariant()} `{rule.Name}`";

    private static ContractViolation? CheckBody(ContractOperation operation, IWafRequest request, RequestBody? body)
    {
        if (operation.Media is not { } media)
        {
            return null; // no request body described: not checked
        }

        if (body is null || body.Content.IsEmpty)
        {
            return operation.BodyRequired ? new(400, operation.Display, "Body: required, but the request has none.") : null;
        }

        var contentType = body.ContentType ?? request.GetHeader("Content-Type") ?? string.Empty;
        var (type, subType) = SplitMediaType(contentType);
        var rule = media.FirstOrDefault(m => m.Matches(type, subType));
        if (rule is null)
        {
            return new(415, operation.Display,
                $"Content type `{Truncate(contentType, 80)}` is not accepted (accepted: {string.Join(", ", media.Select(m => m.ToString()))}).");
        }

        if (rule.Schema is not { } schema || body.IsTruncated || body.ContentEncoding is not null)
        {
            return null;
        }

        if (rule.Kind == BodyKind.Json)
        {
            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(body.Content, new JsonDocumentOptions { MaxDepth = MaxBodyDepth });
            }
            catch (JsonException)
            {
                return new(400, operation.Display, "Body: not valid JSON.");
            }

            using (document)
            {
                return schema.Check(document.RootElement, "Body") is { } problem ? new(400, operation.Display, problem) : null;
            }
        }

        if (rule.Kind == BodyKind.Form)
        {
            var fields = QueryParser.Parse(Encoding.UTF8.GetString(body.Content.Span));
            foreach (var (name, _) in fields)
            {
                if (schema.Properties?.ContainsKey(name) != true && !schema.AdditionalAllowed)
                {
                    return new(400, operation.Display, $"Body: field `{Truncate(name, 64)}` is not allowed");
                }
            }

            foreach (var name in schema.Required ?? [])
            {
                if (!fields.Any(f => f.Key == name))
                {
                    return new(400, operation.Display, $"Body: field `{name}` is required");
                }
            }

            foreach (var (name, value) in fields)
            {
                if (schema.Properties?.GetValueOrDefault(name) is { } field && field.CheckText(value, $"Body field `{name}`") is { } problem)
                {
                    return new(400, operation.Display, problem);
                }
            }
        }

        return null;
    }

    private static string? CheckValues(ParameterRule parameter, List<string> values, string where)
    {
        var at = $"{where} `{parameter.Name}`";
        if (values.Count == 0)
        {
            return parameter.Required ? $"{at}: required" : null;
        }

        if (parameter.ItemSchema is { } items)
        {
            // Query arrays repeat the name (form, explode); otherwise one comma-separated value.
            IReadOnlyList<string> parts = parameter.In == ParameterIn.Query && parameter.Explode ? values : values[0].Split(',');
            if (parameter.Schema is { } array)
            {
                if (parts.Count < array.MinItems)
                {
                    return $"{at}: has fewer than {array.MinItems} items";
                }

                if (parts.Count > array.MaxItems)
                {
                    return $"{at}: has more than {array.MaxItems} items";
                }
            }

            foreach (var part in parts)
            {
                if (items.CheckText(part, at) is { } problem)
                {
                    return problem;
                }
            }

            return null;
        }

        if (values.Count > 1 && parameter.In == ParameterIn.Query)
        {
            return $"{at}: given {values.Count} times, but takes one value";
        }

        return parameter.Schema?.CheckText(values[0], at);
    }

    private static List<string> ValuesOf(IReadOnlyList<KeyValuePair<string, string>> pairs, string name)
    {
        var values = new List<string>();
        foreach (var (key, value) in pairs)
        {
            if (key == name)
            {
                values.Add(value);
            }
        }

        return values;
    }

    private (ContractOperation Operation, IReadOnlyList<KeyValuePair<string, string>> Values)? Find(string method, string[] segments)
    {
        if (!_byMethod.TryGetValue(method, out var candidates))
        {
            return null;
        }

        foreach (var (matcher, operation) in candidates)
        {
            if (matcher.TryMatch(segments, out var values))
            {
                return (operation, values);
            }
        }

        return null;
    }

    /// <summary>"application/json; charset=utf-8" → ("application", "json").</summary>
    internal static (string Type, string SubType) SplitMediaType(string contentType)
    {
        var media = contentType.Split(';', 2)[0].Trim();
        var slash = media.IndexOf('/', StringComparison.Ordinal);
        return slash <= 0 ? (media, string.Empty) : (media[..slash], media[(slash + 1)..]);
    }

    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..max] + "…";
}

/// <summary>A path template (<c>/pets/{petId}</c>) as segments: literal, a whole parameter, or a parameter with literal text around it.</summary>
internal sealed record PathMatcher(IReadOnlyList<PathMatcher.Segment> Segments, int LiteralCount)
{
    /// <summary>A literal segment, or a parameter (<see cref="Name"/>) with literal text before and after it.</summary>
    internal sealed record Segment(string? Literal, string Name, string Prefix, string Suffix);

    public static PathMatcher Parse(string template)
    {
        var parts = template.Trim('/').Length == 0 ? [] : template.Trim('/').Split('/');
        var segments = new List<Segment>();
        var literals = 0;
        foreach (var part in parts)
        {
            var open = part.IndexOf('{', StringComparison.Ordinal);
            var close = part.LastIndexOf('}');
            if (open < 0 || close < open)
            {
                segments.Add(new Segment(part, string.Empty, string.Empty, string.Empty));
                literals++;
            }
            else
            {
                segments.Add(new Segment(null, part[(open + 1)..close], part[..open], part[(close + 1)..]));
            }
        }

        return new PathMatcher(segments, literals);
    }

    /// <summary>Whether <paramref name="segments"/> match; the parameters' values by name.</summary>
    public bool TryMatch(string[] segments, out IReadOnlyList<KeyValuePair<string, string>> values)
    {
        values = [];
        if (segments.Length != Segments.Count)
        {
            return false;
        }

        List<KeyValuePair<string, string>>? found = null;
        for (var i = 0; i < segments.Length; i++)
        {
            var segment = Segments[i];
            var text = segments[i];
            if (segment.Literal is { } literal)
            {
                if (!string.Equals(literal, text, StringComparison.Ordinal))
                {
                    return false;
                }

                continue;
            }

            if (text.Length <= segment.Prefix.Length + segment.Suffix.Length
                || !text.StartsWith(segment.Prefix, StringComparison.Ordinal) || !text.EndsWith(segment.Suffix, StringComparison.Ordinal))
            {
                return false;
            }

            (found ??= []).Add(new(segment.Name, text[segment.Prefix.Length..^segment.Suffix.Length]));
        }

        values = found ?? [];
        return true;
    }
}

/// <summary>Query strings, form bodies and the Cookie header as name-value pairs, decoded.</summary>
internal static class QueryParser
{
    public static IReadOnlyList<KeyValuePair<string, string>> Parse(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return [];
        }

        var pairs = new List<KeyValuePair<string, string>>();
        foreach (var part in text.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var equals = part.IndexOf('=', StringComparison.Ordinal);
            var name = Decode(equals < 0 ? part : part[..equals]);
            var value = equals < 0 ? string.Empty : Decode(part[(equals + 1)..]);
            pairs.Add(new(name, value));
        }

        return pairs;
    }

    public static IReadOnlyList<KeyValuePair<string, string>> Cookies(string? header)
    {
        if (string.IsNullOrEmpty(header))
        {
            return [];
        }

        var pairs = new List<KeyValuePair<string, string>>();
        foreach (var part in header.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var equals = part.IndexOf('=', StringComparison.Ordinal);
            pairs.Add(equals < 0 ? new(part, string.Empty) : new(part[..equals], part[(equals + 1)..]));
        }

        return pairs;
    }

    private static string Decode(string text)
    {
        try
        {
            return Uri.UnescapeDataString(text.Replace('+', ' '));
        }
        catch (UriFormatException)
        {
            return text;
        }
    }
}
