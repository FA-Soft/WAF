namespace FASoft.Waf.Engine.Discovery;

/// <summary>The JSON types a value had (step 82); a parameter or property collects every type it was seen with.</summary>
[Flags]
#pragma warning disable CA1720 // The names of the JSON types, as OpenAPI writes them.
public enum ValueTypes
{
    None = 0,
    Integer = 1,
    Number = 2,
    Boolean = 4,
    String = 8,
    Object = 16,
    Array = 32,
    Null = 64,
}
#pragma warning restore CA1720

/// <summary>A query parameter of an observed request: its name and the type of its value (the value itself is not kept).</summary>
public readonly record struct ObservedParameter(string Name, ValueTypes Type);

/// <summary>
/// One request that a route with API discovery forwarded (step 82), as the request path hands it over: names and types,
/// never values. The path is only read to find its template; the bodies (a sample, JSON only, at most 64 KB) only to
/// learn their shape, in the background.
/// </summary>
/// <param name="Route">The route's name.</param>
/// <param name="Method">The HTTP method.</param>
/// <param name="Path">The path as requested (not stored: only its template is).</param>
/// <param name="Time">When the request started.</param>
/// <param name="Status">The response status.</param>
/// <param name="RequestType">The request's media type (<c>application/json</c>), without parameters; null without a body.</param>
/// <param name="ResponseType">The response's media type, without parameters; null without one.</param>
/// <param name="HasCredentials">An <c>Authorization</c> header or a session cookie was sent.</param>
/// <param name="Network">The client's network (IPv4 address or IPv6 /64), for the top sources.</param>
/// <param name="Query">The query parameter names with the types of their values.</param>
/// <param name="InContract">The route's API contract has this operation; null when the route has no contract.</param>
/// <param name="Deprecated">The contract marks the operation deprecated.</param>
/// <param name="Stable">The route's API is marked stable: a new endpoint is reported.</param>
/// <param name="RequestJson">A sample of the request body (JSON), to learn its shape; null when not sampled.</param>
/// <param name="ResponseJson">A sample of the response body (JSON), to learn its shape; null when not sampled.</param>
public sealed record ApiObservation(
    string Route,
    string Method,
    string Path,
    DateTimeOffset Time,
    int Status,
    string? RequestType,
    string? ResponseType,
    bool HasCredentials,
    string? Network,
    IReadOnlyList<ObservedParameter> Query,
    bool? InContract = null,
    bool Deprecated = false,
    bool Stable = false,
    byte[]? RequestJson = null,
    byte[]? ResponseJson = null);

/// <summary>Takes the observations of the routes with API discovery (step 82); never blocks or slows the request.</summary>
public interface IApiDiscovery
{
    /// <summary>Queues <paramref name="observation"/>; drops it (and counts that) when the queue is full.</summary>
    void Observe(ApiObservation observation);

    /// <summary>True when a body sample of <paramref name="route"/> may be taken now (a few per second per route).</summary>
    bool TakeShapeSample(string route);
}

/// <summary>API discovery switched off for the gateway: nothing is learned.</summary>
public sealed class NullApiDiscovery : IApiDiscovery
{
    public void Observe(ApiObservation observation)
    {
    }

    public bool TakeShapeSample(string route) => false;
}
