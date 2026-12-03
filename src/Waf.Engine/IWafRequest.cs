using System.Net;

namespace FASoft.Waf.Engine;

/// <summary>
/// The parts of an HTTP request the rule engine looks at. Implemented by an adapter over the real
/// request, so the engine does not depend on ASP.NET Core and needs no copies.
/// </summary>
public interface IWafRequest
{
    /// <summary>Resolved client IP (after trusted-proxy handling).</summary>
    IPAddress ClientIp { get; }

    /// <summary>Host name without port.</summary>
    string Host { get; }

    /// <summary>URL path, e.g. <c>/admin/users</c>.</summary>
    string Path { get; }

    /// <summary>Query string without the leading '?'; empty when there is none.</summary>
    string QueryString { get; }

    /// <summary>HTTP method, e.g. GET.</summary>
    string Method { get; }

    /// <summary>Name of the matched route, or null when no route matched.</summary>
    string? RouteName { get; }

    /// <summary>Header value (multiple values joined by ", "), or null when the header is absent.</summary>
    string? GetHeader(string name);

    /// <summary>
    /// Every request header, in the order received: its name and value (multiple values joined by ", "). Attack
    /// detection inspects them all.
    /// </summary>
    IEnumerable<KeyValuePair<string, string>> Headers { get; }

    /// <summary>
    /// Where the client is (country, region, network), when known; null when not known (yet). For the location
    /// conditions; read from memory, never waiting for a lookup.
    /// </summary>
    ClientLocation? Location => null;

    /// <summary>
    /// True when the request carries a valid browser-check pass for this client (step 71): Challenge rules then let it
    /// continue. Read from memory and the request's cookie, never from a database.
    /// </summary>
    bool HasChallengePass => false;

    /// <summary>
    /// True when the client is a search engine crawler whose address was verified by reverse and forward DNS (step 71);
    /// false or null when it is not, or not known yet. Read from memory, never waiting for a lookup.
    /// </summary>
    bool? IsVerifiedSearchEngine => null;

    /// <summary>
    /// The subject (<c>sub</c>) of the route's validated bearer token (step 80), once the token was checked; null without
    /// one. Rate limits with the key <c>TokenSubject</c> count per subject.
    /// </summary>
    string? TokenSubject => null;

    /// <summary>
    /// The operations of a GraphQL request to the route's GraphQL endpoint (step 81), once the WAF read it; null for
    /// any other request. Rate limits can count them instead of HTTP requests.
    /// </summary>
    IReadOnlyList<GraphQl.GraphQlOperation>? GraphQlOperations => null;
}
