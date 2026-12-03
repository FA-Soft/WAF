namespace FASoft.Waf.Core.Routing;

/// <summary>
/// API discovery on a route (step 82): the gateway learns the API's endpoints from the requests it forwards (method,
/// path template, parameter names and types, status codes, whether credentials were sent), never their values, and
/// keeps an inventory of them in <c>discovery.db</c>. Off unless the route has this section.
/// </summary>
public sealed class RouteDiscoveryOptions
{
    /// <summary>
    /// Also learn the JSON shapes of request and response bodies (property names and types, and which look like personal
    /// data), from a sample of the requests; their values are never kept.
    /// </summary>
    public bool LearnShapes { get; set; }

    /// <summary>
    /// The API is complete: a new endpoint, or a call without credentials to an endpoint that normally gets them, is
    /// reported on the dashboard and to the alert webhooks.
    /// </summary>
    public bool Stable { get; set; }
}
