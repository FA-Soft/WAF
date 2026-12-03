using FASoft.Waf.Engine.Discovery;

namespace FASoft.Waf.Web;

/// <summary>The API inventory (step 82) as the admin pages see it: what was learned, kept in memory by the discovery writer.</summary>
public interface IApiInventory
{
    /// <summary>False when API discovery is switched off for the gateway (<c>Gateway:Discovery:Enabled</c>).</summary>
    bool Enabled { get; }

    /// <summary>How long an endpoint that is not called any more is kept, in days.</summary>
    int RetentionDays { get; }

    /// <summary>The most endpoints learned per route.</summary>
    int MaxEndpointsPerRoute { get; }

    /// <summary>Requests not learned because the queue was full (the gateway was busier than the writer).</summary>
    long Dropped { get; }

    IReadOnlyList<RouteInventory> Routes();

    IReadOnlyList<EndpointData> Endpoints(string route);

    EndpointData? Endpoint(string route, string method, string pathTemplate);

    bool MarkReviewed(string route, string method, string pathTemplate);

    /// <summary>Forgets what was learned about a route (also from <c>discovery.db</c>).</summary>
    void Forget(string route);

    /// <summary>Waits until every queued request is learned and written (at most a few seconds).</summary>
    Task FlushAsync(CancellationToken cancellationToken);
}

/// <summary>API discovery switched off: an empty inventory.</summary>
public sealed class DisabledApiInventory : IApiInventory
{
    public bool Enabled => false;

    public int RetentionDays => 0;

    public int MaxEndpointsPerRoute => 0;

    public long Dropped => 0;

    public IReadOnlyList<RouteInventory> Routes() => [];

    public IReadOnlyList<EndpointData> Endpoints(string route) => [];

    public EndpointData? Endpoint(string route, string method, string pathTemplate) => null;

    public bool MarkReviewed(string route, string method, string pathTemplate) => false;

    public void Forget(string route)
    {
    }

    public Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
