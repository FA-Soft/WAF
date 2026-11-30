namespace FASoft.Waf.Web;

/// <summary>
/// A protected route someone has open: they signed in on it and their access has not ended (idle time, maximum open
/// time, sign-out, or closed here).
/// </summary>
/// <param name="Id">Names the access, to close it.</param>
/// <param name="Route">The route.</param>
/// <param name="UserId">The user.</param>
/// <param name="UserName">Their user name; the id when the account is gone.</param>
/// <param name="SignedIn">When they signed in.</param>
/// <param name="LastActivity">Their last request through it.</param>
/// <param name="EndsAt">When it ends unless used again, or at the latest; null: no end set.</param>
public sealed record OpenRoute(string Id, string Route, string UserId, string UserName, DateTimeOffset SignedIn, DateTimeOffset LastActivity, DateTimeOffset? EndsAt);

/// <summary>
/// The open routes, for the admin UI: everybody sees and closes their own (<c>/account/routes</c>); a WAF Administrator
/// sees and closes everybody's (<c>/open-routes</c>, and on a route's page). Closing takes effect at the next request:
/// it needs a new sign-in.
/// </summary>
public interface IOpenRoutes
{
    /// <summary>The open routes, narrowed to one user and one route when given.</summary>
    IReadOnlyList<OpenRoute> List(string? userId = null, string? route = null);

    /// <summary>Closes one; with <paramref name="userId"/> only when it is that user's. Null when there is none (any more).</summary>
    OpenRoute? Close(string id, string? userId = null);

    /// <summary>Closes every open access of a route; returns them.</summary>
    IReadOnlyList<OpenRoute> CloseRoute(string route);
}

/// <summary>Nothing is open (no sign-in for routes in this host).</summary>
public sealed class NoOpenRoutes : IOpenRoutes
{
    public IReadOnlyList<OpenRoute> List(string? userId = null, string? route = null) => [];

    public OpenRoute? Close(string id, string? userId = null) => null;

    public IReadOnlyList<OpenRoute> CloseRoute(string route) => [];
}
