using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Core.Routing;

namespace FASoft.Waf.Proxy;

/// <summary>
/// The sign-in of one route as the request path sees it: who may open it and for how long. Read from the route's YARP
/// metadata, so it changes together with the routes (a configuration swap changes both at once).
/// </summary>
/// <param name="RouteName">The route.</param>
/// <param name="Users">User names that may open the route.</param>
/// <param name="Teams">Team names whose members may open it.</param>
/// <param name="IdleMinutes">The default on the sign-in page: minutes without requests after which the access ends; 0: no idle limit.</param>
/// <param name="MaxHours">The default on the sign-in page: hours after signing in after which the access ends; 0: no fixed period.</param>
/// <param name="PathPrefix">The route's path prefix, the path of its cookie.</param>
/// <param name="Provider">With a sign-in through an identity provider (step 80.2): its name; null: the gateway's users and teams.</param>
/// <param name="Groups">Provider sign-in: the groups whose members may enter.</param>
/// <param name="Roles">Provider sign-in: the app roles that may enter.</param>
/// <param name="EmailDomains">Provider sign-in: the e-mail domains whose users may enter.</param>
/// <param name="SignOutAtProvider">Provider sign-in: signing out also signs out at the provider.</param>
public sealed record RouteAccessPolicy(
    string RouteName, IReadOnlyList<string> Users, IReadOnlyList<string> Teams, int IdleMinutes, int MaxHours, string PathPrefix,
    string? Provider = null, IReadOnlyList<string>? Groups = null, IReadOnlyList<string>? Roles = null, IReadOnlyList<string>? EmailDomains = null,
    bool SignOutAtProvider = false)
{
    /// <summary>The start of the user id of a session made through <paramref name="provider"/>: <c>oidc:entra:</c>.</summary>
    public static string ExternalUserPrefix(string provider) => $"oidc:{provider.ToLowerInvariant()}:";

    /// <summary>
    /// What the sessions of a provider sign-in are made under: the provider and who may enter. When an administrator
    /// changes either, the sessions end at their next request and everyone is checked again.
    /// </summary>
    public string ProviderStamp => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n",
        new[] { Provider ?? string.Empty }.Concat(Sorted(Groups)).Append("|").Concat(Sorted(Roles)).Append("|").Concat(Sorted(EmailDomains))))));

    private static IEnumerable<string> Sorted(IReadOnlyList<string>? values) => (values ?? []).Order(StringComparer.Ordinal);

    /// <summary>
    /// Whether a user the provider signed in may enter: everyone when no group, role or e-mail domain is set; otherwise a
    /// member of one of the groups, a holder of one of the roles, or an e-mail address in one of the domains.
    /// </summary>
    public bool AllowsUser(FASoft.Waf.Engine.Tokens.SignedInUser user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var groups = Groups ?? [];
        var roles = Roles ?? [];
        var domains = EmailDomains ?? [];
        if (groups.Count == 0 && roles.Count == 0 && domains.Count == 0)
        {
            return true;
        }

        return user.Groups.Any(g => groups.Contains(g, StringComparer.OrdinalIgnoreCase))
            || user.Roles.Any(r => roles.Contains(r, StringComparer.Ordinal))
            || user.Email is { } email && domains.Any(d => email.EndsWith("@" + d.TrimStart('@'), StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The idle limit; null: none.</summary>
    public TimeSpan? Idle => IdleMinutes > 0 ? TimeSpan.FromMinutes(IdleMinutes) : null;

    /// <summary>The fixed period; null: none.</summary>
    public TimeSpan? MaxOpen => MaxHours > 0 ? TimeSpan.FromHours(MaxHours) : null;

    /// <summary>The prefix of the cookie names of the sign-in; the name of a route's cookie is this plus a short code of the route.</summary>
    public const string CookiePrefix = "WafAccess-";

    /// <summary>The cookie of this route's access: one per route, so access to one route is no access to another.</summary>
    public string CookieName => CookiePrefix + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(RouteName)))[..8];

    /// <summary>The policy in a route's metadata; null when the route has no sign-in.</summary>
    public static RouteAccessPolicy? FromMetadata(IReadOnlyDictionary<string, string>? metadata, string routeName)
    {
        if (metadata is null || !metadata.ContainsKey(YarpConfigMapper.AccessMetadataKey))
        {
            return null;
        }

        static IReadOnlyList<string> Split(string? text) =>
            string.IsNullOrEmpty(text) ? [] : text.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        int Number(string key) =>
            metadata.TryGetValue(key, out var value) && int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : 0;

        return new RouteAccessPolicy(
            routeName,
            Split(metadata.GetValueOrDefault(YarpConfigMapper.AccessUsersMetadataKey)),
            Split(metadata.GetValueOrDefault(YarpConfigMapper.AccessTeamsMetadataKey)),
            Number(YarpConfigMapper.AccessIdleMetadataKey),
            Number(YarpConfigMapper.AccessMaxMetadataKey),
            metadata.GetValueOrDefault(YarpConfigMapper.AccessPathMetadataKey) is { Length: > 0 } path ? path : "/",
            metadata.GetValueOrDefault(YarpConfigMapper.AccessProviderMetadataKey) is { Length: > 0 } provider ? provider : null,
            Split(metadata.GetValueOrDefault(YarpConfigMapper.AccessGroupsMetadataKey)),
            Split(metadata.GetValueOrDefault(YarpConfigMapper.AccessRolesMetadataKey)),
            Split(metadata.GetValueOrDefault(YarpConfigMapper.AccessDomainsMetadataKey)),
            metadata.GetValueOrDefault(YarpConfigMapper.AccessProviderSignOutMetadataKey) == "true");
    }
}

/// <summary>Who may open the protected routes: an in-memory picture of the users and teams, so no request waits for a database.</summary>
public interface IRouteAccessDirectory
{
    /// <summary>False while the picture could not be made: protected routes then fail closed (503).</summary>
    bool IsReady { get; }

    /// <summary>
    /// Whether the user may open the route now: the account exists and finished its invitation, the security stamp is
    /// still the one the session was made with (a password or two-factor change ends sessions), and the user is named
    /// on the route or is a member of a team named on it.
    /// </summary>
    bool Allows(string userId, string securityStamp, RouteAccessPolicy policy);
}

/// <summary>Where a visitor's sign-in ended.</summary>
public enum RouteSignInStep
{
    /// <summary>Signed in: a session can start.</summary>
    SignedIn,

    /// <summary>The password was right; the code of the authenticator app is next.</summary>
    NeedsCode,

    /// <summary>Wrong name, password or code (the same answer for all of them).</summary>
    Failed,

    /// <summary>The account is locked.</summary>
    LockedOut,

    /// <summary>Too many attempts from this address.</summary>
    Throttled,

    /// <summary>The password was right, but the user may not open this route.</summary>
    NoAccess,

    /// <summary>The user has not finished the setup of their account (own password and two-factor sign-in).</summary>
    SetupNotFinished,

    /// <summary>Signing in is not possible now.</summary>
    Unavailable,
}

/// <summary>The outcome of a sign-in step.</summary>
/// <param name="Step">Where it ended.</param>
/// <param name="UserId">The user, when signed in.</param>
/// <param name="SecurityStamp">The user's security stamp, when signed in.</param>
/// <param name="PendingToken">Identifies the password step, when the code is next.</param>
/// <param name="RetryAfter">How long a lock or block lasts.</param>
public sealed record RouteSignInResult(
    RouteSignInStep Step, string? UserId = null, string? SecurityStamp = null, string? PendingToken = null, TimeSpan RetryAfter = default);

/// <summary>Checks the credentials of a visitor of a protected route (the same accounts, lockout and throttling as the admin UI).</summary>
public interface IRouteSignIn
{
    /// <summary>The first step: user name and password.</summary>
    Task<RouteSignInResult> PasswordAsync(HttpContext context, RouteAccessPolicy policy, string userName, string password);

    /// <summary>The second step for a user with two-factor sign-in: a code of the authenticator app, or a recovery code.</summary>
    Task<RouteSignInResult> CodeAsync(HttpContext context, RouteAccessPolicy policy, string pendingToken, string code);
}

/// <summary>Used while no account database is connected: nobody can sign in and protected routes are refused (fail closed).</summary>
public sealed class NoRouteAccess : IRouteAccessDirectory, IRouteSignIn
{
    public bool IsReady => false;

    public bool Allows(string userId, string securityStamp, RouteAccessPolicy policy) => false;

    public Task<RouteSignInResult> PasswordAsync(HttpContext context, RouteAccessPolicy policy, string userName, string password) =>
        Task.FromResult(new RouteSignInResult(RouteSignInStep.Unavailable));

    public Task<RouteSignInResult> CodeAsync(HttpContext context, RouteAccessPolicy policy, string pendingToken, string code) =>
        Task.FromResult(new RouteSignInResult(RouteSignInStep.Unavailable));
}

/// <summary>What became of the session of a request.</summary>
public enum RouteAccessCheck
{
    /// <summary>A valid session: the request may go on.</summary>
    Valid,

    /// <summary>No such session (never made, ended, or lost with a restart).</summary>
    Unknown,

    /// <summary>The idle time or the maximum open time is over.</summary>
    Expired,

    /// <summary>The user may not open the route (any more).</summary>
    Refused,
}

/// <summary>An open session of a protected route, as the admin UI shows it.</summary>
/// <param name="Id">Names the session to close it.</param>
/// <param name="Route">The route.</param>
/// <param name="UserId">The user who signed in.</param>
/// <param name="SignedIn">When.</param>
/// <param name="LastSeen">The last request through it.</param>
/// <param name="EndsAt">When it ends unless used again (the idle time) or at the latest (the maximum open time).</param>
public sealed record RouteAccessSessionInfo(string Id, string Route, string UserId, DateTimeOffset SignedIn, DateTimeOffset LastSeen, DateTimeOffset? EndsAt);

/// <summary>
/// A session of a protected route as it is kept across a restart (step 73): the hash of its token (never the token),
/// and everything needed to check it.
/// </summary>
/// <param name="Key">SHA-256 of the cookie's token (hex).</param>
/// <param name="Id">Names the session in the admin UI.</param>
/// <param name="Route">The route.</param>
/// <param name="UserId">The user who signed in.</param>
/// <param name="SecurityStamp">The user's security stamp at signing in: a password or two-factor change ends the session.</param>
/// <param name="SignedIn">When.</param>
/// <param name="Idle">The idle limit the visitor chose; null: none.</param>
/// <param name="MaxOpen">The maximum open time the visitor chose; null: none.</param>
/// <param name="LastSeen">The last request through it.</param>
public sealed record RouteSessionState(
    string Key, string Id, string Route, string UserId, string SecurityStamp, DateTimeOffset SignedIn, TimeSpan? Idle, TimeSpan? MaxOpen, DateTimeOffset LastSeen)
{
    /// <summary>True when the idle time or the maximum open time is over at <paramref name="now"/>.</summary>
    public bool IsExpired(DateTimeOffset now) => (Idle is { } idle && now - LastSeen > idle) || (MaxOpen is { } max && now - SignedIn > max);
}

/// <summary>
/// The sessions of visitors of protected routes, in memory: every check is answered from here. A cookie holds only a
/// random token; everything else, including when the session was last used, is here, so a copy of an old cookie cannot
/// extend a session beyond its limits. With <see cref="TrackChanges"/> the host keeps a copy across restarts (step 73):
/// it takes the changes in the background (<see cref="TakeChanges"/>) and restores them at start (<see cref="Restore"/>).
/// </summary>
public sealed class RouteAccessSessions(TimeProvider time)
{
    /// <summary>At most this many sessions; beyond it the oldest are dropped.</summary>
    public const int MaxSessions = 50_000;

    /// <summary>A session's last request is written again at most this often.</summary>
    public static readonly TimeSpan LastSeenWriteInterval = TimeSpan.FromSeconds(30);

    private sealed class Session(string route, string userId, string stamp, DateTimeOffset signedIn, TimeSpan? idle, TimeSpan? maxOpen, string? id = null)
    {
        /// <summary>Names the session in the admin UI (to close it); not the token, and nothing a cookie can be made from.</summary>
        public string Id { get; } = id ?? Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));

        /// <summary>The last request as kept; null while the session was never written.</summary>
        public DateTimeOffset? WrittenLastSeen { get; set; }

        public TimeSpan? Idle { get; } = idle;

        public TimeSpan? MaxOpen { get; } = maxOpen;

        public string Route { get; } = route;

        public string UserId { get; } = userId;

        public string Stamp { get; } = stamp;

        public DateTimeOffset SignedIn { get; } = signedIn;

        public DateTimeOffset LastSeen { get; set; } = signedIn;
    }

    private readonly ConcurrentDictionary<string, Session> _sessions = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<string> _removed = new();
    private DateTimeOffset _pruned = DateTimeOffset.MinValue;
    private volatile bool _trackChanges;

    /// <summary>
    /// Whether removed sessions are remembered for <see cref="TakeChanges"/> (the host keeps sessions across restarts).
    /// Off: nothing is remembered.
    /// </summary>
    public bool TrackChanges
    {
        get => _trackChanges;
        set
        {
            _trackChanges = value;
            if (!value)
            {
                _removed.Clear();
            }
        }
    }

    /// <summary>
    /// The sessions that are new or were used at least <see cref="LastSeenWriteInterval"/> after they were last kept, and
    /// the keys of those that ended since the last call. Taken: the next call only returns newer changes.
    /// </summary>
    public (IReadOnlyList<RouteSessionState> Changed, IReadOnlyList<string> Removed) TakeChanges()
    {
        var removed = new List<string>();
        while (_removed.TryDequeue(out var key))
        {
            removed.Add(key);
        }

        var changed = new List<RouteSessionState>();
        foreach (var (key, session) in _sessions)
        {
            var lastSeen = session.LastSeen;
            if (session.WrittenLastSeen is not { } written || lastSeen - written >= LastSeenWriteInterval)
            {
                session.WrittenLastSeen = lastSeen;
                changed.Add(State(key, session));
            }
        }

        return (changed, removed.Distinct(StringComparer.Ordinal).Where(k => !_sessions.ContainsKey(k)).ToList());
    }

    /// <summary>Every session now (to write them all at shutdown).</summary>
    public IReadOnlyList<RouteSessionState> Snapshot() => [.. _sessions.Select(s => State(s.Key, s.Value))];

    /// <summary>
    /// Takes over kept sessions (at start) that are still within their limits; returns how many. The security stamp is
    /// checked at their next request, as always.
    /// </summary>
    public int Restore(IEnumerable<RouteSessionState> sessions)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        var now = time.GetUtcNow();
        var restored = 0;
        foreach (var state in sessions)
        {
            if (state.IsExpired(now) || _sessions.Count >= MaxSessions || (state.Idle is null && state.MaxOpen is null))
            {
                continue;
            }

            var session = new Session(state.Route, state.UserId, state.SecurityStamp, state.SignedIn, state.Idle, state.MaxOpen, state.Id)
            {
                LastSeen = state.LastSeen,
                WrittenLastSeen = state.LastSeen,
            };
            if (_sessions.TryAdd(state.Key, session))
            {
                restored++;
            }
        }

        return restored;
    }

    /// <summary>
    /// Makes the sessions here those of <paramref name="sessions"/> (the standby of a high-availability pair takes over
    /// the primary's, step 74): sessions it does not have end, new ones start, and the last request of the others moves
    /// on. Returns how many were added or ended.
    /// </summary>
    public int Synchronize(IReadOnlyCollection<RouteSessionState> sessions)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        var now = time.GetUtcNow();
        var wanted = sessions.Where(s => !s.IsExpired(now) && (s.Idle is not null || s.MaxOpen is not null))
            .GroupBy(s => s.Key, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        var changed = 0;
        foreach (var key in _sessions.Keys)
        {
            if (!wanted.ContainsKey(key) && Remove(key))
            {
                changed++;
            }
        }

        foreach (var (key, state) in wanted)
        {
            if (_sessions.TryGetValue(key, out var session))
            {
                if (state.LastSeen > session.LastSeen)
                {
                    session.LastSeen = state.LastSeen;
                }
            }
            else if (_sessions.Count < MaxSessions && _sessions.TryAdd(key, new Session(
                state.Route, state.UserId, state.SecurityStamp, state.SignedIn, state.Idle, state.MaxOpen, state.Id) { LastSeen = state.LastSeen }))
            {
                changed++;
            }
        }

        return changed;
    }

    private static RouteSessionState State(string key, Session session) =>
        new(key, session.Id, session.Route, session.UserId, session.Stamp, session.SignedIn, session.Idle, session.MaxOpen, session.LastSeen);

    /// <summary>Removes a session and remembers it for <see cref="TakeChanges"/>.</summary>
    private bool Remove(string key)
    {
        if (!_sessions.TryRemove(key, out _))
        {
            return false;
        }

        if (_trackChanges)
        {
            _removed.Enqueue(key);
        }

        return true;
    }

    /// <summary>The number of open sessions.</summary>
    public int Count => _sessions.Count;

    /// <summary>
    /// Starts a session with the limits the visitor chose on the sign-in page (<paramref name="idleMinutes"/> 1 to 60,
    /// <paramref name="maxHours"/> 1 to 12, 0 for none; at least one); returns the token for the cookie.
    /// </summary>
    public string Start(string route, string userId, string securityStamp, int idleMinutes, int maxHours)
    {
        if (!AreValidLimits(idleMinutes, maxHours))
        {
            throw new ArgumentOutOfRangeException(nameof(idleMinutes), "Choose an idle time of 1 to 60 minutes, a maximum of 1 to 12 hours, or both.");
        }

        var now = time.GetUtcNow();
        Prune(now);
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        _sessions[Key(token)] = new Session(
            route, userId, securityStamp, now,
            idleMinutes > 0 ? TimeSpan.FromMinutes(idleMinutes) : null,
            maxHours > 0 ? TimeSpan.FromHours(maxHours) : null);
        return token;
    }

    /// <summary>The limits a visitor may choose: idle 1 to 60 minutes and/or a maximum of 1 to 12 hours (0: none), at least one.</summary>
    public static bool AreValidLimits(int idleMinutes, int maxHours) =>
        idleMinutes is 0 or (>= RouteAccessOptions.MinIdleMinutes and <= RouteAccessOptions.MaxIdleMinutes)
        && maxHours is 0 or (>= RouteAccessOptions.MinMaxHours and <= RouteAccessOptions.MaxMaxHours)
        && (idleMinutes > 0 || maxHours > 0);

    /// <summary>
    /// Checks the session of a request against the limits chosen at signing in and the directory, and (when valid) renews
    /// its idle time. An expired or refused session is removed.
    /// </summary>
    public RouteAccessCheck Touch(string token, RouteAccessPolicy policy, IRouteAccessDirectory directory)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(directory);

        var key = Key(token);
        if (!_sessions.TryGetValue(key, out var session) || !string.Equals(session.Route, policy.RouteName, StringComparison.Ordinal))
        {
            return RouteAccessCheck.Unknown;
        }

        var now = time.GetUtcNow();
        if ((session.Idle is { } idle && now - session.LastSeen > idle) || (session.MaxOpen is { } max && now - session.SignedIn > max))
        {
            Remove(key);
            return RouteAccessCheck.Expired;
        }

        if (!directory.Allows(session.UserId, session.Stamp, policy))
        {
            Remove(key);
            return RouteAccessCheck.Refused;
        }

        session.LastSeen = now;
        return RouteAccessCheck.Valid;
    }

    /// <summary>Ends a session (sign-out).</summary>
    public void End(string token) => Remove(Key(token));

    /// <summary>
    /// The open sessions: those whose idle time and maximum open time are not over, by route and then by when they were
    /// signed in. Narrowed to <paramref name="userId"/> and <paramref name="route"/> when given.
    /// </summary>
    public IReadOnlyList<RouteAccessSessionInfo> List(string? userId = null, string? route = null)
    {
        var now = time.GetUtcNow();
        return [.. _sessions.Values
            .Where(s => (userId is null || s.UserId == userId) && (route is null || string.Equals(s.Route, route, StringComparison.Ordinal)))
            .Select(s => Info(s))
            .Where(s => s.EndsAt is not { } end || end > now)
            .OrderBy(s => s.Route, StringComparer.OrdinalIgnoreCase)
            .ThenBy(s => s.SignedIn)];
    }

    /// <summary>
    /// Closes the session <paramref name="id"/> (only when it is one of <paramref name="userId"/>'s, when given): its
    /// next request needs a new sign-in. Returns the closed session; null when there is none (any more).
    /// </summary>
    public RouteAccessSessionInfo? Close(string id, string? userId = null)
    {
        foreach (var (key, session) in _sessions)
        {
            if (string.Equals(session.Id, id, StringComparison.Ordinal) && (userId is null || session.UserId == userId)
                && Remove(key))
            {
                return Info(session);
            }
        }

        return null;
    }

    /// <summary>Closes every session of <paramref name="route"/>; returns those that were still open (as <see cref="List"/> showed them).</summary>
    public IReadOnlyList<RouteAccessSessionInfo> CloseRoute(string route)
    {
        var now = time.GetUtcNow();
        var closed = new List<RouteAccessSessionInfo>();
        foreach (var (key, session) in _sessions)
        {
            if (string.Equals(session.Route, route, StringComparison.Ordinal) && Remove(key)
                && Info(session) is var info && (info.EndsAt is not { } end || end > now))
            {
                closed.Add(info);
            }
        }

        return closed;
    }

    private static RouteAccessSessionInfo Info(Session session)
    {
        DateTimeOffset? ends = null;
        if (session.Idle is { } idle)
        {
            ends = session.LastSeen + idle;
        }

        if (session.MaxOpen is { } max && (ends is null || session.SignedIn + max < ends))
        {
            ends = session.SignedIn + max;
        }

        return new RouteAccessSessionInfo(session.Id, session.Route, session.UserId, session.SignedIn, session.LastSeen, ends);
    }

    /// <summary>Ends every session of a user.</summary>
    public void EndUser(string userId)
    {
        foreach (var (key, session) in _sessions)
        {
            if (session.UserId == userId)
            {
                Remove(key);
            }
        }
    }

    private void Prune(DateTimeOffset now)
    {
        // Longer than any session can live (12 hours), or idle for longer than any idle limit (1 hour) is not enough to
        // drop a fixed-period session, so only the first rule applies to all; the count limit is the other bound.
        if (now - _pruned < TimeSpan.FromMinutes(1) && _sessions.Count < MaxSessions)
        {
            return;
        }

        _pruned = now;
        var maxAge = TimeSpan.FromHours(RouteAccessOptions.MaxMaxHours + 1);
        foreach (var (key, session) in _sessions)
        {
            if (now - session.SignedIn > maxAge)
            {
                Remove(key);
            }
        }

        if (_sessions.Count >= MaxSessions)
        {
            foreach (var key in _sessions.OrderBy(s => s.Value.LastSeen).Take(_sessions.Count - (MaxSessions * 9 / 10)).Select(s => s.Key).ToList())
            {
                Remove(key);
            }
        }
    }

    /// <summary>Only a hash of the token is kept, so the sessions cannot be used from a memory dump of the keys.</summary>
    private static string Key(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
}
