using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using FASoft.Waf.Data;
using FASoft.Waf.Proxy;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// The accounts behind the sign-in of protected routes: an in-memory picture of who may open what (rebuilt when users
/// or teams change, and every few seconds as a safety net), and the checking of passwords and codes with the same
/// accounts, lockout and throttling as the admin UI.
/// </summary>
/// <remarks>
/// Requests never wait for the database: they read the picture. When it cannot be made, protected routes fail closed.
/// Changes made through the directory (roles, teams, members, invitations) are in the picture before the change is
/// answered; other changes of an account (password, two-factor, lock) within a few seconds, and a changed password or
/// two-factor setting ends the sessions of that user because the security stamp is part of what a session is checked
/// against.
/// </remarks>
internal sealed partial class IdentityRouteAccess(
    IServiceScopeFactory scopes, SignInThrottle throttle, DirectoryChangeNotifier notifier, RouteAccessSessions sessions, TimeProvider time,
    ILogger<IdentityRouteAccess> logger) : BackgroundService, IRouteAccessDirectory, IRouteSignIn, IOpenRoutes, IRouteSignInLog
{
    /// <summary>How the users of identity providers are shown under Open routes (in memory: after a restart, their id).</summary>
    private readonly ConcurrentDictionary<string, string> _externalNames = new(StringComparer.Ordinal);

    public async Task RecordAsync(HttpContext context, RouteAccessPolicy policy, FASoft.Waf.Engine.Tokens.SignedInUser user, bool allowed)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(user);
        var userId = RouteAccessPolicy.ExternalUserPrefix(policy.Provider!) + user.Subject;
        var name = $"{user.Display} ({policy.Provider})";
        if (allowed)
        {
            if (_externalNames.Count >= RouteAccessSessions.MaxSessions)
            {
                _externalNames.Clear();
            }

            _externalNames[userId] = name;
        }

        await using var scope = scopes.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<SignInHistory>().RecordExternalAsync(context, allowed, userId, name, policy.RouteName).ConfigureAwait(false);
    }

    /// <summary>How often the picture is rebuilt even without a notice.</summary>
    public static readonly TimeSpan RefreshInterval = TimeSpan.FromSeconds(2);

    /// <summary>How long the password step stays valid for the code.</summary>
    public static readonly TimeSpan PendingValidity = TimeSpan.FromMinutes(5);

    private const int MaxPending = 1000;
    private const int MaxCodeAttempts = 5;

    private sealed record Entry(string Id, string UserName, string Stamp, bool Usable, HashSet<string> Teams);

    private sealed class Pending(string userId, string route, DateTimeOffset expires)
    {
        public string UserId { get; } = userId;

        public string Route { get; } = route;

        public DateTimeOffset Expires { get; } = expires;

        public int Attempts { get; set; }
    }

    private volatile Dictionary<string, Entry>? _users;
    private readonly ConcurrentDictionary<string, Pending> _pending = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _building = new(1, 1);

    public bool IsReady => _users is not null;

    public bool Allows(string userId, string securityStamp, RouteAccessPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        return _users is { } users && users.TryGetValue(userId, out var entry) && Matches(entry, securityStamp, policy);
    }

    private static bool Matches(Entry entry, string securityStamp, RouteAccessPolicy policy) =>
        entry.Usable
        && string.Equals(entry.Stamp, securityStamp, StringComparison.Ordinal)
        && (policy.Users.Contains(entry.UserName, StringComparer.OrdinalIgnoreCase) || policy.Teams.Any(t => entry.Teams.Contains(t)));

    // ---- Open routes, for the admin UI ----

    public IReadOnlyList<OpenRoute> List(string? userId = null, string? route = null) => [.. sessions.List(userId, route).Select(Named)];

    public OpenRoute? Close(string id, string? userId = null) => sessions.Close(id, userId) is { } closed ? Named(closed) : null;

    public IReadOnlyList<OpenRoute> CloseRoute(string route) => [.. sessions.CloseRoute(route).Select(Named)];

    private OpenRoute Named(RouteAccessSessionInfo session) => new(
        session.Id, session.Route, session.UserId,
        _users is { } users && users.TryGetValue(session.UserId, out var user) ? user.UserName
            : _externalNames.TryGetValue(session.UserId, out var external) ? external : session.UserId,
        session.SignedIn, session.LastSeen, session.EndsAt);

    // ---- The picture ----

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        notifier.Changed += RebuildAsync;
        await RebuildAsync().ConfigureAwait(false);
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        notifier.Changed -= RebuildAsync;
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(RefreshInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await RebuildAsync().ConfigureAwait(false);
                Prune();
            }
        }
        catch (OperationCanceledException)
        {
            // stopping
        }
    }

    /// <summary>Makes the picture again from <c>identity.db</c>. Failing keeps the old picture (and the first failure keeps the routes closed).</summary>
    public async Task RebuildAsync()
    {
        await _building.WaitAsync().ConfigureAwait(false);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AdminIdentityDbContext>();
            var users = await db.Users.AsNoTracking().Select(u => new { u.Id, u.UserName, u.SecurityStamp }).ToListAsync().ConfigureAwait(false);
            var open = (await db.UserInvites.AsNoTracking().Where(i => i.CompletedAtUtc == null).Select(i => i.UserId).ToListAsync().ConfigureAwait(false)).ToHashSet(StringComparer.Ordinal);
            var members = await (from m in db.TeamMembers.AsNoTracking() join t in db.Teams.AsNoTracking() on m.TeamId equals t.Id select new { m.UserId, t.Name })
                .ToListAsync().ConfigureAwait(false);
            var teams = members.GroupBy(m => m.UserId, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Select(m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase), StringComparer.Ordinal);

            var picture = new Dictionary<string, Entry>(StringComparer.Ordinal);
            foreach (var user in users)
            {
                picture[user.Id] = new Entry(
                    user.Id, user.UserName ?? string.Empty, user.SecurityStamp ?? string.Empty, !open.Contains(user.Id),
                    teams.TryGetValue(user.Id, out var memberOf) ? memberOf : new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            }

            var before = _users;
            _users = picture;

            // Sessions of users who were deleted end with them (a session is also checked on every request).
            if (before is not null)
            {
                foreach (var id in before.Keys.Where(id => !picture.ContainsKey(id)))
                {
                    sessions.EndUser(id);
                }
            }
        }
#pragma warning disable CA1031 // Any failure: keep the old picture; without one the protected routes stay closed.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogRebuildFailed(logger, ex);
        }
        finally
        {
            _building.Release();
        }
    }

    private void Prune()
    {
        var now = time.GetUtcNow();
        foreach (var (key, pending) in _pending)
        {
            if (pending.Expires <= now)
            {
                _pending.TryRemove(key, out _);
            }
        }
    }

    // ---- Signing in ----

    public async Task<RouteSignInResult> PasswordAsync(HttpContext context, RouteAccessPolicy policy, string userName, string password)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(policy);

        if (!IsReady)
        {
            return new RouteSignInResult(RouteSignInStep.Unavailable);
        }

        await using var scope = scopes.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var history = scope.ServiceProvider.GetRequiredService<SignInHistory>();
        var directory = scope.ServiceProvider.GetRequiredService<AdminDirectory>();
        var ip = SignInHistory.ClientIp(context);
        var user = string.IsNullOrEmpty(userName) ? null : await users.FindByNameAsync(userName).ConfigureAwait(false);

        if (throttle.IsBlocked(ip, out var remaining))
        {
            await history.RecordAsync(context, SignInOutcome.Throttled, user).ConfigureAwait(false);
            return new RouteSignInResult(RouteSignInStep.Throttled, RetryAfter: remaining);
        }

        if (user is null)
        {
            throttle.RecordFailure(ip);
            await history.RecordAsync(context, SignInOutcome.UnknownUser, null).ConfigureAwait(false);
            return new RouteSignInResult(RouteSignInStep.Failed);
        }

        if (await users.IsLockedOutAsync(user).ConfigureAwait(false))
        {
            throttle.RecordFailure(ip);
            await history.RecordAsync(context, SignInOutcome.LockedOut, user).ConfigureAwait(false);
            return new RouteSignInResult(RouteSignInStep.LockedOut);
        }

        // An invitation that has expired: its one-time password does not work any more (answered like a wrong password).
        var invite = await directory.GetInviteAsync(user.Id).ConfigureAwait(false);
        var setupOpen = invite is { CompletedAtUtc: null };
        if ((setupOpen && invite!.ExpiresAtUtc <= time.GetUtcNow().UtcDateTime) || !await users.CheckPasswordAsync(user, password).ConfigureAwait(false))
        {
            await users.AccessFailedAsync(user).ConfigureAwait(false);
            throttle.RecordFailure(ip);
            var locked = await users.IsLockedOutAsync(user).ConfigureAwait(false);
            await history.RecordAsync(context, locked ? SignInOutcome.LockedOut : SignInOutcome.WrongPassword, user).ConfigureAwait(false);
            return new RouteSignInResult(locked ? RouteSignInStep.LockedOut : RouteSignInStep.Failed);
        }

        await users.ResetAccessFailedCountAsync(user).ConfigureAwait(false);
        if (setupOpen)
        {
            return new RouteSignInResult(RouteSignInStep.SetupNotFinished);
        }

        // The picture decides, as it does for every later request: make it current when this user's stamp changed.
        if (!Allows(user.Id, user.SecurityStamp ?? string.Empty, policy))
        {
            await RebuildAsync().ConfigureAwait(false);
            if (!Allows(user.Id, user.SecurityStamp ?? string.Empty, policy))
            {
                await history.RecordAsync(context, SignInOutcome.RouteNoAccess, user, policy.RouteName).ConfigureAwait(false);
                return new RouteSignInResult(RouteSignInStep.NoAccess);
            }
        }

        if (await users.GetTwoFactorEnabledAsync(user).ConfigureAwait(false))
        {
            if (_pending.Count >= MaxPending)
            {
                Prune();
            }

            var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            _pending[token] = new Pending(user.Id, policy.RouteName, time.GetUtcNow() + PendingValidity);
            await history.RecordAsync(context, SignInOutcome.TwoFactorRequired, user).ConfigureAwait(false);
            return new RouteSignInResult(RouteSignInStep.NeedsCode, PendingToken: token);
        }

        throttle.RecordSuccess(ip);
        await history.RecordAsync(context, SignInOutcome.RouteSignedIn, user, policy.RouteName).ConfigureAwait(false);
        return new RouteSignInResult(RouteSignInStep.SignedIn, user.Id, user.SecurityStamp ?? string.Empty);
    }

    public async Task<RouteSignInResult> CodeAsync(HttpContext context, RouteAccessPolicy policy, string pendingToken, string code)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(policy);

        if (!IsReady)
        {
            return new RouteSignInResult(RouteSignInStep.Unavailable);
        }

        if (!_pending.TryGetValue(pendingToken ?? string.Empty, out var pending) || pending.Expires <= time.GetUtcNow()
            || !string.Equals(pending.Route, policy.RouteName, StringComparison.Ordinal))
        {
            _pending.TryRemove(pendingToken ?? string.Empty, out _);
            return new RouteSignInResult(RouteSignInStep.Failed);
        }

        await using var scope = scopes.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var history = scope.ServiceProvider.GetRequiredService<SignInHistory>();
        var ip = SignInHistory.ClientIp(context);
        var user = await users.FindByIdAsync(pending.UserId).ConfigureAwait(false);
        if (user is null)
        {
            _pending.TryRemove(pendingToken!, out _);
            return new RouteSignInResult(RouteSignInStep.Failed);
        }

        if (throttle.IsBlocked(ip, out var remaining))
        {
            await history.RecordAsync(context, SignInOutcome.Throttled, user).ConfigureAwait(false);
            return new RouteSignInResult(RouteSignInStep.Throttled, RetryAfter: remaining);
        }

        if (await users.IsLockedOutAsync(user).ConfigureAwait(false))
        {
            return new RouteSignInResult(RouteSignInStep.LockedOut);
        }

        var normalized = AdminSignIn.NormalizeCode(code ?? string.Empty);
        var valid = await users.VerifyTwoFactorTokenAsync(user, users.Options.Tokens.AuthenticatorTokenProvider, normalized).ConfigureAwait(false)
            || (await users.RedeemTwoFactorRecoveryCodeAsync(user, (code ?? string.Empty).Replace(" ", string.Empty, StringComparison.Ordinal).Trim()).ConfigureAwait(false)).Succeeded;
        if (!valid)
        {
            await users.AccessFailedAsync(user).ConfigureAwait(false);
            throttle.RecordFailure(ip);
            pending.Attempts++;
            if (pending.Attempts >= MaxCodeAttempts)
            {
                _pending.TryRemove(pendingToken!, out _);
            }

            var locked = await users.IsLockedOutAsync(user).ConfigureAwait(false);
            await history.RecordAsync(context, locked ? SignInOutcome.LockedOut : SignInOutcome.TwoFactorFailed, user).ConfigureAwait(false);
            return new RouteSignInResult(locked ? RouteSignInStep.LockedOut : RouteSignInStep.Failed, PendingToken: locked ? null : pendingToken);
        }

        _pending.TryRemove(pendingToken!, out _);
        await users.ResetAccessFailedCountAsync(user).ConfigureAwait(false);
        throttle.RecordSuccess(ip);
        await history.RecordAsync(context, SignInOutcome.RouteSignedIn, user, policy.RouteName).ConfigureAwait(false);
        return new RouteSignInResult(RouteSignInStep.SignedIn, user.Id, user.SecurityStamp ?? string.Empty);
    }

    [LoggerMessage(EventId = 620, Level = LogLevel.Warning, Message = "The picture of who may open the protected routes could not be made; protected routes stay closed until it can.")]
    private static partial void LogRebuildFailed(ILogger logger, Exception exception);
}
