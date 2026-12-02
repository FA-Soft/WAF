using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using FASoft.Waf.Engine.Tokens;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace FASoft.Waf.Proxy;

/// <summary>An identity provider as the sign-in of websites uses it (step 80.2): its client ID and what was read of it.</summary>
/// <param name="Provider">The provider's name.</param>
/// <param name="ClientId">The gateway's client ID at the provider.</param>
/// <param name="Keys">Its keys and endpoints, as last read.</param>
public sealed record OidcClient(string Provider, string ClientId, ProviderKeys Keys);

/// <summary>The identity providers the sign-in of websites talks to (implemented by the host, which reads them).</summary>
public interface IIdentityProviderClient
{
    /// <summary>The provider, when it has a client ID and its keys and sign-in endpoints were read; null otherwise.</summary>
    OidcClient? Find(string provider);

    /// <summary>Exchanges a sign-in code for the ID token at the provider's token endpoint (with PKCE and the client secret).</summary>
    /// <exception cref="InvalidDataException">The provider refused, or did not answer usably (the message says why).</exception>
    Task<string> RedeemCodeAsync(string provider, string code, string redirectUri, string codeVerifier, CancellationToken cancellationToken);

    /// <summary>Asks for the provider's keys to be read again (a key it does not know yet).</summary>
    void RequestRefresh(string provider);
}

/// <summary>Records sign-ins through an identity provider in the login history and the audit log.</summary>
public interface IRouteSignInLog
{
    Task RecordAsync(HttpContext context, RouteAccessPolicy policy, SignedInUser user, bool allowed);
}

/// <summary>Used while no host provides them: no provider can be used (the sign-in answers 503), nothing is recorded.</summary>
public sealed class NoIdentityProviderClient : IIdentityProviderClient, IRouteSignInLog
{
    public static NoIdentityProviderClient Instance { get; } = new();

    public OidcClient? Find(string provider) => null;

    public Task<string> RedeemCodeAsync(string provider, string code, string redirectUri, string codeVerifier, CancellationToken cancellationToken) =>
        throw new InvalidDataException("No identity provider is available.");

    public void RequestRefresh(string provider)
    {
    }

    public Task RecordAsync(HttpContext context, RouteAccessPolicy policy, SignedInUser user, bool allowed) => Task.CompletedTask;
}

/// <summary>
/// The sessions of a route with a sign-in through an identity provider are checked against the route itself, not the
/// gateway's accounts: the session is of this provider, and the route's rules of who may enter are still those it was
/// made under (changing them ends the sessions, so everyone is checked again).
/// </summary>
internal sealed class ProviderAccessDirectory : IRouteAccessDirectory
{
    public static ProviderAccessDirectory Instance { get; } = new();

    public bool IsReady => true;

    public bool Allows(string userId, string securityStamp, RouteAccessPolicy policy) =>
        policy.Provider is { } provider
        && userId.StartsWith(RouteAccessPolicy.ExternalUserPrefix(provider), StringComparison.Ordinal)
        && string.Equals(securityStamp, policy.ProviderStamp, StringComparison.Ordinal);
}

/// <summary>
/// The sign-ins under way (step 80.2): from sending the visitor to the provider until it comes back, at most
/// <see cref="Validity"/>. Each is used once. In memory only: a restart in between means starting again.
/// </summary>
public sealed class OidcSignIns(TimeProvider time)
{
    public static readonly TimeSpan Validity = TimeSpan.FromMinutes(10);

    public const int MaxPending = 10_000;

    internal sealed record Pending(string Route, string Host, string ReturnUrl, string Verifier, string Nonce, string BrowserHash, DateTimeOffset Expires);

    private readonly ConcurrentDictionary<string, Pending> _pending = new(StringComparer.Ordinal);

    internal void Add(string state, Pending pending)
    {
        var now = time.GetUtcNow();
        if (_pending.Count >= MaxPending)
        {
            foreach (var (key, old) in _pending)
            {
                if (old.Expires <= now)
                {
                    _pending.TryRemove(key, out _);
                }
            }

            if (_pending.Count >= MaxPending)
            {
                foreach (var key in _pending.OrderBy(p => p.Value.Expires).Take(MaxPending / 10).Select(p => p.Key).ToList())
                {
                    _pending.TryRemove(key, out _);
                }
            }
        }

        _pending[Hash(state)] = pending;
    }

    /// <summary>Takes the sign-in of <paramref name="state"/> (once); null when unknown, used or expired.</summary>
    internal Pending? Take(string state) =>
        _pending.TryRemove(Hash(state), out var pending) && pending.Expires > time.GetUtcNow() ? pending : null;

    internal DateTimeOffset Expiry => time.GetUtcNow() + Validity;

    internal static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}

/// <summary>
/// The sign-in of a route through an OpenID Connect provider (step 80.2): the authorization code flow with PKCE, a
/// state bound to the browser and a nonce, the redirect back to the route's own host under the reserved
/// <c>/.waf/access/</c> path. The provider's tokens stay on the gateway: the browser only gets the gateway's own random
/// session cookie, as with the local sign-in.
/// </summary>
internal static partial class OidcSignIn
{
    /// <summary>The cookie that binds a sign-in under way to the browser that started it.</summary>
    public const string BrowserCookie = "WafAccessOidc";

    public const string CallbackPath = RouteAccessMiddleware.ReservedPath + "/callback";

    private static string Random(int bytes) => Base64Url(RandomNumberGenerator.GetBytes(bytes));

    private static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>The address the provider sends the visitor back to: the route's own host.</summary>
    public static string RedirectUri(HttpRequest request) => $"{request.Scheme}://{request.Host.Value}{CallbackPath}";

    /// <summary>Sends the visitor to the provider to sign in.</summary>
    public static async Task StartAsync(HttpContext context, IServiceProvider services, RouteAccessPolicy policy, string returnUrl, bool chooseAccount)
    {
        var clients = services.GetService<IIdentityProviderClient>() ?? NoIdentityProviderClient.Instance;
        var language = VisitorTexts.LanguageOf(context.Request);
        if (clients.Find(policy.Provider!) is not { Keys.AuthorizationEndpoint: { } authorize } client)
        {
            clients.RequestRefresh(policy.Provider!);
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await AccessPages.WriteAsync(context, AccessPages.Message(language, "Signing in is not possible now. Try again later.")).ConfigureAwait(false);
            return;
        }

        var state = Random(32);
        var nonce = Random(32);
        var verifier = Random(32);
        var browser = Random(24);
        var signIns = services.GetRequiredService<OidcSignIns>();
        signIns.Add(state, new OidcSignIns.Pending(policy.RouteName, context.Request.Host.Host, returnUrl, verifier, nonce, OidcSignIns.Hash(browser), signIns.Expiry));
        context.Response.Cookies.Append(BrowserCookie, browser, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax, // sent when the provider sends the visitor back (a top-level GET)
            Secure = context.Request.IsHttps,
            Path = RouteAccessMiddleware.ReservedPath,
            MaxAge = OidcSignIns.Validity,
        });

        var query = new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = client.ClientId,
            ["redirect_uri"] = RedirectUri(context.Request),
            ["scope"] = "openid profile email",
            ["state"] = state,
            ["nonce"] = nonce,
            ["code_challenge"] = Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["code_challenge_method"] = "S256",
            ["response_mode"] = "query",
        };
        if (chooseAccount)
        {
            query["prompt"] = "select_account";
        }

        context.Response.Headers.CacheControl = "no-store";
        context.Response.StatusCode = StatusCodes.Status302Found;
        context.Response.Headers.Location = authorize + (authorize.Contains('?', StringComparison.Ordinal) ? "&" : "?")
            + string.Join("&", query.Select(p => $"{p.Key}={Uri.EscapeDataString(p.Value)}"));
    }

    /// <summary>The visitor comes back from the provider: the code is redeemed, the ID token checked, and a session started.</summary>
    public static async Task CallbackAsync(HttpContext context, IServiceProvider services)
    {
        var language = VisitorTexts.LanguageOf(context.Request);
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(OidcSignIn).FullName!);
        context.Response.Headers.CacheControl = "no-store";
        var query = context.Request.Query;
        var browser = context.Request.Cookies[BrowserCookie];
        context.Response.Cookies.Delete(BrowserCookie, new CookieOptions { Path = RouteAccessMiddleware.ReservedPath });

        var pending = query["state"].ToString() is { Length: > 0 } state ? services.GetRequiredService<OidcSignIns>().Take(state) : null;
        if (pending is null || string.IsNullOrEmpty(browser)
            || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(OidcSignIns.Hash(browser)), Encoding.ASCII.GetBytes(pending.BrowserHash))
            || !string.Equals(pending.Host, context.Request.Host.Host, StringComparison.OrdinalIgnoreCase))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await AccessPages.WriteAsync(context, AccessPages.Message(language, "This sign-in took too long or was already used. Open the page again to sign in.")).ConfigureAwait(false);
            return;
        }

        if (RouteAccessEndpoints.FindRoute(context, services, pending.Route) is not { Policy.Provider: { } provider } found)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        var clients = services.GetService<IIdentityProviderClient>() ?? NoIdentityProviderClient.Instance;
        if (query["error"].ToString() is { Length: > 0 } error)
        {
            LogProviderRefused(logger, provider, found.Policy.RouteName, Printable(error), Printable(query["error_description"].ToString()));
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await AccessPages.WriteAsync(context, AccessPages.Retry(language, "The identity provider did not sign you in.", found.Policy.PathPrefix)).ConfigureAwait(false);
            return;
        }

        SignedInUser user;
        try
        {
            var idToken = await clients.RedeemCodeAsync(provider, query["code"].ToString(), RedirectUri(context.Request), pending.Verifier, context.RequestAborted).ConfigureAwait(false);
            if (clients.Find(provider) is not { } client)
            {
                throw new InvalidDataException($"Identity provider '{provider}' is not available.");
            }

            var (checkedUser, problem) = await IdTokens.ValidateAsync(idToken, client.Keys, client.ClientId, pending.Nonce, services.GetRequiredService<TimeProvider>().GetUtcNow()).ConfigureAwait(false);
            if (checkedUser is null)
            {
                if (problem?.Contains("does not publish", StringComparison.Ordinal) == true)
                {
                    clients.RequestRefresh(provider);
                }

                throw new InvalidDataException(problem);
            }

            user = checkedUser;
        }
        catch (InvalidDataException ex)
        {
            LogSignInFailed(logger, provider, found.Policy.RouteName, ex.Message);
            context.Response.StatusCode = StatusCodes.Status502BadGateway;
            await AccessPages.WriteAsync(context, AccessPages.Retry(language, "Signing in through the identity provider did not work.", found.Policy.PathPrefix)).ConfigureAwait(false);
            return;
        }

        var log = services.GetService<IRouteSignInLog>() ?? NoIdentityProviderClient.Instance;
        if (!found.Policy.AllowsUser(user))
        {
            await log.RecordAsync(context, found.Policy, user, allowed: false).ConfigureAwait(false);
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await AccessPages.WriteAsync(context, AccessPages.NoAccess(language, user.Display, found.Policy.RouteName, pending.ReturnUrl)).ConfigureAwait(false);
            return;
        }

        var sessions = services.GetRequiredService<RouteAccessSessions>();
        var token = sessions.Start(
            found.Policy.RouteName, RouteAccessPolicy.ExternalUserPrefix(provider) + user.Subject, found.Policy.ProviderStamp,
            found.Policy.IdleMinutes, found.Policy.MaxHours);
        context.Response.Cookies.Append(found.Policy.CookieName, token, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = context.Request.IsHttps,
            Path = found.Policy.PathPrefix,
        });
        await log.RecordAsync(context, found.Policy, user, allowed: true).ConfigureAwait(false);
        context.Response.StatusCode = StatusCodes.Status302Found;
        context.Response.Headers.Location = pending.ReturnUrl;
    }

    /// <summary>Where to send a visitor who signed out, to sign out at the provider too; null when the route does not or cannot.</summary>
    public static string? ProviderSignOut(HttpContext context, IServiceProvider services, RouteAccessPolicy policy)
    {
        if (!policy.SignOutAtProvider || policy.Provider is not { } provider
            || (services.GetService<IIdentityProviderClient>() ?? NoIdentityProviderClient.Instance).Find(provider) is not { Keys.EndSessionEndpoint: { } endSession } client)
        {
            return null;
        }

        var back = $"{context.Request.Scheme}://{context.Request.Host.Value}{policy.PathPrefix}";
        return endSession + (endSession.Contains('?', StringComparison.Ordinal) ? "&" : "?")
            + $"client_id={Uri.EscapeDataString(client.ClientId)}&post_logout_redirect_uri={Uri.EscapeDataString(back)}";
    }

    private static string Printable(string value) => new([.. value.Where(c => !char.IsControl(c)).Take(300)]);

    [LoggerMessage(EventId = 302, Level = LogLevel.Warning, Message = "Identity provider '{Provider}' did not sign a visitor of route '{Route}' in: {Error} {Description}")]
    private static partial void LogProviderRefused(ILogger logger, string provider, string route, string error, string description);

    [LoggerMessage(EventId = 303, Level = LogLevel.Warning, Message = "The sign-in of a visitor of route '{Route}' through identity provider '{Provider}' failed: {Reason}")]
    private static partial void LogSignInFailed(ILogger logger, string provider, string route, string reason);
}
