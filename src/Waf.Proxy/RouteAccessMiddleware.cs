using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Model;

namespace FASoft.Waf.Proxy;

/// <summary>
/// Pipeline step 6: the sign-in of protected routes. A request to a route with a sign-in only goes on with a valid
/// session; without one the visitor is sent to the sign-in page (a browser) or gets 401 (anything else). The cookie of
/// the session never reaches the backend.
/// </summary>
/// <remarks>
/// Runs after the WAF (attackers and floods are stopped before they reach the sign-in page, and the sign-in page is
/// judged by the same rules) and before the request is forwarded. Without an account picture (<see cref="IRouteAccessDirectory.IsReady"/>)
/// protected routes fail closed with 503; public routes are not affected.
/// </remarks>
public sealed class RouteAccessMiddleware(RequestDelegate next, IRouteAccessDirectory directory, RouteAccessSessions sessions)
{
    /// <summary><see cref="HttpContext.Items"/> key set on a request that was turned away for want of a sign-in (for the request log).</summary>
    public const string RequiredItemKey = "WafAccessRequired";

    /// <summary>The reserved path of the gateway's own sign-in pages; never forwarded.</summary>
    public const string ReservedPath = "/.waf/access";

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var route = context.GetEndpoint()?.Metadata.GetMetadata<RouteModel>()?.Config;
        if (RouteAccessPolicy.FromMetadata(route?.Metadata, route?.RouteId ?? string.Empty) is not { } policy)
        {
            return next(context);
        }

        // A sign-in through an identity provider (step 80.2) is checked against the route, not the gateway's accounts.
        var checker = policy.Provider is null ? directory : ProviderAccessDirectory.Instance;
        if (!checker.IsReady)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.Headers.CacheControl = "no-store";
            return context.Response.WriteAsync(VisitorTexts.Get(VisitorTexts.LanguageOf(context.Request), "Service unavailable. The web application firewall is not ready."));
        }

        if (context.Request.Cookies.TryGetValue(policy.CookieName, out var token) && !string.IsNullOrEmpty(token)
            && sessions.Touch(token, policy, checker) == RouteAccessCheck.Valid)
        {
            RemoveOwnCookies(context.Request);
            return next(context);
        }

        return ChallengeAsync(context, policy);
    }

    private static Task ChallengeAsync(HttpContext context, RouteAccessPolicy policy)
    {
        context.Items[RequiredItemKey] = true;
        context.Response.Headers.CacheControl = "no-store";
        var returnUrl = context.Request.Path + context.Request.QueryString;
        var signIn = $"{ReservedPath}/sign-in?route={Uri.EscapeDataString(policy.RouteName)}&return={Uri.EscapeDataString(returnUrl)}";

        if (WantsPage(context.Request))
        {
            context.Response.StatusCode = StatusCodes.Status302Found;
            context.Response.Headers.Location = signIn;
            return Task.CompletedTask;
        }

        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.Headers.WWWAuthenticate = $"Gateway realm=\"{policy.RouteName}\"";
        context.Response.ContentType = "application/json";
        return context.Response.WriteAsync(JsonSerializer.Serialize(new { error = "sign-in required", signIn }));
    }

    /// <summary>A browser asking for a page: <c>Accept</c> names text/html.</summary>
    private static bool WantsPage(HttpRequest request) => GatewayPages.WantsPage(request);

    /// <summary>The gateway's own cookies (the sessions and the sign-in form's token) are not for the backend.</summary>
    private static void RemoveOwnCookies(HttpRequest request) =>
        GatewayPages.RemoveCookies(request, pair =>
            pair.StartsWith(RouteAccessPolicy.CookiePrefix, StringComparison.Ordinal) || pair.StartsWith(RouteAccessEndpoints.CsrfCookie, StringComparison.Ordinal)
            || pair.StartsWith(OidcSignIn.BrowserCookie + "=", StringComparison.Ordinal));
}

/// <summary>The gateway's own sign-in pages for protected routes, under <see cref="RouteAccessMiddleware.ReservedPath"/> on the hosts of those routes.</summary>
public static class RouteAccessEndpoints
{
    /// <summary>The cookie with the token of the sign-in form (checked against the form's hidden field).</summary>
    public const string CsrfCookie = "WafAccessForm";

    /// <summary>Adds the sign-in endpoints; they are judged by the WAF like every public request.</summary>
    public static IEndpointRouteBuilder MapRouteAccess(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        endpoints.MapGet(RouteAccessMiddleware.ReservedPath + "/sign-in", (HttpContext context, IServiceProvider services) => Page(context, services));
        endpoints.MapPost(RouteAccessMiddleware.ReservedPath + "/sign-in", (HttpContext context, IServiceProvider services) => SignInAsync(context, services));
        endpoints.MapGet(RouteAccessMiddleware.ReservedPath + "/sign-out", (HttpContext context, IServiceProvider services) => SignOutAsync(context, services));
        endpoints.MapGet(OidcSignIn.CallbackPath, (HttpContext context, IServiceProvider services) => OidcSignIn.CallbackAsync(context, services));
        return endpoints;
    }

    private static (RouteAccessPolicy Policy, RouteConfig Route)? Find(HttpContext context, IServiceProvider services, string? routeName)
    {
        if (string.IsNullOrEmpty(routeName))
        {
            return null;
        }

        var route = services.GetRequiredService<InMemoryConfigProvider>().GetConfig().Routes.FirstOrDefault(r => r.RouteId == routeName);
        if (route is null || RouteAccessPolicy.FromMetadata(route.Metadata, route.RouteId) is not { } policy)
        {
            return null;
        }

        // Only on the host names of the route: the page is not a way to probe other hosts.
        return HostMatches(route.Match.Hosts, context.Request.Host.Host) ? (policy, route) : null;
    }

    /// <summary>The sign-in of <paramref name="routeName"/>, when it has one and is served on this request's host.</summary>
    internal static (RouteAccessPolicy Policy, RouteConfig Route)? FindRoute(HttpContext context, IServiceProvider services, string? routeName) =>
        Find(context, services, routeName);

    internal static bool HostMatches(IReadOnlyList<string>? hosts, string host)
    {
        if (hosts is null || hosts.Count == 0)
        {
            return true;
        }

        return hosts.Any(h => h.StartsWith("*.", StringComparison.Ordinal)
            ? host.EndsWith(h[1..], StringComparison.OrdinalIgnoreCase) && host.Length > h.Length - 1
            : string.Equals(h, host, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The path to go back to after signing in: a path on this site, never another address, never the sign-in pages.</summary>
    internal static string SafeReturn(string? returnUrl, RouteAccessPolicy policy) => GatewayPages.SafeReturn(returnUrl, policy.PathPrefix);

    private static async Task Page(HttpContext context, IServiceProvider services)
    {
        var routeName = context.Request.Query["route"].ToString();
        if (Find(context, services, routeName) is not { } found)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        if (found.Policy.Provider is not null)
        {
            // Sign in at the identity provider (step 80.2): there is no form of the gateway's own.
            await OidcSignIn.StartAsync(context, services, found.Policy, SafeReturn(context.Request.Query["return"], found.Policy),
                chooseAccount: context.Request.Query["prompt"] == "select_account").ConfigureAwait(false);
            return;
        }

        var token = NewFormToken(context);
        await AccessPages.WriteAsync(context, AccessPages.SignInForm(
            VisitorTexts.LanguageOf(context.Request), routeName, SafeReturn(context.Request.Query["return"], found.Policy), token,
            Limits.Of(found.Policy))).ConfigureAwait(false);
    }

    private static async Task SignInAsync(HttpContext context, IServiceProvider services)
    {
        if (!context.Request.HasFormContentType)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        var form = await context.Request.ReadFormAsync(context.RequestAborted).ConfigureAwait(false);
        var routeName = form["route"].ToString();
        if (Find(context, services, routeName) is not { Policy.Provider: null } found)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        // The form's token must be the one in the cookie (a form on another site cannot know it).
        var cookie = context.Request.Cookies[CsrfCookie] ?? string.Empty;
        var posted = form["token"].ToString();
        if (cookie.Length == 0 || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(cookie), Encoding.UTF8.GetBytes(posted)))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        var language = VisitorTexts.LanguageOf(context.Request);
        var returnUrl = SafeReturn(form["return"], found.Policy);
        var signIn = services.GetRequiredService<IRouteSignIn>();
        var pending = form["pending"].ToString();

        // How long the access lasts: chosen by the visitor (the route's settings are the defaults on the page).
        var limits = Limits.From(form["idle"], form["hours"]);
        if (limits is null)
        {
            await AccessPages.WriteAsync(context, AccessPages.SignInForm(language, routeName, returnUrl, NewFormToken(context),
                Limits.Of(found.Policy), "Choose an idle time of 1 to 60 minutes, a maximum time of 1 to 12 hours, or both.", form["userName"].ToString())).ConfigureAwait(false);
            return;
        }

        var result = pending.Length > 0
            ? await signIn.CodeAsync(context, found.Policy, pending, form["code"].ToString().Trim()).ConfigureAwait(false)
            : await signIn.PasswordAsync(context, found.Policy, form["userName"].ToString().Trim(), form["password"].ToString()).ConfigureAwait(false);

        context.Response.Headers.CacheControl = "no-store";
        switch (result.Step)
        {
            case RouteSignInStep.SignedIn:
                var sessions = services.GetRequiredService<RouteAccessSessions>();
                var session = sessions.Start(found.Policy.RouteName, result.UserId!, result.SecurityStamp!, limits.Value.Idle, limits.Value.Hours);
                context.Response.Cookies.Append(found.Policy.CookieName, session, new CookieOptions
                {
                    HttpOnly = true,
                    SameSite = SameSiteMode.Lax,
                    Secure = context.Request.IsHttps,
                    Path = found.Policy.PathPrefix,
                });
                context.Response.Cookies.Delete(CsrfCookie);
                context.Response.StatusCode = StatusCodes.Status302Found;
                context.Response.Headers.Location = returnUrl;
                return;

            case RouteSignInStep.NeedsCode:
                await AccessPages.WriteAsync(context, AccessPages.CodeForm(language, routeName, returnUrl, NewFormToken(context), result.PendingToken!, limits.Value, null)).ConfigureAwait(false);
                return;

            case RouteSignInStep.Throttled:
                context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                context.Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(result.RetryAfter.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
                await AccessPages.WriteAsync(context, AccessPages.Message(language, "Too many attempts. Try again in a few minutes.")).ConfigureAwait(false);
                return;

            case RouteSignInStep.LockedOut:
                await AccessPages.WriteAsync(context, AccessPages.SignInForm(language, routeName, returnUrl, NewFormToken(context), limits.Value, "This account is locked for a while after too many wrong attempts. Try again later.")).ConfigureAwait(false);
                return;

            case RouteSignInStep.NoAccess:
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await AccessPages.WriteAsync(context, AccessPages.Message(language, "This account may not open this page.")).ConfigureAwait(false);
                return;

            case RouteSignInStep.SetupNotFinished:
                await AccessPages.WriteAsync(context, AccessPages.SignInForm(language, routeName, returnUrl, NewFormToken(context), limits.Value, "Finish setting up your account first: choose your own password and set up two-factor sign-in on the administration page.")).ConfigureAwait(false);
                return;

            case RouteSignInStep.Unavailable:
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                await AccessPages.WriteAsync(context, AccessPages.Message(language, "Signing in is not possible now. Try again later.")).ConfigureAwait(false);
                return;

            default: // wrong name, password or code: always the same answer
                var message = "The user name, password or code is not correct.";
                await AccessPages.WriteAsync(context, pending.Length > 0
                    ? AccessPages.CodeForm(language, routeName, returnUrl, NewFormToken(context), pending, limits.Value, message)
                    : AccessPages.SignInForm(language, routeName, returnUrl, NewFormToken(context), limits.Value, message, form["userName"].ToString())).ConfigureAwait(false);
                return;
        }
    }

    private static async Task SignOutAsync(HttpContext context, IServiceProvider services)
    {
        var routeName = context.Request.Query["route"].ToString();
        if (Find(context, services, routeName) is not { } found)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        if (context.Request.Cookies.TryGetValue(found.Policy.CookieName, out var token) && !string.IsNullOrEmpty(token))
        {
            services.GetRequiredService<RouteAccessSessions>().End(token);
        }

        context.Response.Cookies.Delete(found.Policy.CookieName, new CookieOptions { Path = found.Policy.PathPrefix });
        if (OidcSignIn.ProviderSignOut(context, services, found.Policy) is { } providerSignOut)
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.StatusCode = StatusCodes.Status302Found;
            context.Response.Headers.Location = providerSignOut;
            return;
        }

        await AccessPages.WriteAsync(context, AccessPages.SignedOut(VisitorTexts.LanguageOf(context.Request), routeName, found.Policy.PathPrefix)).ConfigureAwait(false);
    }

    /// <summary>A new token for a form: set as a cookie (HttpOnly, only sent with requests from this site) and put in the form.</summary>
    private static string NewFormToken(HttpContext context)
    {
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        context.Response.Cookies.Append(CsrfCookie, token, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Strict,
            Secure = context.Request.IsHttps,
            Path = RouteAccessMiddleware.ReservedPath,
        });
        return token;
    }
}

/// <summary>How long a visitor's access lasts, as chosen on the sign-in page: idle minutes and maximum hours (0: none).</summary>
internal readonly record struct Limits(int Idle, int Hours)
{
    /// <summary>The route's settings: the defaults on the page.</summary>
    public static Limits Of(RouteAccessPolicy policy) => new(policy.IdleMinutes, policy.MaxHours);

    /// <summary>The posted fields (empty: none); null when they are not numbers in range, or both are empty.</summary>
    public static Limits? From(string? idle, string? hours)
    {
        static int? Number(string? text) =>
            string.IsNullOrWhiteSpace(text) ? 0
            : int.TryParse(text.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var value) ? value : null;

        return Number(idle) is { } i && Number(hours) is { } h && RouteAccessSessions.AreValidLimits(i, h) ? new Limits(i, h) : null;
    }
}

/// <summary>The sign-in pages: plain HTML in the visitor's language, nothing loaded from elsewhere.</summary>
internal static class AccessPages
{
    /// <summary>
    /// The page is self-contained (its style is inline), no script, no framing, forms only to itself. The pages are
    /// never cached.
    /// </summary>
    private const string Csp = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    public static async Task WriteAsync(HttpContext context, string html, string csp = Csp)
    {
        context.Response.ContentType = "text/html; charset=utf-8";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.ContentSecurityPolicy = csp;
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        await context.Response.WriteAsync(html, context.RequestAborted).ConfigureAwait(false);
    }

    internal static string E(string text) => WebUtility.HtmlEncode(text);

    internal static string Shell(string language, string title, string body) =>
        $$"""
        <!DOCTYPE html>
        <html lang="{{E(language)}}">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="robots" content="noindex">
        <title>{{E(title)}}</title>
        <style>
        body { font-family: system-ui, sans-serif; background: #f1f4f9; color: #14213d; margin: 0; display: grid; place-items: center; min-height: 100vh; }
        main { background: #fff; border: 1px solid #d5dbe6; border-radius: 8px; padding: 2rem; width: min(24rem, calc(100vw - 2rem)); }
        h1 { font-size: 1.25rem; margin-top: 0; }
        .logo svg { display: block; width: 204px; height: auto; margin: -0.75rem auto 0.75rem; }
        label { display: block; font-weight: 600; margin-top: 1rem; }
        input[type=text], input[type=password], input[type=number] { width: 100%; box-sizing: border-box; padding: 0.6rem; border: 1px solid #8a94a6; border-radius: 6px; font-size: 1rem; }
        button { margin-top: 1.25rem; padding: 0.6rem 1.2rem; background: #1d4587; color: #fff; border: 0; border-radius: 6px; font-size: 1rem; cursor: pointer; }
        .error { background: #fdecea; border: 1px solid #e0a5a0; border-radius: 6px; padding: 0.6rem; }
        fieldset { border: 1px solid #d5dbe6; border-radius: 6px; margin-top: 1.25rem; padding: 0 0.9rem 0.9rem; }
        legend { font-weight: 600; padding: 0 0.3rem; }
        .help { color: #4a5568; font-size: 0.875rem; margin: 0.25rem 0 0; }
        </style>
        </head>
        <body>
        <main>
        <div class="logo">{{AccessLogo.Svg}}</div>
        {{body}}
        </main>
        </body>
        </html>
        """;

    private static string Hidden(string name, string value) => $"<input type=\"hidden\" name=\"{name}\" value=\"{E(value)}\">";

    private static string Error(string language, string? message) =>
        message is null ? string.Empty : $"<p class=\"error\" role=\"alert\">{E(VisitorTexts.Get(language, message))}</p>";

    private static string Number(int value) => value > 0 ? value.ToString(System.Globalization.CultureInfo.InvariantCulture) : string.Empty;

    /// <summary>The two limits the visitor chooses, pre-filled.</summary>
    private static string LimitFields(string language, Limits limits)
    {
        string T(string text) => E(VisitorTexts.Get(language, text));
        return $"""
            <fieldset>
            <legend>{T("How long you stay signed in")}</legend>
            <label for="idle">{T("Minutes without activity")}</label>
            <input id="idle" name="idle" type="number" min="1" max="60" inputmode="numeric" value="{Number(limits.Idle)}">
            <p class="help">{T("1 to 60. Empty: no limit.")}</p>
            <label for="hours">{T("At most (hours)")}</label>
            <input id="hours" name="hours" type="number" min="1" max="12" inputmode="numeric" value="{Number(limits.Hours)}">
            <p class="help">{T("1 to 12. Empty: no limit. Whichever comes first signs you out; set at least one.")}</p>
            </fieldset>
            """;
    }

    public static string SignInForm(string language, string route, string returnUrl, string token, Limits limits, string? message = null, string? userName = null)
    {
        string T(string text) => E(VisitorTexts.Get(language, text));
        return Shell(language, VisitorTexts.Get(language, "Sign-in required"), $"""
            <h1>{T("Sign-in required")}</h1>
            <p>{T("Sign in to open this route.")}</p>
            {Error(language, message)}
            <form method="post" action="{RouteAccessMiddleware.ReservedPath}/sign-in">
            {Hidden("route", route)}{Hidden("return", returnUrl)}{Hidden("token", token)}
            <label for="userName">{T("User name")}</label>
            <input id="userName" name="userName" type="text" value="{E(userName ?? string.Empty)}" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
            <label for="password">{T("Password")}</label>
            <input id="password" name="password" type="password" autocomplete="current-password" required>
            {LimitFields(language, limits)}
            <button type="submit">{T("Sign in")}</button>
            </form>
            """);
    }

    public static string CodeForm(string language, string route, string returnUrl, string token, string pending, Limits limits, string? message)
    {
        string T(string text) => E(VisitorTexts.Get(language, text));
        return Shell(language, VisitorTexts.Get(language, "Sign-in required"), $"""
            <h1>{T("Sign-in required")}</h1>
            <p>{T("Enter the 6-digit code from your authenticator app, or a recovery code.")}</p>
            {Error(language, message)}
            <form method="post" action="{RouteAccessMiddleware.ReservedPath}/sign-in">
            {Hidden("route", route)}{Hidden("return", returnUrl)}{Hidden("token", token)}{Hidden("pending", pending)}{Hidden("idle", Number(limits.Idle))}{Hidden("hours", Number(limits.Hours))}
            <label for="code">{T("Code")}</label>
            <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" spellcheck="false" required autofocus>
            <button type="submit">{T("Continue")}</button>
            </form>
            """);
    }

    public static string Message(string language, string text) =>
        Shell(language, VisitorTexts.Get(language, text), $"<h1>{E(VisitorTexts.Get(language, text))}</h1>");

    /// <summary>A message with a link to try again (start at the route's path).</summary>
    public static string Retry(string language, string text, string pathPrefix) =>
        Shell(language, VisitorTexts.Get(language, text), $"""
            <h1>{E(VisitorTexts.Get(language, text))}</h1>
            <p><a href="{E(pathPrefix)}">{E(VisitorTexts.Get(language, "Try again"))}</a></p>
            """);

    /// <summary>Signed in at the provider, but not allowed on the route (step 80.2).</summary>
    public static string NoAccess(string language, string user, string route, string returnUrl)
    {
        string T(string text) => E(VisitorTexts.Get(language, text));
        var other = $"{RouteAccessMiddleware.ReservedPath}/sign-in?route={Uri.EscapeDataString(route)}&return={Uri.EscapeDataString(returnUrl)}&prompt=select_account";
        return Shell(language, VisitorTexts.Get(language, "No access"), $"""
            <h1>{T("No access")}</h1>
            <p>{T("You are signed in, but your account may not open this page. Ask the administrator for access.")}</p>
            <p class="help">{E(user)}</p>
            <p><a href="{E(other)}">{T("Sign in with another account")}</a></p>
            """);
    }

    public static string SignedOut(string language, string route, string pathPrefix) =>
        Shell(language, VisitorTexts.Get(language, "You are signed out."), $"""
            <h1>{E(VisitorTexts.Get(language, "You are signed out."))}</h1>
            <p><a href="{E(pathPrefix)}">{E(VisitorTexts.Get(language, "Sign in again"))}</a></p>
            """);
}

/// <summary>Adding the sign-in to the pipeline and the services.</summary>
public static class RouteAccessExtensions
{
    /// <summary>Pipeline step: the sign-in of protected routes (after the WAF, before the proxy).</summary>
    public static IApplicationBuilder UseRouteAccess(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseMiddleware<RouteAccessMiddleware>();
    }
}
