using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Proxy;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>The sign-in of protected routes on the public listener: challenge, sign-in, session, and every way it must refuse.</summary>
public sealed partial class RouteSignInTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Password = "a long unrelated passphrase";
    private const string Host = "www.example.com";

    /// <summary>
    /// Route "website" (public, /) and two protected ones in front of it: "admin" (/admin: anna and the team Operations)
    /// and "settings" (/settings: anna only).
    /// </summary>
    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs()
                .Add("website", [("http", A.Port)], hosts: [Host])
                .Add("admin", [("http", A.Port)], hosts: [Host], pathPrefix: "/admin")
                .Add("settings", [("http", A.Port)], hosts: [Host], pathPrefix: "/settings")
                .ToArray(),
            "--Gateway:Routes:1:Access:Enabled=true",
            "--Gateway:Routes:1:Access:Users:0=anna",
            "--Gateway:Routes:1:Access:Teams:0=Operations",
            "--Gateway:Routes:1:Access:IdleMinutes=5",
            "--Gateway:Routes:2:Access:Enabled=true",
            "--Gateway:Routes:2:Access:Users:0=anna",
            "--Gateway:Routes:2:Access:IdleMinutes=0",
            "--Gateway:Routes:2:Access:MaxHours=2",
        ];

        public IdentityRouteAccess Access => (IdentityRouteAccess)App.Services.GetRequiredService<IRouteAccessDirectory>();

        public async Task<string> CreateUserAsync(string name, Func<UserManager<IdentityUser>, IdentityUser, Task>? more = null)
        {
            await using var scope = App.Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            var user = new IdentityUser(name);
            Assert.True((await users.CreateAsync(user, Password)).Succeeded);
            if (more is not null)
            {
                await more(users, user);
            }

            await Access.RebuildAsync();
            return user.Id;
        }

        public async Task<(Guid Team, AdminDirectory Directory)> CreateTeamAsync(string name, params string[] members)
        {
            var scope = App.Services.CreateAsyncScope();
            var directory = scope.ServiceProvider.GetRequiredService<AdminDirectory>();
            var (result, id) = await directory.CreateTeamAsync(name, null, administrator: false, members, Ct);
            Assert.True(result.Succeeded);
            return (id!.Value, directory);
        }
    }

    /// <summary>A browser: its own cookies, no automatic redirects.</summary>
    private sealed class Browser(Gateway gateway) : IDisposable
    {
        private readonly HttpClient _client = new(new HttpClientHandler { UseCookies = true, CookieContainer = new CookieContainer(), AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(15),
        };

        public void Dispose() => _client.Dispose();

        private Uri Url(string pathAndQuery) => new($"http://127.0.0.1:{gateway.HttpPort}{pathAndQuery}");

        public async Task<HttpResponseMessage> GetAsync(string pathAndQuery, string accept = "text/html", string host = Host)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Url(pathAndQuery));
            request.Headers.Host = host;
            request.Headers.Accept.ParseAdd(accept);
            return await _client.SendAsync(request, Ct);
        }

        public async Task<HttpResponseMessage> PostAsync(string path, IEnumerable<KeyValuePair<string, string>> form, string host = Host)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Url(path)) { Content = new FormUrlEncodedContent(form) };
            request.Headers.Host = host;
            return await _client.SendAsync(request, Ct);
        }

        /// <summary>Opens the sign-in page of a route; returns its form token and html.</summary>
        public async Task<(string Token, string Html)> FormAsync(string route, string returnUrl)
        {
            using var response = await GetAsync($"/.waf/access/sign-in?route={route}&return={Uri.EscapeDataString(returnUrl)}");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var html = await response.Content.ReadAsStringAsync(Ct);
            return (TokenPattern().Match(html).Groups["token"].Value, html);
        }

        /// <summary>Signs in with the limits the page offers (or others: <paramref name="idle"/>, <paramref name="hours"/>).</summary>
        public async Task<HttpResponseMessage> SignInAsync(string route, string returnUrl, string user, string password, string? idle = null, string? hours = null)
        {
            var (token, html) = await FormAsync(route, returnUrl);
            return await PostAsync("/.waf/access/sign-in", new Dictionary<string, string>
            {
                ["route"] = route, ["return"] = returnUrl, ["token"] = token, ["userName"] = user, ["password"] = password,
                ["idle"] = idle ?? ValueOf(html, "idle"), ["hours"] = hours ?? ValueOf(html, "hours"),
            });
        }

        /// <summary>The pre-filled value of an input of the page.</summary>
        public static string ValueOf(string html, string name) =>
            Regex.Match(html, $"name=\"{name}\" type=\"number\"[^>]*value=\"(?<v>[^\"]*)\"").Groups["v"].Value;

        public async Task<BackendEcho> EchoAsync(string path)
        {
            using var response = await GetAsync(path, "application/json");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<BackendEcho>(Ct))!;
        }
    }

    private static async Task<Gateway> StartAsync()
    {
        var gateway = new Gateway();
        await gateway.InitializeAsync();
        return gateway;
    }

    [Fact]
    public async Task Without_a_session_a_browser_is_sent_to_the_sign_in_page_and_anything_else_gets_401_and_public_routes_are_untouched()
    {
        await using var gateway = await StartAsync();
        using var browser = new Browser(gateway);

        using var page = await browser.GetAsync("/admin/users?x=1");
        Assert.Equal(HttpStatusCode.Found, page.StatusCode);
        Assert.Equal("/.waf/access/sign-in?route=admin&return=%2Fadmin%2Fusers%3Fx%3D1", page.Headers.Location!.OriginalString);

        using var api = await browser.GetAsync("/admin/users", accept: "application/json");
        Assert.Equal(HttpStatusCode.Unauthorized, api.StatusCode);
        Assert.Equal("Gateway realm=\"admin\"", api.Headers.WwwAuthenticate.ToString());
        Assert.Contains("\"signIn\"", await api.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Contains("no-store", api.Headers.CacheControl!.ToString(), StringComparison.Ordinal);

        // The public route in front of it is what it was; the backend is never asked for the protected one.
        Assert.Equal("A", (await browser.EchoAsync("/")).Backend);
        Assert.Equal("/", (await browser.EchoAsync("/")).Path);
        using var other = await browser.GetAsync("/admin", host: "other.example.com");
        Assert.NotEqual(HttpStatusCode.Found, other.StatusCode); // another host: no such route, no sign-in
    }

    [Fact]
    public async Task The_sign_in_page_is_safe_and_the_same_for_a_wrong_password_and_an_unknown_user()
    {
        await using var gateway = await StartAsync();
        await gateway.CreateUserAsync("anna");
        using var browser = new Browser(gateway);

        using var response = await browser.GetAsync("/.waf/access/sign-in?route=admin&return=%2Fadmin");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var csp = response.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("default-src 'none'", csp, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", await response.Content.ReadAsStringAsync(Ct), StringComparison.OrdinalIgnoreCase);

        async Task<string> MessageAsync(string user, string password)
        {
            using var attempt = await browser.SignInAsync("admin", "/admin", user, password);
            Assert.Equal(HttpStatusCode.OK, attempt.StatusCode); // the form again, with a message, not a redirect
            var html = await attempt.Content.ReadAsStringAsync(Ct);
            return Regex.Match(html, "role=\"alert\">(?<m>[^<]+)<").Groups["m"].Value;
        }

        var wrong = await MessageAsync("anna", "not the password");
        var unknown = await MessageAsync("nobody", Password);
        Assert.Equal("The user name, password or code is not correct.", wrong);
        Assert.Equal(wrong, unknown);

        // Other routes, other names: no page for a route that does not exist or is not protected, or on another host.
        using var none = await browser.GetAsync("/.waf/access/sign-in?route=website");
        Assert.Equal(HttpStatusCode.NotFound, none.StatusCode);
        using var missing = await browser.GetAsync("/.waf/access/sign-in?route=nope");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        using var elsewhere = await browser.GetAsync("/.waf/access/sign-in?route=admin", host: "other.example.com");
        Assert.Equal(HttpStatusCode.NotFound, elsewhere.StatusCode);

        // A form that was not made by the page (no token, or another one) is refused.
        using var forged = await browser.PostAsync("/.waf/access/sign-in", new Dictionary<string, string> { ["route"] = "admin", ["userName"] = "anna", ["password"] = Password, ["token"] = "forged" });
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        using var noToken = await browser.PostAsync("/.waf/access/sign-in", new Dictionary<string, string> { ["route"] = "admin", ["userName"] = "anna", ["password"] = Password });
        Assert.Equal(HttpStatusCode.BadRequest, noToken.StatusCode);
    }

    [Fact]
    public async Task A_user_who_may_open_the_route_signs_in_gets_a_session_and_the_backend_never_sees_the_cookie()
    {
        await using var gateway = await StartAsync();
        await gateway.CreateUserAsync("anna");
        using var browser = new Browser(gateway);

        using var signedIn = await browser.SignInAsync("admin", "/admin/users", "anna", Password);
        Assert.Equal(HttpStatusCode.Found, signedIn.StatusCode);
        Assert.Equal("/admin/users", signedIn.Headers.Location!.OriginalString);
        var cookie = signedIn.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("WafAccess-", StringComparison.Ordinal));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/admin", cookie, StringComparison.OrdinalIgnoreCase);

        var echo = await browser.EchoAsync("/admin/users");
        Assert.Equal("/admin/users", echo.Path);
        Assert.DoesNotContain("WafAccess", echo.Cookie ?? string.Empty, StringComparison.Ordinal);

        // The cookie is for this route: the other protected route still asks, and the public one never did.
        using var other = await browser.GetAsync("/settings");
        Assert.Equal(HttpStatusCode.Found, other.StatusCode);
        Assert.Equal("A", (await browser.EchoAsync("/")).Backend);

        // Signing out ends it at once.
        using var signedOut = await browser.GetAsync("/.waf/access/sign-out?route=admin");
        Assert.Equal(HttpStatusCode.OK, signedOut.StatusCode);
        using var again = await browser.GetAsync("/admin/users");
        Assert.Equal(HttpStatusCode.Found, again.StatusCode);

        // The sign-ins are in the audit log, with the route.
        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter(), null, null, 50, Ct);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.RouteSignedIn && e.Summary.Contains("admin", StringComparison.Ordinal) && e.UserName == "anna");
    }

    [Fact]
    public async Task A_correct_password_is_not_enough_the_user_must_be_named_or_in_a_named_team_and_removing_access_works_at_once()
    {
        await using var gateway = await StartAsync();
        await gateway.CreateUserAsync("anna");
        var bob = await gateway.CreateUserAsync("bob");
        var carol = await gateway.CreateUserAsync("carol");
        var (team, directory) = await gateway.CreateTeamAsync("Operations", carol);

        // bob has a password but is not named: refused, also with the right password.
        using (var bobBrowser = new Browser(gateway))
        {
            using var refused = await bobBrowser.SignInAsync("admin", "/admin", "bob", Password);
            Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
            Assert.False(refused.Headers.Contains("Set-Cookie") && refused.Headers.GetValues("Set-Cookie").Any(c => c.StartsWith("WafAccess-", StringComparison.Ordinal)));
            using var still = await bobBrowser.GetAsync("/admin");
            Assert.Equal(HttpStatusCode.Found, still.StatusCode);
        }

        // carol is in the named team: in.
        using var carolBrowser = new Browser(gateway);
        using (var signedIn = await carolBrowser.SignInAsync("admin", "/admin", "carol", Password))
        {
            Assert.Equal(HttpStatusCode.Found, signedIn.StatusCode);
        }

        Assert.Equal("/admin", (await carolBrowser.EchoAsync("/admin")).Path);
        using (var notNamed = await carolBrowser.SignInAsync("settings", "/settings", "carol", Password))
        {
            Assert.Equal(HttpStatusCode.Forbidden, notNamed.StatusCode); // anna only
        }

        // Taken out of the team: the very next request asks again.
        Assert.True((await directory.RemoveMemberAsync(team, carol, Ct)).Succeeded);
        using var after = await carolBrowser.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Found, after.StatusCode);

        // Added again, signed in again, then the user is deleted: gone at once too.
        Assert.True((await directory.AddMemberAsync(team, carol, Ct)).Succeeded);
        using (var back = await carolBrowser.SignInAsync("admin", "/admin", "carol", Password))
        {
            Assert.Equal(HttpStatusCode.Found, back.StatusCode);
        }

        Assert.True((await directory.DeleteUserAsync(carol, Ct)).Succeeded);
        using var deleted = await carolBrowser.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Found, deleted.StatusCode);
        Assert.True((await directory.DeleteUserAsync(bob, Ct)).Succeeded);

        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter(), null, null, 100, Ct);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.RouteNoAccess);
    }

    [Fact]
    public async Task A_new_password_ends_the_sessions_and_a_user_who_has_not_finished_the_invitation_cannot_sign_in()
    {
        await using var gateway = await StartAsync();
        await gateway.CreateUserAsync("anna");
        var dave = await gateway.CreateUserAsync("dave");
        await using (var scope = gateway.App.Services.CreateAsyncScope())
        {
            var directory = scope.ServiceProvider.GetRequiredService<AdminDirectory>();
            await directory.SaveInviteAsync(dave, DateTime.UtcNow.AddDays(1), "en", "test", Ct);
        }

        using var daveBrowser = new Browser(gateway);
        using var invited = await daveBrowser.SignInAsync("admin", "/admin", "dave", Password);
        Assert.Equal(HttpStatusCode.OK, invited.StatusCode);
        Assert.Contains("Finish setting up your account", await invited.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);

        using var browser = new Browser(gateway);
        using (var signedIn = await browser.SignInAsync("admin", "/admin", "anna", Password))
        {
            Assert.Equal(HttpStatusCode.Found, signedIn.StatusCode);
        }

        Assert.Equal("/admin", (await browser.EchoAsync("/admin")).Path);

        // Her password is changed (as in the admin UI): the security stamp changes, so her session ends.
        await using (var scope = gateway.App.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            var user = (await users.FindByNameAsync("anna"))!;
            await users.UpdateSecurityStampAsync(user);
        }

        await gateway.Access.RebuildAsync();
        using var ended = await browser.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Found, ended.StatusCode);
    }

    [Fact]
    public async Task Two_factor_sign_in_asks_for_a_code_and_wrong_attempts_are_throttled_and_lock_the_account()
    {
        await using var gateway = await StartAsync();
        string key = string.Empty;
        await gateway.CreateUserAsync("anna", async (users, user) =>
        {
            await users.ResetAuthenticatorKeyAsync(user);
            key = (await users.GetAuthenticatorKeyAsync(user))!;
            await users.SetTwoFactorEnabledAsync(user, true);
        });
        using var browser = new Browser(gateway);

        // Password right: the code is next, and nothing is signed in yet.
        using var step1 = await browser.SignInAsync("admin", "/admin", "anna", Password);
        Assert.Equal(HttpStatusCode.OK, step1.StatusCode);
        var html = await step1.Content.ReadAsStringAsync(Ct);
        Assert.Contains("authenticator app", html, StringComparison.Ordinal);
        var pending = Regex.Match(html, "name=\"pending\" value=\"(?<p>[^\"]+)\"").Groups["p"].Value;
        var token = TokenPattern().Match(html).Groups["token"].Value;
        using (var notYet = await browser.GetAsync("/admin"))
        {
            Assert.Equal(HttpStatusCode.Found, notYet.StatusCode);
        }

        Assert.Contains("name=\"idle\" value=\"5\"", html, StringComparison.Ordinal); // the chosen limits go along
        Task<HttpResponseMessage> Code(string code, string t) => browser.PostAsync("/.waf/access/sign-in", new Dictionary<string, string>
        {
            ["route"] = "admin", ["return"] = "/admin", ["token"] = t, ["pending"] = pending, ["code"] = code, ["idle"] = "5", ["hours"] = string.Empty,
        });

        using (var wrong = await Code("000000", token))
        {
            Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
            var again = await wrong.Content.ReadAsStringAsync(Ct);
            Assert.Contains("not correct", again, StringComparison.Ordinal);
            token = TokenPattern().Match(again).Groups["token"].Value;
        }

        using (var right = await Code(AdminSecurityTests.Totp.Code(key), token))
        {
            Assert.Equal(HttpStatusCode.Found, right.StatusCode);
        }

        Assert.Equal("/admin", (await browser.EchoAsync("/admin")).Path);

        // Wrong passwords: five lock the account (as in the admin UI), more from one address are refused outright.
        using var attacker = new Browser(gateway);
        for (var i = 0; i < 5; i++)
        {
            using var attempt = await attacker.SignInAsync("admin", "/admin", "anna", "wrong " + i);
            Assert.Equal(HttpStatusCode.OK, attempt.StatusCode);
        }

        using var locked = await attacker.SignInAsync("admin", "/admin", "anna", Password);
        Assert.Contains("locked", await locked.Content.ReadAsStringAsync(Ct), StringComparison.OrdinalIgnoreCase);
        for (var i = 0; i < 6; i++)
        {
            using var more = await attacker.SignInAsync("admin", "/admin", "nobody" + i, "wrong");
        }

        using var blocked = await attacker.SignInAsync("admin", "/admin", "nobody", "wrong");
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
        Assert.True(blocked.Headers.RetryAfter is not null);
    }

    [Fact]
    public async Task The_visitor_chooses_how_long_the_access_lasts_with_the_route_settings_as_defaults()
    {
        await using var gateway = await StartAsync();
        await gateway.CreateUserAsync("anna");
        using var browser = new Browser(gateway);

        // The defaults on the page are the route's settings: /admin 5 minutes idle, /settings 2 hours and no idle limit.
        var (_, admin) = await browser.FormAsync("admin", "/admin");
        Assert.Equal("5", Browser.ValueOf(admin, "idle"));
        Assert.Equal(string.Empty, Browser.ValueOf(admin, "hours"));
        var (_, settings) = await browser.FormAsync("settings", "/settings");
        Assert.Equal(string.Empty, Browser.ValueOf(settings, "idle"));
        Assert.Equal("2", Browser.ValueOf(settings, "hours"));

        // Neither, or out of range: asked again, nothing signed in (the user name stays filled in).
        foreach (var (idle, hours) in new[] { ("", ""), ("61", ""), ("", "13"), ("0", "0"), ("abc", "") })
        {
            using var refused = await browser.SignInAsync("admin", "/admin", "anna", Password, idle, hours);
            Assert.Equal(HttpStatusCode.OK, refused.StatusCode);
            var page = await refused.Content.ReadAsStringAsync(Ct);
            Assert.Contains("Choose an idle time of 1 to 60 minutes", page, StringComparison.Ordinal);
            Assert.Contains("value=\"anna\"", page, StringComparison.Ordinal);
        }

        using var notYet = await browser.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Found, notYet.StatusCode);

        // Her own choice: a fixed period of 1 hour and an idle limit of 60 minutes, other than the route's defaults.
        using var signedIn = await browser.SignInAsync("admin", "/admin", "anna", Password, "60", "1");
        Assert.Equal(HttpStatusCode.Found, signedIn.StatusCode);
        Assert.Equal("/admin", (await browser.EchoAsync("/admin")).Path);
    }

    [Theory]
    [InlineData("//evil.example/steal", "/admin")]
    [InlineData("https://evil.example/", "/admin")]
    [InlineData("/\\evil.example", "/admin")]
    [InlineData("/.waf/access/sign-in?route=admin", "/admin")]
    [InlineData("/admin/users?x=1", "/admin/users?x=1")]
    public async Task After_signing_in_only_a_path_on_this_site_is_opened(string returnUrl, string expected)
    {
        await using var gateway = await StartAsync();
        await gateway.CreateUserAsync("anna");
        using var browser = new Browser(gateway);

        using var response = await browser.SignInAsync("admin", returnUrl, "anna", Password);
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(expected, response.Headers.Location!.OriginalString);
    }

    [GeneratedRegex("""name="token" value="(?<token>[^"]+)""")]
    private static partial Regex TokenPattern();
}
