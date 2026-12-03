using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 80.2: a website route whose visitors sign in through an OpenID Connect provider.</summary>
public sealed class ProviderSignInTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Actor = new("admin", "127.0.0.1", "admin UI");

    private static readonly System.Text.Json.JsonSerializerOptions Web = new(System.Text.Json.JsonSerializerDefaults.Web);

    private const string Issuer = "https://login.example.test/tenant-1/v2.0";
    private const string ClientId = "gateway-app";
    private const string Secret = "a client secret of the gateway";
    private const string Host = "intranet.example.com";

    private readonly FakeProvider _provider = new();
    private readonly Gateway _gateway;

    public ProviderSignInTests() => _gateway = new Gateway(_provider);

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public async ValueTask DisposeAsync()
    {
        await _gateway.DisposeAsync();
        _provider.Dispose();
    }

    /// <summary>
    /// An OpenID Connect provider: a discovery document, keys, and a token endpoint that redeems the codes the test hands
    /// out, checking the client, the secret, the redirect URI and the PKCE verifier like a real one.
    /// </summary>
    private sealed class FakeProvider : HttpMessageHandler
    {
        private readonly RSA _rsa = RSA.Create(2048);
        private readonly RsaSecurityKey _key;

        public FakeProvider() => _key = new RsaSecurityKey(_rsa) { KeyId = "key-1" };

        /// <summary>The codes the provider would issue: code → (the challenge it was issued for, the user's claims).</summary>
        public ConcurrentDictionary<string, (string Challenge, string RedirectUri, Dictionary<string, object> Claims)> Codes { get; } = new();

        public ConcurrentQueue<string> IdTokens { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            if (url == Issuer + "/.well-known/openid-configuration")
            {
                return Json($$"""
                    {"issuer":"{{Issuer}}","jwks_uri":"https://login.example.test/tenant-1/keys",
                     "authorization_endpoint":"https://login.example.test/tenant-1/authorize","token_endpoint":"https://login.example.test/tenant-1/token",
                     "end_session_endpoint":"https://login.example.test/tenant-1/logout"}
                    """);
            }

            if (url == "https://login.example.test/tenant-1/keys")
            {
                var p = _rsa.ExportParameters(false);
                return Json($$"""{"keys":[{"kty":"RSA","use":"sig","kid":"key-1","n":"{{Base64UrlEncoder.Encode(p.Modulus)}}","e":"{{Base64UrlEncoder.Encode(p.Exponent)}}"}]}""");
            }

            if (url == "https://login.example.test/tenant-1/token" && request.Method == HttpMethod.Post)
            {
                var form = HttpUtility.ParseQueryString(await request.Content!.ReadAsStringAsync(cancellationToken));
                if (form["grant_type"] != "authorization_code" || form["client_id"] != ClientId || form["client_secret"] != Secret
                    || !Codes.TryRemove(form["code"] ?? string.Empty, out var issued) || form["redirect_uri"] != issued.RedirectUri
                    || Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"] ?? string.Empty))) != issued.Challenge)
                {
                    return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("""{"error":"invalid_grant"}""", Encoding.UTF8, "application/json") };
                }

                var now = DateTime.UtcNow;
                var idToken = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = Issuer,
                    Audience = ClientId,
                    IssuedAt = now,
                    NotBefore = now,
                    Expires = now.AddMinutes(10),
                    Claims = issued.Claims,
                    SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256),
                });
                IdTokens.Enqueue(idToken);
                return Json($$"""{"id_token":"{{idToken}}","access_token":"opaque","token_type":"Bearer"}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage Json(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _rsa.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class Gateway(FakeProvider provider) : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs => new RouteArgs().Add("intranet", [("http", A.Port)], hosts: [Host]).ToArray();

        protected override void ConfigureServices(IServiceCollection services)
        {
            base.ConfigureServices(services);
            services.AddSingleton(new IdentityProviderHttp(provider));
        }

        public IGatewayConfigurationService Configurations => App.Services.GetRequiredService<IGatewayConfigurationService>();

        /// <summary>The provider with its secret, and a sign-in through it on route "intranet" for group g-staff.</summary>
        public async Task SetUpAsync()
        {
            var configuration = ConfigurationEditing.Clone((await Configurations.GetActiveAsync(Ct))!.Configuration);
            configuration.IdentityProviders.Add(new IdentityProvider { Name = "entra", Issuer = Issuer, ClientId = ClientId });
            var route = configuration.Routes.Single(r => r.Name == "intranet");
            route.Access.Enabled = true;
            route.Access.IdleMinutes = 5;
            route.Access.IdentityProvider = new RouteAccessProviderOptions { Provider = "entra", SignOutAtProvider = true };
            route.Access.IdentityProvider.Groups.Add("g-staff");
            var result = await Configurations.ActivateAsync(configuration, Actor, "Sign-in through entra", Ct);
            Assert.True(result.Succeeded, string.Join(" ", result.Errors));
            await App.Services.GetRequiredService<IdentityProviderSecretStore>().SetAsync("entra", Secret, "admin", Ct);

            var clients = App.Services.GetRequiredService<FASoft.Waf.Proxy.IIdentityProviderClient>();
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (clients.Find("entra") is null)
            {
                Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the identity provider.");
                await Task.Delay(50, Ct);
            }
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

        public async Task<HttpResponseMessage> GetAsync(string pathAndQuery, string accept = "text/html")
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{gateway.HttpPort}{pathAndQuery}"));
            request.Headers.Host = Host;
            request.Headers.Accept.ParseAdd(accept);
            return await _client.SendAsync(request, Ct);
        }

        /// <summary>
        /// Opens <paramref name="path"/> without a session and follows the gateway to the provider; the provider "signs the
        /// user in" with <paramref name="claims"/> and sends the browser back. Returns the gateway's answer to that.
        /// </summary>
        public async Task<(HttpResponseMessage Answer, Dictionary<string, string> Authorize)> SignInAsync(FakeProvider provider, string path, Dictionary<string, object> claims)
        {
            using var first = await GetAsync(path);
            Assert.Equal(HttpStatusCode.Found, first.StatusCode);
            using var signIn = await GetAsync(first.Headers.Location!.OriginalString);
            Assert.Equal(HttpStatusCode.Found, signIn.StatusCode);
            var authorize = signIn.Headers.Location!;
            Assert.StartsWith("https://login.example.test/tenant-1/authorize?", authorize.ToString(), StringComparison.Ordinal);
            var query = HttpUtility.ParseQueryString(authorize.Query);
            var parameters = query.AllKeys.ToDictionary(k => k!, k => query[k]!);

            claims["nonce"] = parameters["nonce"];
            var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
            provider.Codes[code] = (parameters["code_challenge"], parameters["redirect_uri"], claims);
            var callback = new Uri(parameters["redirect_uri"]);
            return (await GetAsync($"{callback.AbsolutePath}?code={code}&state={Uri.EscapeDataString(parameters["state"])}"), parameters);
        }
    }

    private static Dictionary<string, object> Jane(params string[] groups) => new()
    {
        ["sub"] = "jane-sub", ["name"] = "Jane Doe", ["preferred_username"] = "jane@contoso.com", ["groups"] = groups,
    };

    [Fact]
    public async Task A_member_of_the_group_signs_in_at_the_provider_and_gets_through_for_the_session()
    {
        await _gateway.SetUpAsync();
        using var browser = new Browser(_gateway);

        var (answer, authorize) = await browser.SignInAsync(_provider, "/reports?year=2026", Jane("g-staff"));
        Assert.Equal((ClientId, "code", "S256", $"http://{Host}/.waf/access/callback"),
            (authorize["client_id"], authorize["response_type"], authorize["code_challenge_method"], authorize["redirect_uri"]));
        Assert.Equal(HttpStatusCode.Found, answer.StatusCode);
        Assert.Equal("/reports?year=2026", answer.Headers.Location!.OriginalString);
        var cookies = string.Join(" ", answer.Headers.GetValues("Set-Cookie"));
        Assert.Contains("WafAccess-", cookies, StringComparison.Ordinal);
        Assert.DoesNotContain(_provider.IdTokens.Single(), cookies, StringComparison.Ordinal); // the provider's token stays on the gateway

        using var page = await browser.GetAsync("/reports?year=2026");
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var echo = System.Text.Json.JsonSerializer.Deserialize<BackendEcho>(await page.Content.ReadAsStringAsync(Ct), Web)!;
        Assert.DoesNotContain("WafAccess", echo.Cookie ?? string.Empty, StringComparison.Ordinal); // the session cookie is the gateway's own

        // Visible under Open routes, and in the login history and the audit log, by name; never with a token.
        var open = _gateway.App.Services.GetRequiredService<IOpenRoutes>().List(route: "intranet").Single();
        Assert.Equal("Jane Doe <jane@contoso.com> (entra)", open.UserName);
        await using (var scope = _gateway.App.Services.CreateAsyncScope())
        {
            var events = await scope.ServiceProvider.GetRequiredService<AdminIdentityDbContext>().SignInEvents.AsNoTracking().ToListAsync(Ct);
            Assert.Contains(events, e => e.Result == SignInOutcome.RouteSignedIn && e.UserName == "Jane Doe <jane@contoso.com> (entra)" && e.UserId == "oidc:entra:jane-sub");
        }

        var audit = await _gateway.AuditLog.ReadAfterAsync(0, 1000, Ct);
        Assert.Contains(audit, e => e.UserName == "Jane Doe <jane@contoso.com> (entra)" && e.Summary == "Signed in on a protected route. Route: intranet.");
        var signature = _provider.IdTokens.Single().Split('.')[2];
        Assert.DoesNotContain(audit, e => System.Text.Json.JsonSerializer.Serialize(e).Contains(signature, StringComparison.Ordinal));

        // An admin closes it: the next request needs a new sign-in.
        _gateway.App.Services.GetRequiredService<IOpenRoutes>().Close(open.Id);
        using var closed = await browser.GetAsync("/reports");
        Assert.Equal(HttpStatusCode.Found, closed.StatusCode);
        Assert.StartsWith("/.waf/access/sign-in?route=intranet", closed.Headers.Location!.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_user_outside_the_group_gets_a_clear_no_access_page_and_no_session()
    {
        await _gateway.SetUpAsync();
        using var browser = new Browser(_gateway);

        var (answer, _) = await browser.SignInAsync(_provider, "/", Jane("g-other"));

        Assert.Equal(HttpStatusCode.Forbidden, answer.StatusCode);
        var html = await answer.Content.ReadAsStringAsync(Ct);
        Assert.Contains("No access", html, StringComparison.Ordinal);
        Assert.Contains("Jane Doe &lt;jane@contoso.com&gt;", html, StringComparison.Ordinal);
        Assert.Contains("prompt=select_account", html, StringComparison.Ordinal);
        Assert.Empty(_gateway.App.Services.GetRequiredService<IOpenRoutes>().List(route: "intranet"));
        Assert.Contains(await _gateway.AuditLog.ReadAfterAsync(0, 1000, Ct), e => e.Summary == "Refused on a protected route: no access. Route: intranet.");
    }

    [Fact]
    public async Task A_sign_in_cannot_be_replayed_or_finished_in_another_browser()
    {
        await _gateway.SetUpAsync();
        using var browser = new Browser(_gateway);
        using var other = new Browser(_gateway);

        using var first = await browser.GetAsync("/");
        using var start = await browser.GetAsync(first.Headers.Location!.OriginalString);
        var query = HttpUtility.ParseQueryString(start.Headers.Location!.Query);
        var claims = Jane("g-staff");
        claims["nonce"] = query["nonce"]!;
        _provider.Codes["code-1"] = (query["code_challenge"]!, query["redirect_uri"]!, claims);
        var callback = $"/.waf/access/callback?code=code-1&state={Uri.EscapeDataString(query["state"]!)}";

        using var stolen = await other.GetAsync(callback); // no binding cookie: refused, and the sign-in is used up
        Assert.Equal(HttpStatusCode.BadRequest, stolen.StatusCode);
        using var late = await browser.GetAsync(callback);
        Assert.Equal(HttpStatusCode.BadRequest, late.StatusCode);
        Assert.Contains("took too long or was already used", await late.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Signing_out_ends_the_session_and_signs_out_at_the_provider()
    {
        await _gateway.SetUpAsync();
        using var browser = new Browser(_gateway);
        var (answer, _) = await browser.SignInAsync(_provider, "/", Jane("g-staff"));
        Assert.Equal(HttpStatusCode.Found, answer.StatusCode);

        using var signOut = await browser.GetAsync("/.waf/access/sign-out?route=intranet");
        Assert.Equal(HttpStatusCode.Found, signOut.StatusCode);
        Assert.Equal(
            $"https://login.example.test/tenant-1/logout?client_id={ClientId}&post_logout_redirect_uri={Uri.EscapeDataString($"http://{Host}/")}",
            signOut.Headers.Location!.ToString());
        Assert.Empty(_gateway.App.Services.GetRequiredService<IOpenRoutes>().List(route: "intranet"));
        using var after = await browser.GetAsync("/");
        Assert.Equal(HttpStatusCode.Found, after.StatusCode);

        // An API client without a session gets 401, not a redirect to the provider.
        using var api = await browser.GetAsync("/data", accept: "application/json");
        Assert.Equal(HttpStatusCode.Unauthorized, api.StatusCode);
    }

    [Fact]
    public async Task The_admin_pages_set_the_client_secret_and_the_route_sign_in()
    {
        await _gateway.PostAsync("/identity-providers", "provider", new()
        {
            ["name"] = "entra", ["issuer"] = Issuer, ["discovery"] = string.Empty, ["description"] = string.Empty, ["original"] = string.Empty,
            ["clientId"] = ClientId, ["clientSecret"] = Secret, ["intent"] = "save",
        });
        var page = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/identity-providers"));
        Assert.Contains($"Client ID {ClientId}", page, StringComparison.Ordinal);
        Assert.Contains("client secret …eway", page, StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, page, StringComparison.Ordinal);
        Assert.Equal(Secret, await _gateway.App.Services.GetRequiredService<IdentityProviderSecretStore>().GetAsync("entra", Ct));
        var configuration = (await _gateway.Configurations.GetActiveAsync(Ct))!.Configuration;
        Assert.DoesNotContain(Secret, GatewayConfigurationJson.Serialize(configuration), StringComparison.Ordinal);

        // The setup guide of the chosen provider, with this gateway's redirect URI (the route now signs in through it after the next save).
        var guide = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/identity-providers?guide=keycloak"));
        Assert.Contains("Valid redirect URIs", guide, StringComparison.Ordinal);
        Assert.Contains("https://<host>/realms/<realm>", guide, StringComparison.Ordinal);

        var editor = await _gateway.GetPageAsync("/routes/intranet/edit");
        Assert.Contains("Users of identity provider entra", editor, StringComparison.Ordinal);
    }
}
