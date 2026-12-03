using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 80 (part 1): a route that requires a valid bearer token from an identity provider.</summary>
public sealed class TokenTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Actor = new("admin", "127.0.0.1", "admin UI");

    private static readonly System.Text.Json.JsonSerializerOptions Web = new(System.Text.Json.JsonSerializerDefaults.Web);

    private const string Issuer = "https://login.example.test/tenant-1/v2.0";

    private readonly FakeProvider _provider = new();
    private readonly Gateway _gateway;

    public TokenTests() => _gateway = new Gateway(_provider);

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public async ValueTask DisposeAsync()
    {
        await _gateway.DisposeAsync();
        _provider.Dispose();
    }

    /// <summary>
    /// An OpenID Connect provider as the gateway sees it: a discovery document and a key set, served through the
    /// gateway's HTTP client; its RSA keys sign the tests' tokens.
    /// </summary>
    private sealed class FakeProvider : HttpMessageHandler
    {
        private readonly List<(RSA Rsa, RsaSecurityKey Key)> _keys = [];

        public FakeProvider() => AddKey("key-1");

        public ConcurrentQueue<string> Requests { get; } = new();

        public void AddKey(string keyId)
        {
            var rsa = RSA.Create(2048);
            lock (_keys)
            {
                _keys.Add((rsa, new RsaSecurityKey(rsa) { KeyId = keyId }));
            }
        }

        public string Token(
            string audience = "api://shop", string scope = "orders.read", string keyId = "key-1", TimeSpan? age = null,
            SigningCredentials? credentials = null, string name = "Frédérique")
        {
            RsaSecurityKey key;
            lock (_keys)
            {
                key = _keys.Single(k => k.Key.KeyId == keyId).Key;
            }

            var issued = DateTime.UtcNow - (age ?? TimeSpan.Zero);
            return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = audience,
                IssuedAt = issued,
                NotBefore = issued,
                Expires = issued.AddMinutes(30),
                Claims = new Dictionary<string, object> { ["sub"] = "user-1", ["scp"] = scope, ["name"] = name },
                SigningCredentials = credentials ?? new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
            });
        }

        /// <summary>An HS256 token "signed" with the provider's public key, which anyone can read (algorithm confusion).</summary>
        public string ConfusedToken()
        {
            byte[] publicKey;
            lock (_keys)
            {
                publicKey = Encoding.UTF8.GetBytes(_keys[0].Rsa.ExportSubjectPublicKeyInfoPem());
            }

            return Token(credentials: new SigningCredentials(new SymmetricSecurityKey(publicKey) { KeyId = "key-1" }, SecurityAlgorithms.HmacSha256));
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            Requests.Enqueue(url);
            string json;
            if (url == Issuer + "/.well-known/openid-configuration")
            {
                json = $$"""{"issuer":"{{Issuer}}","jwks_uri":"https://login.example.test/tenant-1/keys","authorization_endpoint":"https://login.example.test/tenant-1/authorize"}""";
            }
            else if (url == "https://login.example.test/tenant-1/keys")
            {
                lock (_keys)
                {
                    json = $$"""{"keys":[{{string.Join(",", _keys.Select(k =>
                    {
                        var p = k.Rsa.ExportParameters(false);
                        return $$"""{"kty":"RSA","use":"sig","kid":"{{k.Key.KeyId}}","n":"{{Base64UrlEncoder.Encode(p.Modulus)}}","e":"{{Base64UrlEncoder.Encode(p.Exponent)}}"}""";
                    }))}}]}""";
                }
            }
            else
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") });
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                foreach (var (rsa, _) in _keys)
                {
                    rsa.Dispose();
                }
            }

            base.Dispose(disposing);
        }
    }

    private sealed class Gateway(FakeProvider provider) : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs => new RouteArgs().Add("api", [("http", A.Port)]).ToArray();

        protected override void ConfigureServices(IServiceCollection services)
        {
            base.ConfigureServices(services);
            services.AddSingleton(new IdentityProviderHttp(provider));
        }

        public IGatewayConfigurationService Configurations => App.Services.GetRequiredService<IGatewayConfigurationService>();

        public IIdentityProviders Providers => App.Services.GetRequiredService<IIdentityProviders>();

        /// <summary>Adds the provider and a token requirement on route "api", and waits until the provider's keys are read.</summary>
        public async Task RequireTokenAsync(RouteTokenMode mode = RouteTokenMode.Enforce)
        {
            var configuration = ConfigurationEditing.Clone((await Configurations.GetActiveAsync(Ct))!.Configuration);
            configuration.IdentityProviders.Add(new IdentityProvider { Name = "entra", Issuer = Issuer });
            var token = new RouteTokenOptions { Provider = "entra", Mode = mode, RemoveToken = true };
            token.Audiences.Add("api://shop");
            token.Scopes.Add("orders.read");
            token.OpenPaths.Add("/public");
            token.ClaimHeaders.Add(new TokenClaimHeader { Claim = "sub", Header = "X-User-Id" });
            token.ClaimHeaders.Add(new TokenClaimHeader { Claim = "name", Header = "X-User-Name" });
            configuration.Routes.Single(r => r.Name == "api").Token = token;
            var result = await Configurations.ActivateAsync(configuration, Actor, "Token on route api", Ct);
            Assert.True(result.Succeeded, string.Join(" ", result.Errors));
            await WaitForKeysAsync(1);
        }

        public async Task WaitForKeysAsync(int keys)
        {
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (Providers.Status.FirstOrDefault(s => s.Name == "entra")?.Keys != keys)
            {
                Assert.True(DateTime.UtcNow < deadline, $"Timed out waiting for {keys} keys of the identity provider.");
                await Task.Delay(50, Ct);
            }
        }

        public async Task<(HttpStatusCode Status, string Body, string? Challenge)> SendAsync(string path, string? token = null, string? spoofedUser = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{HttpPort}{path}"));
            if (token is not null)
            {
                request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
            }

            if (spoofedUser is not null)
            {
                request.Headers.Add("X-User-Id", spoofedUser);
            }

            using var response = await Public.SendAsync(request, Ct);
            return (response.StatusCode, await response.Content.ReadAsStringAsync(Ct), response.Headers.WwwAuthenticate.ToString() is { Length: > 0 } c ? c : null);
        }

        /// <summary>
        /// The request log's entries, newest first, once <paramref name="until"/> holds for them (read again until then, at
        /// most 20 seconds): a request's entry is queued when its response is complete, which can be just after the client
        /// has its answer, so an empty queue alone does not mean every entry is there.
        /// </summary>
        public async Task<IReadOnlyList<RequestEvent>> LogAsync(Func<IReadOnlyList<RequestEvent>, bool> until)
        {
            var monitor = App.Services.GetRequiredService<IRequestLogMonitor>();
            var reader = App.Services.GetRequiredService<RequestLogReader>();
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (true)
            {
                while (monitor.Statistics!.Queued > 0)
                {
                    Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the request log.");
                    await Task.Delay(50, Ct);
                }

                await Task.Delay(100, Ct);
                var entries = new List<RequestEvent>();
                for (var id = await reader.GetLatestIdAsync(Ct); id > 0; id--)
                {
                    if (await reader.GetAsync(id, Ct) is { } entry)
                    {
                        entries.Add(entry);
                    }
                }

                if (until(entries) || DateTime.UtcNow >= deadline)
                {
                    return entries; // past the deadline the test's own assertions say what is missing
                }

                await Task.Delay(200, Ct);
            }
        }
    }

    [Fact]
    public async Task The_tokens_of_the_issue_are_refused_and_a_valid_one_passes_with_its_claims_and_without_the_token()
    {
        await _gateway.RequireTokenAsync();

        var valid = _provider.Token();
        var passed = await _gateway.SendAsync("/orders", valid, spoofedUser: "admin");
        Assert.Equal(HttpStatusCode.OK, passed.Status);
        var echo = System.Text.Json.JsonSerializer.Deserialize<BackendEcho>(passed.Body, Web)!;
        Assert.Equal("user-1", echo.XUserId); // from the token, not the forged header
        Assert.Equal("Fr%C3%A9d%C3%A9rique", echo.XUserName);
        Assert.Null(echo.Authorization); // removed before forwarding

        var expired = await _gateway.SendAsync("/orders", _provider.Token(age: TimeSpan.FromHours(1)));
        Assert.Equal((HttpStatusCode.Unauthorized, "Bearer error=\"invalid_token\""), (expired.Status, expired.Challenge));
        Assert.Equal("Unauthorized. A valid access token is required.", expired.Body); // no details for the client
        Assert.Equal(HttpStatusCode.Unauthorized, (await _gateway.SendAsync("/orders", _provider.Token(audience: "api://other"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _gateway.SendAsync("/orders", _provider.ConfusedToken())).Status);
        var noScope = await _gateway.SendAsync("/orders", _provider.Token(scope: "orders.write"));
        Assert.Equal((HttpStatusCode.Forbidden, "Bearer error=\"insufficient_scope\""), (noScope.Status, noScope.Challenge));
        var none = await _gateway.SendAsync("/orders");
        Assert.Equal((HttpStatusCode.Unauthorized, "Bearer"), (none.Status, none.Challenge));

        // An open path needs no token, and a forged claim header never reaches the backend.
        var open = await _gateway.SendAsync("/public/info", spoofedUser: "admin");
        Assert.Equal(HttpStatusCode.OK, open.Status);
        Assert.Null(System.Text.Json.JsonSerializer.Deserialize<BackendEcho>(open.Body, Web)!.XUserId);

        var log = await _gateway.LogAsync(log => log.Count(e => e.Event == nameof(WafEventKind.TokenRefused)) >= 5);
        var refused = log.Where(e => e.Event == nameof(WafEventKind.TokenRefused)).ToList();
        Assert.Contains(refused, e => e.RuleName == "expired" && e.StatusCode == 401 && e.Detail!.Contains("Subject: user-1.", StringComparison.Ordinal));
        Assert.Contains(refused, e => e.RuleName == "wrong audience");
        Assert.Contains(refused, e => e.RuleName == "algorithm refused");
        Assert.Contains(refused, e => e.RuleName == "missing scope" && e.StatusCode == 403);
        Assert.Contains(refused, e => e.RuleName == "no token");
        Assert.All(refused, e => Assert.Equal("Blocked", e.Action));

        // No token anywhere: not in the request log, the audit log or an export.
        var signature = valid.Split('.')[2];
        Assert.DoesNotContain(log, e => System.Text.Json.JsonSerializer.Serialize(e).Contains(signature, StringComparison.Ordinal));
        var audit = await _gateway.AuditLog.ReadAfterAsync(0, 1000, Ct);
        Assert.DoesNotContain(audit, e => System.Text.Json.JsonSerializer.Serialize(e).Contains(signature, StringComparison.Ordinal));
        Assert.DoesNotContain(signature, GatewayConfigurationJson.Serialize((await _gateway.Configurations.GetActiveAsync(Ct))!.Configuration), StringComparison.Ordinal);

        var view = await _gateway.GetPageAsync("/logs?route=api&show=Token");
        Assert.Contains("Refused: no valid token", view, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_key_rotation_is_picked_up_without_a_restart()
    {
        await _gateway.RequireTokenAsync();
        _provider.AddKey("key-2"); // the provider rotates its keys; the gateway still has the old set

        var rotated = _provider.Token(keyId: "key-2");
        var first = await _gateway.SendAsync("/orders", rotated);
        Assert.Equal(HttpStatusCode.Unauthorized, first.Status);

        await _gateway.WaitForKeysAsync(2); // the unknown key id made the gateway read the keys again
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync("/orders", rotated)).Status);

        // A flood of made-up key ids within the minute reads the keys no more.
        var reads = _provider.Requests.Count(r => r.EndsWith("/keys", StringComparison.Ordinal));
        var unknown = _provider.Token(keyId: "key-1").Split('.');
        var header = Base64UrlEncoder.Encode("""{"alg":"RS256","kid":"made-up","typ":"JWT"}""");
        for (var i = 0; i < 20; i++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await _gateway.SendAsync("/orders", $"{header}.{unknown[1]}.{unknown[2]}")).Status);
        }

        await Task.Delay(500, Ct);
        Assert.Equal(reads, _provider.Requests.Count(r => r.EndsWith("/keys", StringComparison.Ordinal)));
        Assert.Contains(await _gateway.LogAsync(log => log.Any(e => e.RuleName == "unknown key")), e => e.RuleName == "unknown key");
    }

    [Fact]
    public async Task In_Log_only_requests_without_a_valid_token_are_forwarded_and_logged()
    {
        await _gateway.RequireTokenAsync(RouteTokenMode.LogOnly);

        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync("/orders")).Status);
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync("/orders", _provider.Token(audience: "api://other"))).Status);

        var logged = (await _gateway.LogAsync(log => log.Count(e => e.Event == nameof(WafEventKind.TokenDetected)) >= 2))
            .Where(e => e.Event == nameof(WafEventKind.TokenDetected)).Select(e => e.RuleName).ToList();
        Assert.Contains("no token", logged);
        Assert.Contains("wrong audience", logged);
    }

    [Fact]
    public async Task The_metadata_address_pasted_as_the_issuer_is_used_and_a_wrong_address_is_explained()
    {
        static Dictionary<string, string> Form(string issuer, string action) => new()
        {
            ["name"] = "entra", ["issuer"] = issuer, ["discovery"] = string.Empty, ["description"] = string.Empty, ["original"] = string.Empty,
            ["clientId"] = string.Empty, ["intent"] = action,
        };

        // What Microsoft Entra ID shows as "OpenID Connect metadata document": read there, the issuer filled in.
        var test = WebUtility.HtmlDecode(await _gateway.PostAsync("/identity-providers", "provider", Form(Issuer + "/.well-known/openid-configuration", "test")));
        Assert.Contains("The provider answers and its keys can be used.", test, StringComparison.Ordinal);
        Assert.Contains($"value=\"{Issuer}\"", test, StringComparison.Ordinal);

        var saved = await _gateway.PostAsync("/identity-providers", "provider", Form(Issuer + "/.well-known/openid-configuration", "save"));
        Assert.Contains("Added identity provider", saved, StringComparison.Ordinal);
        var provider = (await _gateway.Configurations.GetActiveAsync(Ct))!.Configuration.IdentityProviders.Single();
        Assert.Equal((Issuer, (string?)null), (provider.Issuer, provider.DiscoveryUrl));

        // The authorize endpoint instead of the issuer: no discovery document there, and the page says what to enter.
        var wrong = WebUtility.HtmlDecode(await _gateway.PostAsync("/identity-providers", "provider", Form("https://login.example.test/tenant-1/oauth2/v2.0/authorize", "test")));
        Assert.Contains("There is no discovery document at", wrong, StringComparison.Ordinal);
        Assert.Contains("not the address of the sign-in (authorize) or token endpoint", wrong, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_pages_test_and_add_a_provider_set_a_token_on_a_route_and_test_a_token()
    {
        var test = await _gateway.PostAsync("/identity-providers", "provider", new()
        {
            ["name"] = "entra", ["issuer"] = Issuer, ["discovery"] = string.Empty, ["description"] = string.Empty, ["original"] = string.Empty, ["intent"] = "test",
        });
        Assert.Contains("The provider answers and its keys can be used.", test, StringComparison.Ordinal);
        Assert.Contains("key-1 (RSA)", test, StringComparison.Ordinal);

        var wrong = await _gateway.PostAsync("/identity-providers", "provider", new()
        {
            ["name"] = "entra", ["issuer"] = "https://login.example.test/tenant-1/v2.0/", ["discovery"] = Issuer + "/.well-known/openid-configuration",
            ["description"] = string.Empty, ["original"] = string.Empty, ["intent"] = "test",
        });
        Assert.Contains("The provider cannot be used yet.", wrong, StringComparison.Ordinal);
        Assert.Contains("Enter the issuer exactly as the provider names it.", wrong, StringComparison.Ordinal);

        var saved = await _gateway.PostAsync("/identity-providers", "provider", new()
        {
            ["name"] = "entra", ["issuer"] = Issuer, ["discovery"] = string.Empty, ["description"] = "Company sign-in", ["original"] = string.Empty, ["intent"] = "save",
        });
        Assert.Contains("Added identity provider", saved, StringComparison.Ordinal);
        Assert.Equal(1, _gateway.Providers.Status.Single().Keys);

        var token = await _gateway.PostAsync("/routes/api/token", "token", new()
        {
            ["mode"] = nameof(RouteTokenMode.Enforce), ["provider"] = "entra", ["audiences"] = "api://shop", ["scopes"] = "orders.read", ["roles"] = string.Empty,
            ["claims"] = string.Empty, ["skew"] = "120", ["open"] = "/public", ["source"] = nameof(TokenSource.AuthorizationHeader), ["sourceName"] = string.Empty,
            ["headers"] = "X-User-Id = sub",
        });
        Assert.Contains("The token requirement is saved.", token, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _gateway.SendAsync("/orders")).Status);

        var passes = await _gateway.PostAsync("/routes/api/token", "test", new() { ["testToken"] = "Bearer " + _provider.Token() });
        Assert.Contains("Would pass.", passes, StringComparison.Ordinal);
        Assert.Contains("X-User-Id: user-1", passes, StringComparison.Ordinal);
        var refused = await _gateway.PostAsync("/routes/api/token", "test", new() { ["testToken"] = _provider.Token(scope: "orders.write") });
        Assert.Contains("Would be refused with 403 (missing scope).", refused, StringComparison.Ordinal);
        Assert.Contains("orders.write", refused, StringComparison.Ordinal); // what the token says

        // Saving the route in the route editor keeps its token (it is managed on its own page).
        var editor = await _gateway.GetPageAsync("/routes/api/edit");
        Assert.Contains("provider entra", editor, StringComparison.Ordinal);
    }
}
