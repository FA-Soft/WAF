using System.Security.Cryptography;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.RateLimiting;
using FASoft.Waf.Engine.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>An identity provider for tests: RSA keys, a key set, and tokens signed with them.</summary>
internal sealed class TestIssuer : IDisposable
{
    public const string Issuer = "https://login.example.test/tenant-1/v2.0";

    private readonly List<(RSA Rsa, RsaSecurityKey Key)> _keys = [];

    public TestIssuer(params string[] keyIds)
    {
        foreach (var keyId in keyIds.Length == 0 ? ["key-1"] : keyIds)
        {
            AddKey(keyId);
        }
    }

    public RsaSecurityKey AddKey(string keyId)
    {
        var rsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa) { KeyId = keyId };
        _keys.Add((rsa, key));
        return key;
    }

    /// <summary>The public keys as a JSON Web Key Set.</summary>
    public string KeySetJson()
    {
        var keys = _keys.Select(k =>
        {
            var parameters = k.Rsa.ExportParameters(false);
            return $$"""{"kty":"RSA","use":"sig","kid":"{{k.Key.KeyId}}","n":"{{Base64UrlEncoder.Encode(parameters.Modulus)}}","e":"{{Base64UrlEncoder.Encode(parameters.Exponent)}}"}""";
        });
        return $$"""{"keys":[{{string.Join(",", keys)}}]}""";
    }

    public ProviderKeys ProviderKeys(IdentityProvider provider, DateTimeOffset at) =>
        new(provider.DiscoveryAddress, Issuer, IdentityProviderKeys.ParseKeys(KeySetJson()), at);

    /// <summary>The public key of the first key as PEM: what an attacker can read and try as an HMAC secret.</summary>
    public byte[] PublicKeyBytes() => Encoding.UTF8.GetBytes(_keys[0].Rsa.ExportSubjectPublicKeyInfoPem());

    /// <summary>A token signed with key <paramref name="keyId"/> (the first by default).</summary>
    public string Token(
        DateTimeOffset now, string audience = "api://shop", string? scope = "orders.read orders.write", string subject = "user-1",
        TimeSpan? lifetime = null, string issuer = Issuer, string? keyId = null, IDictionary<string, object>? claims = null, SigningCredentials? credentials = null)
    {
        var all = new Dictionary<string, object>(StringComparer.Ordinal) { ["sub"] = subject };
        if (scope is not null)
        {
            all["scp"] = scope;
        }

        foreach (var (name, value) in claims ?? new Dictionary<string, object>())
        {
            all[name] = value;
        }

        var key = keyId is null ? _keys[0].Key : _keys.Single(k => k.Key.KeyId == keyId).Key;
        var expires = now + (lifetime ?? TimeSpan.FromHours(1));
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            IssuedAt = now.UtcDateTime.AddMinutes(-1) < expires.UtcDateTime ? now.UtcDateTime.AddMinutes(-1) : expires.UtcDateTime.AddMinutes(-1),
            NotBefore = (now.UtcDateTime.AddMinutes(-1) < expires.UtcDateTime ? now.UtcDateTime.AddMinutes(-1) : expires.UtcDateTime.AddMinutes(-1)),
            Expires = expires.UtcDateTime,
            Claims = all,
            SigningCredentials = credentials ?? new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        };
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
    }

    public void Dispose()
    {
        foreach (var (rsa, _) in _keys)
        {
            rsa.Dispose();
        }
    }
}

public sealed class RouteTokenTests : IDisposable
{
    private static readonly string[] Reader = ["Reader"];
    private static readonly string[] Entra = ["entra"];
    private static readonly string[] Ec = ["ec"];

    private readonly ManualTimeProvider _time = new();
    private readonly TestIssuer _issuer = new();
    private readonly IdentityProvider _provider = new() { Name = "entra", Issuer = TestIssuer.Issuer };
    private readonly IdentityProviderKeys _keys;

    public RouteTokenTests()
    {
        _keys = new IdentityProviderKeys(_time);
        _keys.Set("entra", _issuer.ProviderKeys(_provider, _time.Now));
    }

    public void Dispose() => _issuer.Dispose();

    private static RouteTokenOptions Options(Action<RouteTokenOptions>? change = null)
    {
        var options = new RouteTokenOptions { Provider = "entra" };
        options.Audiences.Add("api://shop");
        change?.Invoke(options);
        return options;
    }

    private RouteTokenPolicy Policy(Action<RouteTokenOptions>? change = null) => new("shop", Options(change), _provider);

    private static FakeRequest WithBearer(string? token, string path = "/orders")
    {
        var request = new FakeRequest { Path = path, RouteName = "shop" };
        if (token is not null)
        {
            request.Headers["Authorization"] = "Bearer " + token;
        }

        return request;
    }

    private Task<TokenCheck> CheckAsync(RouteTokenPolicy policy, string? token, string path = "/orders") =>
        policy.CheckAsync(WithBearer(token, path), _keys, _time.Now);

    [Fact]
    public async Task A_valid_token_for_the_audience_passes_and_names_its_subject()
    {
        var check = await CheckAsync(Policy(o => o.Scopes.Add("orders.read")), _issuer.Token(_time.Now));

        Assert.Equal(TokenOutcome.Valid, check.Outcome);
        Assert.True(check.Passes);
        Assert.Equal("user-1", check.Subject);
        Assert.Equal(200, check.StatusCode);
    }

    [Fact]
    public async Task Expired_wrong_audience_and_other_issuer_tokens_get_401_with_the_reason()
    {
        var policy = Policy();

        var expired = await CheckAsync(policy, _issuer.Token(_time.Now - TimeSpan.FromHours(2)));
        Assert.Equal((TokenOutcome.Invalid, "expired", 401), (expired.Outcome, expired.Reason, expired.StatusCode));
        Assert.Equal("Bearer error=\"invalid_token\"", expired.Challenge);
        Assert.Contains("user-1", expired.Detail, StringComparison.Ordinal); // the signature was valid: the subject is named

        var otherAudience = await CheckAsync(policy, _issuer.Token(_time.Now, audience: "api://other"));
        Assert.Equal((TokenOutcome.Invalid, "wrong audience"), (otherAudience.Outcome, otherAudience.Reason));

        var otherIssuer = await CheckAsync(policy, _issuer.Token(_time.Now, issuer: "https://evil.example.test/"));
        Assert.Equal((TokenOutcome.Invalid, "wrong issuer"), (otherIssuer.Outcome, otherIssuer.Reason));
    }

    [Fact]
    public async Task The_clock_skew_of_the_route_is_allowed_and_no_more()
    {
        var policy = Policy(o => o.ClockSkewSeconds = 120);
        var token = _issuer.Token(_time.Now, lifetime: TimeSpan.FromMinutes(5));

        _time.Advance(TimeSpan.FromMinutes(6)); // one minute past the expiry: within the skew
        Assert.Equal(TokenOutcome.Valid, (await CheckAsync(policy, token)).Outcome);

        _time.Advance(TimeSpan.FromMinutes(2)); // three minutes past it
        Assert.Equal("expired", (await CheckAsync(policy, token)).Reason);
    }

    [Fact]
    public async Task Hmac_and_none_tokens_are_refused_whatever_they_are_signed_with()
    {
        var policy = Policy();

        // Algorithm confusion: an HS256 token "signed" with the provider's public key, which anyone can read.
        var confused = _issuer.Token(_time.Now, credentials: new SigningCredentials(new SymmetricSecurityKey(_issuer.PublicKeyBytes()) { KeyId = "key-1" }, SecurityAlgorithms.HmacSha256));
        var hmac = await CheckAsync(policy, confused);
        Assert.Equal((TokenOutcome.Invalid, "algorithm refused", 401), (hmac.Outcome, hmac.Reason, hmac.StatusCode));

        // An unsigned token.
        static string Part(string json) => Base64UrlEncoder.Encode(json);
        var none = Part("""{"alg":"none","typ":"JWT"}""") + "." + Part($$"""{"iss":"{{TestIssuer.Issuer}}","aud":"api://shop","sub":"admin","exp":{{_time.Now.AddHours(1).ToUnixTimeSeconds()}}}""") + ".";
        Assert.Equal("algorithm refused", (await CheckAsync(policy, none)).Reason);
    }

    [Fact]
    public async Task A_token_with_a_changed_payload_has_a_bad_signature()
    {
        var token = _issuer.Token(_time.Now);
        var parts = token.Split('.');
        var payload = Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(parts[1])).Replace("user-1", "admin-1", StringComparison.Ordinal);
        var forged = $"{parts[0]}.{Base64UrlEncoder.Encode(payload)}.{parts[2]}";

        var check = await CheckAsync(Policy(), forged);

        Assert.Equal((TokenOutcome.Invalid, "bad signature"), (check.Outcome, check.Reason));
        Assert.Null(check.Subject); // never named from a token whose signature is not valid
        Assert.DoesNotContain("admin-1", check.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_valid_token_without_a_required_scope_role_or_claim_gets_403()
    {
        var token = _issuer.Token(_time.Now, scope: "orders.write", claims: new Dictionary<string, object> { ["tid"] = "tenant-1", ["roles"] = Reader });

        var scope = await CheckAsync(Policy(o => o.Scopes.Add("orders.read")), token);
        Assert.Equal((TokenOutcome.Forbidden, "missing scope", 403), (scope.Outcome, scope.Reason, scope.StatusCode));
        Assert.Equal("Bearer error=\"insufficient_scope\"", scope.Challenge);

        var role = await CheckAsync(Policy(o => o.Roles.Add("Admin")), token);
        Assert.Equal("missing role", role.Reason);
        Assert.Equal(TokenOutcome.Valid, (await CheckAsync(Policy(o => o.Roles.Add("Reader")), token)).Outcome);

        var tenant = new TokenClaimRequirement { Claim = "tid" };
        tenant.Values.Add("tenant-2");
        Assert.Equal("missing claim", (await CheckAsync(Policy(o => o.Claims.Add(tenant)), token)).Reason);
        tenant.Values.Add("tenant-1");
        Assert.Equal(TokenOutcome.Valid, (await CheckAsync(Policy(o => o.Claims.Add(tenant)), token)).Outcome);
    }

    [Fact]
    public async Task A_new_key_id_asks_for_a_refresh_at_most_once_a_minute_and_works_once_the_keys_are_read()
    {
        var policy = Policy();
        var asked = new List<string>();
        _keys.RefreshRequested += asked.Add;
        _issuer.AddKey("key-2"); // the provider rotated its keys; the gateway still has the old set
        _keys.Set("entra", new ProviderKeys(_provider.DiscoveryAddress, TestIssuer.Issuer, [.. _keys.Find("entra")!.Keys], _time.Now));
        var rotated = _issuer.Token(_time.Now, keyId: "key-2");

        var first = await CheckAsync(policy, rotated);
        Assert.Equal((TokenOutcome.Invalid, "unknown key"), (first.Outcome, first.Reason));
        for (var i = 0; i < 100; i++)
        {
            await CheckAsync(policy, _issuer.Token(_time.Now, keyId: "key-2"));
        }

        Assert.Equal(Entra, asked); // a flood of unknown key ids: one refresh

        _keys.Set("entra", _issuer.ProviderKeys(_provider, _time.Now)); // the refresh read the new set
        Assert.Equal(TokenOutcome.Valid, (await CheckAsync(policy, rotated)).Outcome);

        _time.Advance(TimeSpan.FromMinutes(1));
        await CheckAsync(policy, _issuer.Token(_time.Now, keyId: "key-2") + "x"); // still known: no refresh
        Assert.Single(asked);
    }

    [Fact]
    public async Task No_token_open_paths_and_keys_that_were_never_read()
    {
        var policy = Policy(o => o.OpenPaths.Add("/health"));

        var missing = await CheckAsync(policy, null);
        Assert.Equal((TokenOutcome.Missing, 401, "Bearer"), (missing.Outcome, missing.StatusCode, missing.Challenge));
        Assert.Equal(TokenOutcome.Missing, (await policy.CheckAsync(new FakeRequest { Path = "/orders", Headers = { ["Authorization"] = "Basic dXNlcjpwYXNz" } }, _keys, _time.Now)).Outcome);

        Assert.Equal(TokenOutcome.Open, (await CheckAsync(policy, null, "/health")).Outcome);
        Assert.Equal(TokenOutcome.Open, (await CheckAsync(policy, null, "/health/live")).Outcome);
        Assert.Equal(TokenOutcome.Missing, (await CheckAsync(policy, null, "/healthz")).Outcome);
        Assert.Equal(TokenOutcome.Open, (await CheckAsync(policy, null, "/.waf/challenge")).Outcome);

        var empty = new IdentityProviderKeys(_time);
        var unavailable = await policy.CheckAsync(WithBearer(_issuer.Token(_time.Now)), empty, _time.Now);
        Assert.Equal((TokenOutcome.Unavailable, 503), (unavailable.Outcome, unavailable.StatusCode));
    }

    [Fact]
    public async Task Keys_read_from_another_address_are_not_used()
    {
        var moved = new IdentityProvider { Name = "entra", Issuer = TestIssuer.Issuer, DiscoveryUrl = "https://other.example.test/.well-known/openid-configuration" };
        var policy = new RouteTokenPolicy("shop", Options(), moved);

        Assert.Equal(TokenOutcome.Unavailable, (await CheckAsync(policy, _issuer.Token(_time.Now))).Outcome);
    }

    [Fact]
    public async Task The_token_can_come_from_another_header_or_a_cookie()
    {
        var token = _issuer.Token(_time.Now);
        var header = Policy(o => { o.Source = TokenSource.Header; o.SourceName = "X-Access-Token"; });
        var cookie = Policy(o => { o.Source = TokenSource.Cookie; o.SourceName = "access_token"; });

        Assert.Equal(TokenOutcome.Valid, (await header.CheckAsync(new FakeRequest { Path = "/", Headers = { ["X-Access-Token"] = token } }, _keys, _time.Now)).Outcome);
        Assert.Equal(TokenOutcome.Valid, (await cookie.CheckAsync(new FakeRequest { Path = "/", Headers = { ["Cookie"] = $"theme=dark; access_token={token}" } }, _keys, _time.Now)).Outcome);
        Assert.Equal(TokenOutcome.Missing, (await cookie.CheckAsync(WithBearer(token), _keys, _time.Now)).Outcome);
    }

    [Fact]
    public async Task Claims_go_to_the_backend_as_ascii_headers()
    {
        var policy = Policy(o =>
        {
            o.ClaimHeaders.Add(new TokenClaimHeader { Claim = "sub", Header = "X-User-Id" });
            o.ClaimHeaders.Add(new TokenClaimHeader { Claim = "name", Header = "X-User-Name" });
            o.ClaimHeaders.Add(new TokenClaimHeader { Claim = "email", Header = "X-User-Email" });
        });

        var check = await CheckAsync(policy, _issuer.Token(_time.Now, claims: new Dictionary<string, object> { ["name"] = "Frédéric\r\nX-Admin: 1" }));

        Assert.Equal(
            new KeyValuePair<string, string>[] { new("X-User-Id", "user-1"), new("X-User-Name", "Fr%C3%A9d%C3%A9ricX-Admin: 1") },
            check.Headers);
    }

    [Fact]
    public void A_token_requirement_needs_a_known_provider_an_audience_and_safe_headers()
    {
        var providers = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "entra" };
        Assert.Empty(Options().Validate("Route 'shop'", providers));

        var noAudience = new RouteTokenOptions { Provider = "entra" };
        Assert.Contains(noAudience.Validate("Route 'shop'", providers), e => e.Contains("at least one audience", StringComparison.Ordinal));

        Assert.Contains(Options(o => o.Provider = "okta").Validate("Route 'shop'", providers), e => e.Contains("no identity provider 'okta'", StringComparison.Ordinal));
        Assert.Contains(Options(o => o.ClaimHeaders.Add(new TokenClaimHeader { Claim = "sub", Header = "Authorization" })).Validate("Route 'shop'", providers),
            e => e.Contains("cannot carry a claim", StringComparison.Ordinal));
        Assert.Contains(Options(o => o.Source = TokenSource.Cookie).Validate("Route 'shop'", providers), e => e.Contains("name the cookie", StringComparison.Ordinal));
        Assert.Contains(Options(o => o.ClockSkewSeconds = 3600).Validate("Route 'shop'", providers), e => e.Contains("clock skew", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("https://login.microsoftonline.com/tenant/v2.0", true)]
    [InlineData("http://127.0.0.1:5000/", true)]
    [InlineData("http://localhost:8080/realms/x", true)]
    [InlineData("http://login.example.com/", false)]
    [InlineData("https://user:pass@login.example.com/", false)]
    [InlineData("ftp://login.example.com/", false)]
    [InlineData("login.example.com", false)]
    public void Only_https_issuers_are_read_or_http_on_the_machine_itself(string issuer, bool allowed) =>
        Assert.Equal(allowed, IdentityProvider.IsAllowedAddress(issuer));

    [Fact]
    public void A_key_set_gives_only_rsa_and_ec_signing_keys()
    {
        var set = """
            {"keys":[
              {"kty":"oct","kid":"secret","k":"c2VjcmV0"},
              {"kty":"RSA","use":"enc","kid":"enc","n":"sXch","e":"AQAB"},
              {"kty":"EC","use":"sig","kid":"ec","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}
            ]}
            """;

        Assert.Equal(Ec, IdentityProviderKeys.ParseKeys(set).Select(k => k.KeyId));
        Assert.Throws<InvalidDataException>(() => IdentityProviderKeys.ParseKeys("""{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"""));
        Assert.Throws<InvalidDataException>(() => IdentityProviderKeys.ParseKeys("not json"));
    }

    [Fact]
    public void The_engine_compiles_the_token_of_a_route_unless_it_is_off()
    {
        var configuration = new GatewayConfiguration();
        configuration.IdentityProviders.Add(_provider);
        var shop = new ProxyRouteOptions { Name = "shop", Token = Options() };
        var off = new ProxyRouteOptions { Name = "old", Token = Options(o => o.Mode = RouteTokenMode.Off) };
        shop.Destinations.Add(new ProxyDestinationOptions { Address = "127.0.0.1", Port = 5001 });
        off.Destinations.Add(new ProxyDestinationOptions { Address = "127.0.0.1", Port = 5002 });
        configuration.Routes.Add(shop);
        configuration.Routes.Add(off);

        var engine = WafEngine.Build(configuration);

        Assert.Equal("entra", engine.TokenPolicyFor("SHOP")?.Provider);
        Assert.Null(engine.TokenPolicyFor("old"));
        Assert.Null(engine.TokenPolicyFor(null));
    }

    [Fact]
    public void A_rate_limit_per_token_subject_counts_each_user_apart_and_others_per_address()
    {
        var configuration = new GatewayConfiguration();
        configuration.RateLimits.Add(new RateLimitRule { Name = "per-user", PermitLimit = 2, Key = RateLimitKey.TokenSubject });
        var limiter = new RateLimiter(configuration, _time);
        var alice = new FakeRequest { TokenSubject = "alice" };
        var bob = new FakeRequest { TokenSubject = "bob" }; // same address as alice
        var anonymous = new FakeRequest();

        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(alice).Outcome);
        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(alice).Outcome);
        Assert.Equal(RateLimitOutcome.Limited, limiter.Check(alice).Outcome);
        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(bob).Outcome);
        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(anonymous).Outcome);
        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(anonymous).Outcome);
        Assert.Equal(RateLimitOutcome.Limited, limiter.Check(anonymous).Outcome);
    }

    [Fact]
    public void A_configuration_without_identity_providers_or_tokens_keeps_its_json()
    {
        var configuration = new GatewayConfiguration();
        configuration.Routes.Add(new ProxyRouteOptions { Name = "website" });
        var json = GatewayConfigurationJson.Serialize(configuration);

        Assert.DoesNotContain("IdentityProviders", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"Token\"", json, StringComparison.Ordinal);
    }
}
