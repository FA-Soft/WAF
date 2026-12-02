using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine.Tokens;
using FASoft.Waf.Proxy;
using FASoft.Waf.UnitTests.Engine;
using FASoft.Waf.Web;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.UnitTests.Pipeline;

/// <summary>Step 80.2: the sign-in of a route through an OpenID Connect provider.</summary>
public sealed class ProviderSignInTests : IDisposable
{
    private const string ClientId = "gateway-app";

    private static readonly string[] StaffGroups = ["g-staff", "g-all"];
    private static readonly string[] Staff = ["g-staff"];
    private static readonly string[] Contoso = ["contoso.com"];

    private readonly ManualTimeProvider _time = new();
    private readonly TestIssuer _issuer = new();
    private readonly ProviderKeys _keys;

    public ProviderSignInTests() =>
        _keys = _issuer.ProviderKeys(new IdentityProvider { Name = "entra", Issuer = TestIssuer.Issuer }, _time.Now);

    public void Dispose() => _issuer.Dispose();

    private string IdToken(string nonce = "nonce-1", string audience = ClientId, TimeSpan? lifetime = null, SigningCredentials? credentials = null) =>
        _issuer.Token(_time.Now, audience: audience, scope: null, lifetime: lifetime, credentials: credentials, claims: new Dictionary<string, object>
        {
            ["nonce"] = nonce,
            ["name"] = "Jane Doe",
            ["preferred_username"] = "jane@contoso.com",
            ["groups"] = StaffGroups,
        });

    [Fact]
    public async Task A_valid_id_token_of_this_sign_in_names_the_user()
    {
        var (user, problem) = await IdTokens.ValidateAsync(IdToken(), _keys, ClientId, "nonce-1", _time.Now);

        Assert.Null(problem);
        Assert.Equal(("user-1", "Jane Doe", "jane@contoso.com"), (user!.Subject, user.Name, user.Email));
        Assert.Equal(StaffGroups, user.Groups);
        Assert.Equal("Jane Doe <jane@contoso.com>", user.Display);
    }

    [Fact]
    public async Task An_id_token_of_another_sign_in_application_or_time_is_refused()
    {
        Assert.Equal("The ID token is not of this sign-in (nonce).", (await IdTokens.ValidateAsync(IdToken(nonce: "other"), _keys, ClientId, "nonce-1", _time.Now)).Problem);
        Assert.Equal("The ID token is for another application (audience).", (await IdTokens.ValidateAsync(IdToken(audience: "other-app"), _keys, ClientId, "nonce-1", _time.Now)).Problem);

        var shortLived = IdToken(lifetime: TimeSpan.FromMinutes(1));
        _time.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal("The ID token has expired.", (await IdTokens.ValidateAsync(shortLived, _keys, ClientId, "nonce-1", _time.Now)).Problem);

        var hmac = IdToken(credentials: new SigningCredentials(new SymmetricSecurityKey(_issuer.PublicKeyBytes()), SecurityAlgorithms.HmacSha256));
        Assert.Contains("never accepted", (await IdTokens.ValidateAsync(hmac, _keys, ClientId, "nonce-1", _time.Now)).Problem, StringComparison.Ordinal);
    }

    private static RouteAccessPolicy Policy(string[]? groups = null, string[]? roles = null, string[]? domains = null) =>
        new("intranet", [], [], 5, 0, "/", "entra", groups ?? [], roles ?? [], domains ?? []);

    private static SignedInUser User(string? email = "jane@contoso.com", string[]? groups = null, string[]? roles = null) =>
        new("user-1", "Jane", email, groups ?? [], roles ?? []);

    [Fact]
    public void Who_may_enter_is_every_user_or_one_of_the_groups_roles_or_email_domains()
    {
        Assert.True(Policy().AllowsUser(User()));

        Assert.True(Policy(groups: ["g-staff"]).AllowsUser(User(groups: ["g-other", "G-STAFF"])));
        Assert.False(Policy(groups: ["g-staff"]).AllowsUser(User(groups: ["g-other"])));
        Assert.True(Policy(roles: ["Gateway.Users"]).AllowsUser(User(roles: ["Gateway.Users"])));
        Assert.False(Policy(roles: ["Gateway.Users"]).AllowsUser(User(roles: ["gateway.users"])));
        Assert.True(Policy(domains: ["contoso.com"]).AllowsUser(User()));
        Assert.False(Policy(domains: ["contoso.com"]).AllowsUser(User("jane@evilcontoso.com")));
        Assert.False(Policy(domains: ["contoso.com"]).AllowsUser(User(null)));
    }

    [Fact]
    public void Sessions_of_a_provider_sign_in_end_when_who_may_enter_changes()
    {
        var policy = Policy(groups: ["g-staff"]);
        var user = RouteAccessPolicy.ExternalUserPrefix("Entra") + "user-1";

        Assert.True(ProviderAccessDirectory.Instance.Allows(user, policy.ProviderStamp, policy));
        Assert.False(ProviderAccessDirectory.Instance.Allows(user, Policy(groups: ["g-other"]).ProviderStamp, policy));
        Assert.False(ProviderAccessDirectory.Instance.Allows("local-user-id", policy.ProviderStamp, policy));
        Assert.NotEqual(Policy(groups: ["a"]).ProviderStamp, Policy(roles: ["a"]).ProviderStamp);
    }

    [Fact]
    public void The_route_carries_its_provider_sign_in_to_the_request_path()
    {
        var route = new ProxyRouteOptions { Name = "intranet", Access = { Enabled = true, IdleMinutes = 10, IdentityProvider = new RouteAccessProviderOptions { Provider = "entra", SignOutAtProvider = true } } };
        route.Access.IdentityProvider.Groups.Add("g-staff");
        route.Access.IdentityProvider.EmailDomains.Add("contoso.com");
        route.Destinations.Add(new ProxyDestinationOptions { Address = "127.0.0.1", Port = 8080 });

        var config = YarpConfigMapper.Map([route]).Routes.Single();
        var policy = RouteAccessPolicy.FromMetadata(config.Metadata, config.RouteId)!;

        Assert.Equal(("entra", true, 10), (policy.Provider, policy.SignOutAtProvider, policy.IdleMinutes));
        Assert.Equal(Staff, policy.Groups);
        Assert.Equal(Contoso, policy.EmailDomains);
        Assert.Empty(policy.Roles!);
    }

    [Fact]
    public void A_provider_sign_in_needs_a_provider_with_a_client_id_and_no_gateway_users()
    {
        static GatewayConfiguration Configuration(string? clientId, Action<RouteAccessOptions> access)
        {
            var configuration = new GatewayConfiguration();
            configuration.IdentityProviders.Add(new IdentityProvider { Name = "entra", Issuer = TestIssuer.Issuer, ClientId = clientId });
            var route = new ProxyRouteOptions { Name = "intranet", Access = { Enabled = true, IdentityProvider = new RouteAccessProviderOptions { Provider = "entra" } } };
            route.Destinations.Add(new ProxyDestinationOptions { Address = "127.0.0.1", Port = 8080 });
            access(route.Access);
            configuration.Routes.Add(route);
            return configuration;
        }

        Assert.Empty(GatewayConfigurationValidator.Validate(Configuration(ClientId, _ => { })));
        Assert.Contains(GatewayConfigurationValidator.Validate(Configuration(null, _ => { })), e => e.Contains("has no client ID", StringComparison.Ordinal));
        Assert.Contains(GatewayConfigurationValidator.Validate(Configuration(ClientId, a => a.Users.Add("admin"))), e => e.Contains("cannot also name gateway users", StringComparison.Ordinal));
        Assert.Contains(GatewayConfigurationValidator.Validate(Configuration(ClientId, a => a.IdentityProvider!.Provider = "okta")), e => e.Contains("no identity provider 'okta'", StringComparison.Ordinal));
        Assert.Contains(GatewayConfigurationValidator.Validate(Configuration(ClientId, a => a.IdentityProvider!.EmailDomains.Add("not a domain"))), e => e.Contains("not a valid e-mail domain", StringComparison.Ordinal));
    }

    [Fact]
    public void The_route_description_names_the_provider_and_who_may_enter()
    {
        var access = new RouteAccessOptions { Enabled = true, IdleMinutes = 5, IdentityProvider = new RouteAccessProviderOptions { Provider = "entra" } };
        Assert.StartsWith("Sign-in: every user of identity provider entra;", Describe.Access(access), StringComparison.Ordinal);

        access.IdentityProvider.Groups.Add("g-staff");
        access.IdentityProvider.EmailDomains.Add("contoso.com");
        Assert.StartsWith("Sign-in: users of identity provider entra in group g-staff, @contoso.com;", Describe.Access(access), StringComparison.Ordinal);
    }

    [Fact]
    public void Sign_ins_under_way_are_used_once_and_expire()
    {
        var signIns = new OidcSignIns(_time);
        signIns.Add("state-1", new OidcSignIns.Pending("intranet", "intranet.example.com", "/", "verifier", "nonce", "hash", signIns.Expiry));
        signIns.Add("state-2", new OidcSignIns.Pending("intranet", "intranet.example.com", "/", "verifier", "nonce", "hash", signIns.Expiry));

        Assert.NotNull(signIns.Take("state-1"));
        Assert.Null(signIns.Take("state-1")); // used once

        _time.Advance(OidcSignIns.Validity + TimeSpan.FromSeconds(1));
        Assert.Null(signIns.Take("state-2"));
    }
}
