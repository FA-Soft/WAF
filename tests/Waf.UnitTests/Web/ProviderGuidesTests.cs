using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Web;

/// <summary>Step 80: the setup guides of known identity providers on the Identity providers page.</summary>
public sealed class ProviderGuidesTests
{
    private static readonly string[] IntranetRedirect = ["https://intranet.contoso.com/.waf/access/callback"];
    private static readonly string[] IntranetSite = ["https://intranet.contoso.com/app"];
    private static readonly string[] AllRedirects = ["https://intranet.contoso.com/.waf/access/callback", "https://admin.contoso.com/.waf/access/callback"];

    [Theory]
    [InlineData("https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0", "entra")]
    [InlineData("https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/", "entra")]
    [InlineData("https://accounts.google.com", "google")]
    [InlineData("https://contoso.eu.auth0.com/", "auth0")]
    [InlineData("https://sso.contoso.com/realms/staff", "keycloak")]
    [InlineData("https://contoso.okta.com/oauth2/default", "okta")]
    [InlineData("https://idp.contoso.com/", null)]
    [InlineData("not a url", null)]
    public void The_guide_is_found_from_the_issuer(string issuer, string? guide) => Assert.Equal(guide, ProviderGuides.Detect(issuer));

    [Fact]
    public void Every_guide_has_steps_for_websites_and_apis_and_names_the_redirect_uri()
    {
        foreach (var (key, _) in ProviderGuides.All)
        {
            var guide = ProviderGuides.Get(key, ["https://intranet.contoso.com/.waf/access/callback"], ["https://intranet.contoso.com/"]);
            Assert.Equal(key, guide.Key);
            Assert.NotEmpty(guide.SignIn);
            Assert.NotEmpty(guide.Tokens);
            Assert.Contains(guide.SignIn, s => s.Contains("https://intranet.contoso.com/.waf/access/callback", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void The_addresses_are_those_of_the_routes_that_use_the_provider_else_of_every_route_with_a_sign_in()
    {
        var configuration = new GatewayConfiguration();
        var intranet = new ProxyRouteOptions { Name = "intranet", Access = { Enabled = true, IdentityProvider = new RouteAccessProviderOptions { Provider = "entra" } } };
        intranet.Match.Hosts.Add("intranet.contoso.com");
        intranet.Match.PathPrefix = "/app/";
        var admin = new ProxyRouteOptions { Name = "admin", Access = { Enabled = true } };
        admin.Match.Hosts.Add("admin.contoso.com");
        admin.Match.Hosts.Add("*.contoso.com");
        var site = new ProxyRouteOptions { Name = "site" };
        site.Match.Hosts.Add("www.contoso.com");
        configuration.Routes.Add(intranet);
        configuration.Routes.Add(admin);
        configuration.Routes.Add(site);

        var (redirects, sites) = ProviderGuides.Addresses(configuration, "ENTRA");
        Assert.Equal(IntranetRedirect, redirects);
        Assert.Equal(IntranetSite, sites);

        var (other, _) = ProviderGuides.Addresses(configuration, "google");
        Assert.Equal(AllRedirects, other);
    }
}
