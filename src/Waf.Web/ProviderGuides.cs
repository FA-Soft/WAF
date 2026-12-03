using FASoft.Waf.Core.Configuration;

namespace FASoft.Waf.Web;

/// <summary>
/// How to set up the other side of a known identity provider (step 80): what to register there and what to copy into
/// the gateway, for the sign-in of websites and for the tokens of APIs.
/// </summary>
/// <param name="Key">Names the guide in the page's address, e.g. <c>entra</c>.</param>
/// <param name="Title">The provider's name.</param>
/// <param name="IssuerExample">What the issuer looks like.</param>
/// <param name="SignIn">The steps for the sign-in of websites.</param>
/// <param name="Tokens">The steps for the access tokens of APIs (a route's Token page).</param>
/// <param name="Limits">What does not work with this provider, or needs care; null when nothing.</param>
public sealed record ProviderGuide(string Key, string Title, string IssuerExample, IReadOnlyList<string> SignIn, IReadOnlyList<string> Tokens, string? Limits);

public static class ProviderGuides
{
    /// <summary>The keys of the guides, in the order the page shows them.</summary>
    public static IReadOnlyList<(string Key, string Title)> All { get; } =
    [
        ("entra", "Microsoft Entra ID"), ("google", "Google"), ("auth0", "Auth0"), ("keycloak", "Keycloak"), ("okta", "Okta"), ("other", "Other"),
    ];

    /// <summary>The guide that fits an issuer, e.g. <c>entra</c> for login.microsoftonline.com; null when none is known.</summary>
    public static string? Detect(string? issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer) || !Uri.TryCreate(issuer, UriKind.Absolute, out var url))
        {
            return null;
        }

        var host = url.Host.ToLowerInvariant();
        return host switch
        {
            "login.microsoftonline.com" or "sts.windows.net" or "login.microsoftonline.us" => "entra",
            "accounts.google.com" => "google",
            _ when host.EndsWith(".auth0.com", StringComparison.Ordinal) => "auth0",
            _ when host.EndsWith(".okta.com", StringComparison.Ordinal) || host.EndsWith(".oktapreview.com", StringComparison.Ordinal) => "okta",
            _ when url.AbsolutePath.Contains("/realms/", StringComparison.Ordinal) => "keycloak",
            _ => null,
        };
    }

    /// <summary>
    /// The guide <paramref name="key"/>, with this gateway's own addresses filled in: <paramref name="redirectUris"/>
    /// (where the provider sends visitors back) and <paramref name="siteAddresses"/> (where they go after signing out).
    /// </summary>
    public static ProviderGuide Get(string? key, IReadOnlyList<string> redirectUris, IReadOnlyList<string> siteAddresses)
    {
        ArgumentNullException.ThrowIfNull(redirectUris);
        ArgumentNullException.ThrowIfNull(siteAddresses);
        var redirect = redirectUris.Count == 0 ? "https://<host name>/.waf/access/callback" : string.Join(", ", redirectUris);
        var sites = siteAddresses.Count == 0 ? "https://<host name>/" : string.Join(", ", siteAddresses);

        return key switch
        {
            "entra" => new ProviderGuide("entra", "Microsoft Entra ID", "https://login.microsoftonline.com/<tenant ID>/v2.0",
            [
                Text.T("In the Microsoft Entra admin center, open Identity → Applications → App registrations → New registration. Give it a name (for example WAF Gateway) and choose Accounts in this organizational directory only."),
                Text.T("Under Redirect URI choose the platform Web and enter: {0}. Add one for every host name of the routes that sign in through Entra ID (Authentication → Add URI).", redirect),
                Text.T("On the Overview page, copy the Directory (tenant) ID: the issuer is https://login.microsoftonline.com/<tenant ID>/v2.0. Copy the Application (client) ID into Client ID."),
                Text.T("Certificates & secrets → New client secret: copy its Value (not the Secret ID) into Client secret right away; it is shown once. Note when it expires and enter a new one before then."),
                Text.T("To admit only some people: Token configuration → Add groups claim → Security groups, and enter the groups' Object IDs on the route. Or define App roles, assign them under Enterprise applications → Users and groups, and enter the role names on the route."),
                Text.T("For Signing out also signs out at the provider: register {0} as a redirect URI too, so Entra ID sends visitors back there after signing out.", sites),
            ],
            [
                Text.T("In the app registration of the API (not the gateway's), Expose an API: set the Application ID URI (for example api://shop) and add the scopes. Enter the Application ID URI as the audience of the route's token."),
                Text.T("In its Manifest, set requestedAccessTokenVersion (accessTokenAcceptedVersion) to 2, so the tokens carry the v2.0 issuer. With version 1 tokens, the issuer is https://sts.windows.net/<tenant ID>/ instead: add a second provider with that issuer."),
                Text.T("Add tid = <tenant ID> as a required claim on the route, so tokens of other organizations never pass."),
            ],
            Text.T("A user in more than 200 groups gets no groups claim; use app roles for them.")),

            "google" => new ProviderGuide("google", "Google", "https://accounts.google.com",
            [
                Text.T("In the Google Cloud console, choose a project, open APIs & Services → OAuth consent screen and set it up. For a Google Workspace company choose Internal: then only accounts of your organization can sign in."),
                Text.T("Credentials → Create credentials → OAuth client ID → Web application. Under Authorized redirect URIs enter: {0}.", redirect),
                Text.T("Copy the Client ID and the Client secret into the gateway. The issuer is https://accounts.google.com."),
                Text.T("Google sends no groups or roles: to admit only your company, enter your Workspace domain (for example contoso.com) under E-mail domains on the route."),
            ],
            [
                Text.T("Google's access tokens are not JWTs, so the gateway cannot check them. Use Google for the sign-in of websites, and another provider for the tokens of APIs."),
            ],
            Text.T("Signing out at the provider is not offered by Google: signing out ends the access to the route only.")),

            "auth0" => new ProviderGuide("auth0", "Auth0", "https://<your domain>.auth0.com/",
            [
                Text.T("In the Auth0 dashboard, Applications → Create Application → Regular Web Applications."),
                Text.T("In its Settings, enter under Allowed Callback URLs: {0}, and under Allowed Logout URLs: {1}.", redirect, sites),
                Text.T("Copy the Domain: the issuer is https://<domain>/ with the slash at the end. Copy the Client ID and the Client Secret into the gateway."),
                Text.T("Auth0 sends no roles by itself: add a Login Action that sets the claim roles (event.authorization.roles) in the ID token, then enter the role names on the route. Or admit by e-mail domain."),
            ],
            [
                Text.T("Applications → APIs → Create API: its Identifier (for example https://api.contoso.com) is the audience of the route's token. Add permissions as scopes; turn on RBAC and Add Permissions in the Access Token to get them in the token."),
            ],
            null),

            "keycloak" => new ProviderGuide("keycloak", "Keycloak", "https://<host>/realms/<realm>",
            [
                Text.T("In the realm, Clients → Create client: type OpenID Connect, a Client ID, then Client authentication on and Standard flow on."),
                Text.T("Under Valid redirect URIs enter: {0}, and under Valid post logout redirect URIs: {1}.", redirect, sites),
                Text.T("On the Credentials tab, copy the Client secret. The issuer is https://<host>/realms/<realm name>."),
                Text.T("For groups: Client scopes → <client>-dedicated → Add mapper → Group Membership, token claim name groups, Full group path off. For roles: a User Realm Role (or User Client Role) mapper with token claim name roles."),
            ],
            [
                Text.T("Keycloak puts the client in the audience only with an Audience mapper: add one to the API client's dedicated scope (Included Client Audience), and enter that client ID as the audience of the route's token."),
            ],
            null),

            "okta" => new ProviderGuide("okta", "Okta", "https://<your org>.okta.com/oauth2/default",
            [
                Text.T("In the Okta admin console, Applications → Create App Integration → OIDC - OpenID Connect → Web Application."),
                Text.T("Under Sign-in redirect URIs enter: {0}, and under Sign-out redirect URIs: {1}. Assign the people or groups who may use it.", redirect, sites),
                Text.T("Copy the Client ID and the Client secret. The issuer is that of the authorization server, for the default one https://<your org>.okta.com/oauth2/default (Security → API)."),
                Text.T("For groups: Security → API → the authorization server → Claims → Add Claim, name groups, in the ID token, value type Groups with a filter (for example Matches regex .*)."),
            ],
            [
                Text.T("The audience of the authorization server (Security → API, for the default one api://default) is the audience of the route's token; add scopes there."),
            ],
            null),

            _ => new ProviderGuide("other", Text.T("Other"), "https://<issuer>",
            [
                Text.T("Register the gateway at the provider as a web application (confidential client) with the authorization code flow."),
                Text.T("As redirect URI enter: {0}, and as post-logout redirect URI: {1}.", redirect, sites),
                Text.T("Copy the client ID and the client secret into the gateway. The issuer is the iss of the tokens: the address before /.well-known/openid-configuration in the provider's discovery address."),
                Text.T("To admit only some people, have the provider put a groups or roles claim in the ID token, or admit by e-mail domain."),
            ],
            [
                Text.T("The tokens of the API must be JWTs signed with RS, PS or ES, with an aud claim: enter that value as the audience of the route's token."),
            ],
            null),
        };
    }

    /// <summary>Where the provider sends visitors back, and where they go after signing out: for the routes that sign in through <paramref name="provider"/>, else for every route with host names.</summary>
    public static (IReadOnlyList<string> RedirectUris, IReadOnlyList<string> Sites) Addresses(GatewayConfiguration configuration, string? provider)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var routes = configuration.Routes.Where(r => provider is not null
            && string.Equals(r.Access.IdentityProvider?.Provider, provider, StringComparison.OrdinalIgnoreCase)).ToList();
        if (routes.Count == 0)
        {
            routes = [.. configuration.Routes.Where(r => r.Access.Enabled)];
        }

        var hosts = routes.SelectMany(r => r.Match.Hosts.Select(h => (Host: h, Path: r.Match.PathPrefix)))
            .Where(h => !h.Host.StartsWith('*'))
            .DistinctBy(h => h.Host, StringComparer.OrdinalIgnoreCase)
            .Take(10)
            .ToList();
        return ([.. hosts.Select(h => $"https://{h.Host}/.waf/access/callback")],
            [.. hosts.Select(h => $"https://{h.Host}{(string.IsNullOrEmpty(h.Path) || h.Path == "/" ? "/" : h.Path.TrimEnd('/'))}")]);
    }
}
