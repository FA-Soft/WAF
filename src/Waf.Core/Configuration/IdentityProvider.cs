using System.Net;
using System.Text.Json.Serialization;

namespace FASoft.Waf.Core.Configuration;

/// <summary>
/// An OpenID Connect identity provider (step 80), such as Microsoft Entra ID, Auth0, Keycloak or Google, whose tokens
/// routes accept (<see cref="Routing.RouteTokenOptions"/>). The gateway reads the provider's discovery document and
/// signing keys in the background; nothing is fetched on the request path but a bounded refresh for an unknown key.
/// </summary>
public sealed class IdentityProvider
{
    public const int MaxNameLength = 64;

    public const int MaxUrlLength = 500;

    /// <summary>The path of the discovery document under the issuer.</summary>
    public const string DiscoveryPath = "/.well-known/openid-configuration";

    /// <summary>Unique name, used by routes (letters, digits, '-', '_' and '.').</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional explanation for the admin UI.</summary>
    public string? Description { get; set; }

    /// <summary>
    /// The issuer, exactly as in the tokens' <c>iss</c> claim, e.g. <c>https://login.microsoftonline.com/{tenant}/v2.0</c>.
    /// </summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>
    /// Where the discovery document is, when it is not under the issuer (<see cref="DiscoveryPath"/>); null: under the
    /// issuer.
    /// </summary>
    public string? DiscoveryUrl { get; set; }

    /// <summary>
    /// The application (client) ID the gateway signs visitors in with (step 80.2): the app registration's client ID.
    /// Only needed for the sign-in of websites; its secret is kept apart, encrypted, never in the configuration.
    /// </summary>
    public string? ClientId { get; set; }

    /// <summary>The address of the discovery document.</summary>
    [JsonIgnore]
    public string DiscoveryAddress => DiscoveryUrl ?? Issuer.TrimEnd('/') + DiscoveryPath;

    /// <summary>
    /// True when <paramref name="value"/> is the address of a discovery document (it ends with
    /// <see cref="DiscoveryPath"/>), such as the "OpenID Connect metadata document" Microsoft Entra ID shows: what is
    /// often pasted where the issuer belongs.
    /// </summary>
    public static bool IsDiscoveryAddress(string? value) =>
        value is not null && value.TrimEnd('/').EndsWith(DiscoveryPath, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True for an address the gateway may fetch: https, or http to the machine itself (a provider for tests or on the
    /// same host); never with a user name or password.
    /// </summary>
    public static bool IsAllowedAddress(string? value) =>
        value is { Length: > 0 and <= MaxUrlLength }
        && Uri.TryCreate(value, UriKind.Absolute, out var url)
        && string.IsNullOrEmpty(url.UserInfo)
        && string.IsNullOrEmpty(url.Fragment)
        && (url.Scheme == Uri.UriSchemeHttps || url.Scheme == Uri.UriSchemeHttp && IsLoopback(url));

    private static bool IsLoopback(Uri url) =>
        url.IsLoopback || IPAddress.TryParse(url.Host.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address);

    /// <summary>The problems of this provider; empty when it is valid.</summary>
    public IEnumerable<string> Validate()
    {
        var label = $"Identity provider '{Name}'";
        if (string.IsNullOrWhiteSpace(Name) || Name.Length > MaxNameLength || !Routing.ProxyRouteValidator.IsValidName(Name))
        {
            yield return $"{label}: the name may only contain letters, digits, '-', '_' and '.' (at most {MaxNameLength}).";
        }

        if (Description is { Length: > 500 })
        {
            yield return $"{label}: the description is longer than 500 characters.";
        }

        if (!IsAllowedAddress(Issuer))
        {
            yield return $"{label}: the issuer must be an https:// URL, e.g. https://login.microsoftonline.com/<tenant>/v2.0 (was '{Issuer}').";
        }

        if (ClientId is not null && (ClientId.Length is 0 or > 200 || ClientId.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))))
        {
            yield return $"{label}: the client ID must be one word of at most 200 characters.";
        }

        if (DiscoveryUrl is not null && !IsAllowedAddress(DiscoveryUrl))
        {
            yield return $"{label}: the discovery address must be an https:// URL (was '{DiscoveryUrl}').";
        }
    }
}
