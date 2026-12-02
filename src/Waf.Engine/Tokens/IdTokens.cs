using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.Engine.Tokens;

/// <summary>Who an identity provider signed in (step 80.2), from a checked ID token.</summary>
/// <param name="Subject">The user's id at the provider (<c>sub</c>).</param>
/// <param name="Name">The display name (<c>name</c>), when the token has one.</param>
/// <param name="Email">The e-mail address (<c>email</c>, else <c>preferred_username</c> or <c>upn</c>), when it has one.</param>
/// <param name="Groups">The <c>groups</c> claim.</param>
/// <param name="Roles">The <c>roles</c> claim.</param>
public sealed record SignedInUser(string Subject, string? Name, string? Email, IReadOnlyList<string> Groups, IReadOnlyList<string> Roles)
{
    /// <summary>How the user is shown: the name, the e-mail address, or the subject.</summary>
    public string Display => Name is { Length: > 0 } name ? (Email is { Length: > 0 } email ? $"{name} <{email}>" : name) : Email ?? Subject;
}

/// <summary>
/// Checks the ID token a provider returns at the end of a sign-in (step 80.2): signed by the provider (RS, PS or ES
/// only, never <c>none</c> or HMAC), issued by it, for the gateway's client ID, not expired, and with the nonce of this
/// sign-in, so a token of another sign-in or another application never opens a session.
/// </summary>
public static class IdTokens
{
    /// <summary>The clock skew allowed on the token's times.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(2);

    /// <summary>The checked user, or why the token is not accepted (for the log; never with the token).</summary>
    public static async Task<(SignedInUser? User, string? Problem)> ValidateAsync(
        string idToken, ProviderKeys keys, string clientId, string nonce, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(nonce);

        JsonWebToken jwt;
        try
        {
            if (string.IsNullOrEmpty(idToken) || idToken.Length > RouteTokenPolicy.MaxTokenLength || idToken.Count(c => c == '.') != 2)
            {
                return (null, "The ID token is not a signed JWT.");
            }

            jwt = RouteTokenPolicy.Handler.ReadJsonWebToken(idToken);
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenMalformedException or FormatException or System.Text.Json.JsonException)
        {
            return (null, "The ID token is not a signed JWT.");
        }

        if (!RouteTokenPolicy.Algorithms.Contains(jwt.Alg, StringComparer.Ordinal))
        {
            return (null, $"The ID token is signed with '{RouteTokenPolicy.Printable(jwt.Alg)}', which is never accepted.");
        }

        if (!string.IsNullOrEmpty(jwt.Kid) && !keys.HasKey(jwt.Kid))
        {
            return (null, $"The ID token is signed with key '{RouteTokenPolicy.Printable(jwt.Kid)}', which the provider does not publish (yet).");
        }

        var result = await RouteTokenPolicy.Handler.ValidateTokenAsync(jwt, new TokenValidationParameters
        {
            ValidIssuer = keys.Issuer,
            ValidAudience = clientId,
            IssuerSigningKeys = keys.Keys,
            ValidAlgorithms = RouteTokenPolicy.Algorithms,
            ValidateLifetime = false, // below, with the gateway's clock
            RequireExpirationTime = false,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = false,
            TryAllIssuerSigningKeys = true,
        }).ConfigureAwait(false);
        if (!result.IsValid)
        {
            return (null, result.Exception switch
            {
                SecurityTokenInvalidAudienceException => "The ID token is for another application (audience).",
                SecurityTokenInvalidIssuerException => "The ID token is from another issuer.",
                SecurityTokenInvalidSignatureException or SecurityTokenSignatureKeyNotFoundException => "The ID token's signature is not valid.",
                _ => "The ID token is not valid.",
            });
        }

        if (jwt.ValidTo == DateTime.MinValue || jwt.ValidTo + ClockSkew < now.UtcDateTime)
        {
            return (null, "The ID token has expired.");
        }

        if (jwt.ValidFrom != DateTime.MinValue && jwt.ValidFrom - ClockSkew > now.UtcDateTime)
        {
            return (null, "The ID token is not valid yet.");
        }

        var tokenNonce = RouteTokenPolicy.Values(jwt, "nonce").FirstOrDefault() ?? string.Empty;
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(tokenNonce), Encoding.UTF8.GetBytes(nonce)))
        {
            return (null, "The ID token is not of this sign-in (nonce).");
        }

        if (RouteTokenPolicy.Values(jwt, "sub").FirstOrDefault() is not { } subject)
        {
            return (null, "The ID token names no user (sub).");
        }

        string? First(params string[] claims) =>
            claims.Select(c => RouteTokenPolicy.Values(jwt, c).FirstOrDefault()).FirstOrDefault(v => v is not null) is { } value ? RouteTokenPolicy.Printable(value) : null;

        return (new SignedInUser(
            RouteTokenPolicy.Printable(subject), First("name"), First("email", "preferred_username", "upn"),
            [.. RouteTokenPolicy.Values(jwt, "groups")], [.. RouteTokenPolicy.Values(jwt, "roles")]), null);
    }
}
