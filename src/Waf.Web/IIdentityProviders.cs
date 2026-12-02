using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>The state of one identity provider's keys (step 80).</summary>
/// <param name="Name">The provider's name.</param>
/// <param name="Keys">Signing keys in use (0 while they were never read).</param>
/// <param name="FetchedAt">When the keys in use were read.</param>
/// <param name="AttemptedAt">When they were last tried.</param>
/// <param name="LastError">Why the last attempt failed; null when it worked. The last good keys stay in use.</param>
/// <param name="Stale">Never read, or not read for more than a day: shown as a warning.</param>
public sealed record IdentityProviderStatus(string Name, int Keys, DateTimeOffset? FetchedAt, DateTimeOffset? AttemptedAt, string? LastError, bool Stale);

/// <summary>What a test of an identity provider found.</summary>
/// <param name="Error">Why it failed, in plain words; null when it worked.</param>
/// <param name="Issuer">The issuer the discovery document names.</param>
/// <param name="KeysAddress">Where the signing keys are (<c>jwks_uri</c>).</param>
/// <param name="Keys">The signing keys: key id and type, e.g. "abc123 (RSA)".</param>
/// <param name="SignInAddress">The provider's sign-in address (<c>authorization_endpoint</c>), for the sign-in of websites.</param>
/// <param name="SignOutAddress">Where visitors sign out at the provider (<c>end_session_endpoint</c>); null when it has none.</param>
public sealed record IdentityProviderTest(string? Error, string? Issuer, string? KeysAddress, IReadOnlyList<string> Keys, string? SignInAddress, string? SignOutAddress = null)
{
    public bool Succeeded => Error is null;

    public static IdentityProviderTest Failed(string error) => new(error, null, null, [], null);
}

/// <summary>The identity providers' discovery documents and keys (step 80), read in the background.</summary>
public interface IIdentityProviders
{
    /// <summary>Every provider of the running configuration, by name.</summary>
    IReadOnlyList<IdentityProviderStatus> Status { get; }

    /// <summary>Reads the discovery document and keys of <paramref name="provider"/> (saved or not) without using them.</summary>
    Task<IdentityProviderTest> TestAsync(IdentityProvider provider, CancellationToken cancellationToken);

    /// <summary>Reads a saved provider's keys now; null when it worked, otherwise why not (the last good keys stay).</summary>
    Task<string?> RefreshAsync(string name, AuditActor actor, CancellationToken cancellationToken);
}
