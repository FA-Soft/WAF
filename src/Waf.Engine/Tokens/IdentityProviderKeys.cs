using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.Engine.Tokens;

/// <summary>The signing keys of one identity provider, as last read from its discovery document and key set.</summary>
/// <param name="DiscoveryAddress">Where they were read from: keys of another address are not used for a provider.</param>
/// <param name="Issuer">The issuer the discovery document names.</param>
/// <param name="Keys">The public keys for signatures (RSA and EC only).</param>
/// <param name="FetchedAt">When they were read.</param>
/// <param name="AuthorizationEndpoint">Where visitors sign in (step 80.2); null when the document names none (https only).</param>
/// <param name="TokenEndpoint">Where the gateway redeems a sign-in code; null when the document names none.</param>
/// <param name="EndSessionEndpoint">Where visitors sign out at the provider; null when it has none.</param>
public sealed record ProviderKeys(
    string DiscoveryAddress, string Issuer, IReadOnlyList<SecurityKey> Keys, DateTimeOffset FetchedAt,
    string? AuthorizationEndpoint = null, string? TokenEndpoint = null, string? EndSessionEndpoint = null)
{
    /// <summary>True when one of the keys has <paramref name="keyId"/>.</summary>
    public bool HasKey(string keyId) => Keys.Any(k => string.Equals(k.KeyId, keyId, StringComparison.Ordinal));
}

/// <summary>
/// The signing keys of the identity providers (step 80), in memory, for the token checks of routes. Filled in the
/// background (from <c>config.db</c> at start, then from the providers); never fetched on the request path. A token with
/// a key id that is not known asks for a refresh (<see cref="RequestRefresh"/>), at most once a minute per provider, so
/// a key rotation is picked up without a restart and a flood of made-up key ids cannot make the gateway hammer the provider.
/// </summary>
public sealed class IdentityProviderKeys(TimeProvider time)
{
    /// <summary>The shortest time between two refreshes asked for by tokens.</summary>
    public static readonly TimeSpan MinRefreshInterval = TimeSpan.FromMinutes(1);

    /// <summary>At most this many keys are used of one provider.</summary>
    public const int MaxKeys = 50;

    private readonly ConcurrentDictionary<string, ProviderKeys> _keys = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTimeOffset> _requested = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();

    /// <summary>Raised with the provider's name when a token asks for its keys to be read again.</summary>
    public event Action<string>? RefreshRequested;

    /// <summary>The keys of <paramref name="provider"/>; null when they were never read.</summary>
    public ProviderKeys? Find(string provider) => _keys.TryGetValue(provider, out var keys) ? keys : null;

    public void Set(string provider, ProviderKeys keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys[provider] = keys;
    }

    /// <summary>Forgets the providers that are not in <paramref name="providers"/>.</summary>
    public void Retain(IReadOnlySet<string> providers)
    {
        ArgumentNullException.ThrowIfNull(providers);
        foreach (var name in _keys.Keys.Where(n => !providers.Contains(n)))
        {
            _keys.TryRemove(name, out _);
        }
    }

    /// <summary>
    /// Asks for the keys of <paramref name="provider"/> to be read again, unless that was asked less than
    /// <see cref="MinRefreshInterval"/> ago. Returns true when it was asked.
    /// </summary>
    public bool RequestRefresh(string provider)
    {
        var now = time.GetUtcNow();
        lock (_lock)
        {
            if (_requested.TryGetValue(provider, out var last) && now - last < MinRefreshInterval)
            {
                return false;
            }

            _requested[provider] = now;
        }

        RefreshRequested?.Invoke(provider);
        return true;
    }

    /// <summary>
    /// The signing keys of a JSON Web Key Set: RSA and EC keys that are not for encryption only. Symmetric (<c>oct</c>)
    /// keys are never used: a provider's keys are public, and a "secret" key anyone can read would let anyone sign
    /// (the algorithm confusion attack).
    /// </summary>
    /// <exception cref="InvalidDataException">The set is not valid JSON, or has no usable key.</exception>
    public static IReadOnlyList<SecurityKey> ParseKeys(string json)
    {
        ArgumentNullException.ThrowIfNull(json);

        JsonWebKeySet set;
        try
        {
            set = new JsonWebKeySet(json);
        }
        catch (Exception ex) when (ex is ArgumentException or JsonException or InvalidOperationException)
        {
            throw new InvalidDataException("The key set is not a valid JSON Web Key Set.", ex);
        }

        var keys = new List<SecurityKey>();
        foreach (var key in set.Keys)
        {
            if (key.Kty is not (JsonWebAlgorithmsKeyTypes.RSA or JsonWebAlgorithmsKeyTypes.EllipticCurve)
                || key.Use is { Length: > 0 } use && use != JsonWebKeyUseNames.Sig)
            {
                continue;
            }

            keys.Add(key);
            if (keys.Count == MaxKeys)
            {
                break;
            }
        }

        return keys.Count == 0 ? throw new InvalidDataException("The key set has no RSA or EC key for signatures.") : keys;
    }
}
