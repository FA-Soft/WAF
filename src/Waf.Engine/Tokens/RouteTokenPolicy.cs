using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace FASoft.Waf.Engine.Tokens;

/// <summary>The outcome of a route's token check.</summary>
public enum TokenOutcome
{
    /// <summary>The path needs no token.</summary>
    Open,

    /// <summary>A valid token with everything the route requires.</summary>
    Valid,

    /// <summary>No token (401).</summary>
    Missing,

    /// <summary>A token that is not valid: signature, issuer, audience, lifetime or format (401).</summary>
    Invalid,

    /// <summary>A valid token without a required scope, role or claim (403).</summary>
    Forbidden,

    /// <summary>The provider's keys were never read, so no token can be checked (503).</summary>
    Unavailable,
}

/// <summary>The result of a route's token check.</summary>
/// <param name="Outcome">What it came to.</param>
/// <param name="Reason">A short reason for the request log and the traffic counts, e.g. <c>expired</c>; empty when valid.</param>
/// <param name="Detail">The reason in a sentence, with the token's subject when its signature was valid; never the token.</param>
/// <param name="Subject">The subject (<c>sub</c>, else <c>oid</c>) of a token with a valid signature.</param>
/// <param name="Headers">The claims to pass to the backend, as header name and value (a valid token only).</param>
public sealed record TokenCheck(TokenOutcome Outcome, string Reason, string Detail, string? Subject, IReadOnlyList<KeyValuePair<string, string>> Headers)
{
    public static TokenCheck Open { get; } = new(TokenOutcome.Open, string.Empty, string.Empty, null, []);

    /// <summary>True when the request may go on.</summary>
    public bool Passes => Outcome is TokenOutcome.Open or TokenOutcome.Valid;

    /// <summary>The status a refused request gets.</summary>
    public int StatusCode => Outcome switch
    {
        TokenOutcome.Missing or TokenOutcome.Invalid => 401,
        TokenOutcome.Forbidden => 403,
        TokenOutcome.Unavailable => 503,
        _ => 200,
    };

    /// <summary>The <c>WWW-Authenticate</c> header of a refused request (RFC 6750): no details for the client.</summary>
    public string? Challenge => Outcome switch
    {
        TokenOutcome.Missing => "Bearer",
        TokenOutcome.Invalid => "Bearer error=\"invalid_token\"",
        TokenOutcome.Forbidden => "Bearer error=\"insufficient_scope\"",
        _ => null,
    };
}

/// <summary>
/// A route's token requirement (step 80), compiled when the engine is built: which provider, audiences, scopes, roles
/// and claims, where the token is, which paths are open, and which claims go to the backend.
/// </summary>
/// <remarks>
/// Only asymmetric signatures (RS, PS and ES with 256, 384 or 512 bits) with the provider's published keys are accepted:
/// <c>none</c> and HMAC tokens are refused before anything else, so a token "signed" with the provider's public key as
/// an HMAC secret (algorithm confusion) never gets in. Lifetime is checked with the gateway's clock and the route's skew.
/// </remarks>
public sealed class RouteTokenPolicy
{
    /// <summary>The longest token read; a longer one is refused as malformed.</summary>
    public const int MaxTokenLength = 16 * 1024;

    /// <summary>The longest claim value passed to the backend.</summary>
    public const int MaxHeaderValueLength = 1000;

    /// <summary>The signature algorithms accepted.</summary>
    public static IReadOnlyList<string> Algorithms { get; } =
    [
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
        SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512,
    ];

    internal static readonly JsonWebTokenHandler Handler = new() { MapInboundClaims = false };

    private readonly string _issuer;
    private readonly string _discoveryAddress;
    private readonly string[] _audiences;
    private readonly string[] _scopes;
    private readonly string[] _roles;
    private readonly (string Claim, HashSet<string> Values)[] _claims;
    private readonly string[] _openPaths;
    private readonly (string Claim, string Header)[] _claimHeaders;
    private readonly TimeSpan _skew;

    public RouteTokenPolicy(string routeName, RouteTokenOptions options, IdentityProvider provider)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(provider);

        RouteName = routeName;
        Provider = provider.Name;
        Mode = options.Mode;
        Source = options.Source;
        SourceName = options.SourceName;
        RemoveToken = options.RemoveToken;
        _issuer = provider.Issuer;
        _discoveryAddress = provider.DiscoveryAddress;
        _audiences = [.. options.Audiences];
        _scopes = [.. options.Scopes];
        _roles = [.. options.Roles];
        _claims = [.. options.Claims.Select(c => (c.Claim, new HashSet<string>(c.Values, StringComparer.Ordinal)))];
        _openPaths = [.. options.OpenPaths.Select(p => p.TrimEnd('/'))];
        _claimHeaders = [.. options.ClaimHeaders.Select(h => (h.Claim, h.Header))];
        _skew = TimeSpan.FromSeconds(options.ClockSkewSeconds);
        ClaimHeaderNames = [.. _claimHeaders.Select(h => h.Header)];
    }

    public string RouteName { get; }

    public string Provider { get; }

    public RouteTokenMode Mode { get; }

    public TokenSource Source { get; }

    public string? SourceName { get; }

    /// <summary>Remove the token before forwarding.</summary>
    public bool RemoveToken { get; }

    /// <summary>The headers that carry claims: always removed from what the client sent.</summary>
    public IReadOnlyList<string> ClaimHeaderNames { get; }

    /// <summary>True when <paramref name="path"/> needs no token: an open path, or the gateway's own pages.</summary>
    public bool IsOpen(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (CompiledRuleSet.IsGatewayPage(path))
        {
            return true;
        }

        foreach (var open in _openPaths)
        {
            if (open.Length == 0 || path.StartsWith(open, StringComparison.OrdinalIgnoreCase) && (path.Length == open.Length || path[open.Length] == '/'))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The token the request carries; null when it has none.</summary>
    public string? FindToken(IWafRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        switch (Source)
        {
            case TokenSource.Header:
                return request.GetHeader(SourceName!) is { Length: > 0 } value ? value.Trim() : null;
            case TokenSource.Cookie:
                return CookieValue(request.GetHeader("Cookie"), SourceName!);
            default:
                var authorization = request.GetHeader("Authorization");
                if (authorization is null || !authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                var token = authorization[7..].Trim();
                return token.Length == 0 ? null : token;
        }
    }

    private static string? CookieValue(string? header, string name)
    {
        if (header is null)
        {
            return null;
        }

        foreach (var part in header.Split(';'))
        {
            var pair = part.AsSpan().Trim();
            var equals = pair.IndexOf('=');
            if (equals > 0 && pair[..equals].Trim().Equals(name, StringComparison.Ordinal))
            {
                var value = pair[(equals + 1)..].Trim().Trim('"');
                return value.Length == 0 ? null : value.ToString();
            }
        }

        return null;
    }

    /// <summary>Checks the request's token (or finds its path open).</summary>
    public Task<TokenCheck> CheckAsync(IWafRequest request, IdentityProviderKeys keys, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(request);
        return IsOpen(request.Path) ? Task.FromResult(TokenCheck.Open) : CheckTokenAsync(FindToken(request), keys, now);
    }

    /// <summary>Checks <paramref name="token"/> against this route's requirements.</summary>
    public async Task<TokenCheck> CheckTokenAsync(string? token, IdentityProviderKeys keys, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(keys);

        if (string.IsNullOrEmpty(token))
        {
            return Refused(TokenOutcome.Missing, "no token", "No token.");
        }

        if (keys.Find(Provider) is not { } providerKeys || providerKeys.DiscoveryAddress != _discoveryAddress)
        {
            keys.RequestRefresh(Provider);
            return Refused(TokenOutcome.Unavailable, "keys not loaded", $"The signing keys of identity provider '{Provider}' have not been read yet.");
        }

        // Read the header before anything else: the length, the format (a signed JWT, not an encrypted one) and the
        // algorithm, so 'none' and HMAC never reach the signature check.
        JsonWebToken jwt;
        try
        {
            if (token.Length > MaxTokenLength || token.Count(c => c == '.') != 2)
            {
                return Refused(TokenOutcome.Invalid, "malformed", "The token is not a signed JWT.");
            }

            jwt = Handler.ReadJsonWebToken(token);
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenMalformedException or FormatException or System.Text.Json.JsonException)
        {
            return Refused(TokenOutcome.Invalid, "malformed", "The token is not a signed JWT.");
        }

        if (!Algorithms.Contains(jwt.Alg, StringComparer.Ordinal))
        {
            return Refused(TokenOutcome.Invalid, "algorithm refused", $"The token is signed with '{Printable(jwt.Alg)}', which is never accepted (only RS, PS and ES signatures).");
        }

        if (!string.IsNullOrEmpty(jwt.Kid) && !providerKeys.HasKey(jwt.Kid))
        {
            var asked = keys.RequestRefresh(Provider);
            return Refused(TokenOutcome.Invalid, "unknown key", $"The token is signed with key '{Printable(jwt.Kid)}', which identity provider '{Provider}' does not publish"
                + (asked ? " (its keys are read again)." : "."));
        }

        var parameters = new TokenValidationParameters
        {
            ValidIssuer = _issuer,
            ValidAudiences = _audiences,
            IssuerSigningKeys = providerKeys.Keys,
            ValidAlgorithms = Algorithms,
            ValidateLifetime = false, // below, with the gateway's clock
            RequireExpirationTime = false,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = false,
            TryAllIssuerSigningKeys = true,
            SaveSigninToken = false,
        };

        var result = await Handler.ValidateTokenAsync(jwt, parameters).ConfigureAwait(false);
        if (!result.IsValid)
        {
            var (reason, detail) = result.Exception switch
            {
                SecurityTokenInvalidAudienceException => ("wrong audience", $"The token is for another audience ({Printable(string.Join(", ", jwt.Audiences))})."),
                SecurityTokenInvalidIssuerException => ("wrong issuer", $"The token is from another issuer ({Printable(jwt.Issuer)})."),
                SecurityTokenSignatureKeyNotFoundException => ("unknown key", "No key of the provider fits the token's signature."),
                SecurityTokenInvalidSignatureException => ("bad signature", "The token's signature is not valid."),
                SecurityTokenInvalidAlgorithmException => ("algorithm refused", "The token's signature algorithm is not accepted."),
                _ => ("invalid", "The token is not valid."),
            };
            return Refused(TokenOutcome.Invalid, reason, detail);
        }

        // From here the signature is valid: the subject can be named.
        var subject = Value(jwt, "sub") ?? Value(jwt, "oid");
        var who = subject is null ? string.Empty : $" Subject: {Printable(subject)}.";
        if (jwt.ValidTo == DateTime.MinValue)
        {
            return Refused(TokenOutcome.Invalid, "no expiry", "The token has no expiry time." + who, subject);
        }

        if (jwt.ValidTo + _skew < now.UtcDateTime)
        {
            return Refused(TokenOutcome.Invalid, "expired", $"The token expired at {jwt.ValidTo:u}.{who}", subject);
        }

        if (jwt.ValidFrom != DateTime.MinValue && jwt.ValidFrom - _skew > now.UtcDateTime)
        {
            return Refused(TokenOutcome.Invalid, "not yet valid", $"The token is only valid from {jwt.ValidFrom:u}.{who}", subject);
        }

        var scopes = Values(jwt, "scp").Concat(Values(jwt, "scope")).SelectMany(v => v.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToHashSet(StringComparer.Ordinal);
        if (_scopes.FirstOrDefault(s => !scopes.Contains(s)) is { } scope)
        {
            return Refused(TokenOutcome.Forbidden, "missing scope", $"The token does not have the scope '{scope}'.{who}", subject);
        }

        var roles = Values(jwt, "roles").ToHashSet(StringComparer.Ordinal);
        if (_roles.FirstOrDefault(r => !roles.Contains(r)) is { } role)
        {
            return Refused(TokenOutcome.Forbidden, "missing role", $"The token does not have the role '{role}'.{who}", subject);
        }

        foreach (var (claim, accepted) in _claims)
        {
            if (!Values(jwt, claim).Any(accepted.Contains))
            {
                return Refused(TokenOutcome.Forbidden, "missing claim", $"The token's claim '{claim}' does not have one of the required values.{who}", subject);
            }
        }

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var (claim, header) in _claimHeaders)
        {
            var values = Values(jwt, claim).ToList();
            if (values.Count > 0)
            {
                headers.Add(new(header, HeaderValue(string.Join(",", values))));
            }
        }

        return new TokenCheck(TokenOutcome.Valid, string.Empty, $"Valid token.{who}", subject, headers);
    }

    /// <summary>The claims shown when an admin tests a token.</summary>
    private static readonly string[] DescribedClaims = ["iss", "aud", "sub", "oid", "tid", "azp", "appid", "scp", "scope", "roles", "exp", "nbf"];

    /// <summary>
    /// What a token says about itself, read without checking it (for an admin testing a token): its algorithm and key
    /// id, and the claims that decide whether it passes. Empty when it cannot be read.
    /// </summary>
    public static IReadOnlyList<KeyValuePair<string, string>> DescribeUnverified(string? token)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > MaxTokenLength)
        {
            return [];
        }

        try
        {
            var jwt = Handler.ReadJsonWebToken(token.Trim());
            var described = new List<KeyValuePair<string, string>> { new("alg", Printable(jwt.Alg)), new("kid", Printable(jwt.Kid)) };
            foreach (var claim in DescribedClaims)
            {
                var values = Values(jwt, claim).ToList();
                if (values.Count > 0)
                {
                    var text = claim is "exp" or "nbf" && long.TryParse(values[0], System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var seconds)
                        ? DateTimeOffset.FromUnixTimeSeconds(seconds).ToString("u", System.Globalization.CultureInfo.InvariantCulture)
                        : string.Join(", ", values);
                    described.Add(new(claim, Printable(text)));
                }
            }

            return described;
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenMalformedException or FormatException or System.Text.Json.JsonException)
        {
            return [];
        }
    }

    private static TokenCheck Refused(TokenOutcome outcome, string reason, string detail, string? subject = null) =>
        new(outcome, reason, detail, subject, []);

    internal static IEnumerable<string> Values(JsonWebToken jwt, string claim) =>
        jwt.Claims.Where(c => c.Type == claim).Select(c => c.Value).Where(v => !string.IsNullOrEmpty(v));

    private static string? Value(JsonWebToken jwt, string claim) => Values(jwt, claim).FirstOrDefault();

    /// <summary>A value from a token, safe for a log line: printable, at most 100 characters.</summary>
    internal static string Printable(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var clean = new string([.. value.Where(c => !char.IsControl(c)).Take(100)]);
        return value.Length > 100 ? clean + "…" : clean;
    }

    /// <summary>
    /// A claim as a header value: control characters removed, at most <see cref="MaxHeaderValueLength"/> characters,
    /// and characters outside ASCII percent-encoded as UTF-8 (a header carries ASCII only).
    /// </summary>
    public static string HeaderValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length);
        Span<byte> utf8 = stackalloc byte[4];
        foreach (var rune in value.EnumerateRunes())
        {
            if (Rune.IsControl(rune))
            {
                continue;
            }

            if (rune.IsAscii && rune.Value != '%')
            {
                builder.Append((char)rune.Value);
            }
            else
            {
                var length = rune.EncodeToUtf8(utf8);
                foreach (var b in utf8[..length])
                {
                    builder.Append('%').Append(b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
                }
            }

            if (builder.Length >= MaxHeaderValueLength)
            {
                break;
            }
        }

        return builder.Length > MaxHeaderValueLength ? builder.ToString(0, MaxHeaderValueLength) : builder.ToString();
    }
}
