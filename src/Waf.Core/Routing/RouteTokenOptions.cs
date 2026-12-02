namespace FASoft.Waf.Core.Routing;

/// <summary>What the gateway does with a route's token requirement (step 80).</summary>
public enum RouteTokenMode
{
    /// <summary>Not checked (the settings are kept).</summary>
    Off,

    /// <summary>Checked; a request without a valid token is forwarded and logged as "would be refused".</summary>
    LogOnly,

    /// <summary>Checked; a request without a valid token is refused (401, or 403 without the required scope).</summary>
    Enforce,
}

/// <summary>Where the request carries its token.</summary>
public enum TokenSource
{
    /// <summary><c>Authorization: Bearer …</c> (the standard).</summary>
    AuthorizationHeader,

    /// <summary>Another header, holding the token itself (<see cref="RouteTokenOptions.SourceName"/>).</summary>
    Header,

    /// <summary>A cookie (<see cref="RouteTokenOptions.SourceName"/>).</summary>
    Cookie,
}

/// <summary>A claim the token must have, with one of the given values (e.g. <c>tid</c> = the company's tenant).</summary>
public sealed class TokenClaimRequirement
{
    public string Claim { get; set; } = string.Empty;

    /// <summary>The accepted values; the claim must have at least one of them.</summary>
    public IList<string> Values { get; } = [];
}

/// <summary>A claim of the validated token passed to the backend as a header, e.g. <c>oid</c> as <c>X-User-Id</c>.</summary>
public sealed class TokenClaimHeader
{
    public string Claim { get; set; } = string.Empty;

    public string Header { get; set; } = string.Empty;
}

/// <summary>
/// A route that requires a valid bearer token from an identity provider (step 80) before a request is forwarded: its
/// signature with the provider's keys, issuer, audience, lifetime, and the required scopes, roles and claims.
/// </summary>
public sealed class RouteTokenOptions
{
    public const int MaxItems = 20;

    public const int MaxValueLength = 200;

    public const int DefaultClockSkewSeconds = 120;

    public const int MaxClockSkewSeconds = 600;

    /// <summary>The name of the identity provider (<see cref="Configuration.GatewayConfiguration.IdentityProviders"/>).</summary>
    public string Provider { get; set; } = string.Empty;

    public RouteTokenMode Mode { get; set; } = RouteTokenMode.Enforce;

    /// <summary>The accepted audiences (<c>aud</c>), e.g. <c>api://shop</c>; at least one. The token needs one of them.</summary>
    public IList<string> Audiences { get; } = [];

    /// <summary>Scopes the token must have, every one (<c>scp</c> or <c>scope</c>, space separated), e.g. <c>orders.read</c>.</summary>
    public IList<string> Scopes { get; } = [];

    /// <summary>Roles the token must have, every one (<c>roles</c>).</summary>
    public IList<string> Roles { get; } = [];

    /// <summary>Other claims the token must have, each with one of its values.</summary>
    public IList<TokenClaimRequirement> Claims { get; } = [];

    /// <summary>How far the clocks of the provider and the gateway may differ, in seconds (0 to 600, default 120).</summary>
    public int ClockSkewSeconds { get; set; } = DefaultClockSkewSeconds;

    public TokenSource Source { get; set; } = TokenSource.AuthorizationHeader;

    /// <summary>The header or cookie with the token, for <see cref="TokenSource.Header"/> and <see cref="TokenSource.Cookie"/>.</summary>
    public string? SourceName { get; set; }

    /// <summary>Paths that need no token (a path and everything below it), e.g. <c>/health</c>, <c>/docs</c>.</summary>
    public IList<string> OpenPaths { get; } = [];

    /// <summary>
    /// Claims passed to the backend as headers. The same headers sent by the client are always removed first, so they
    /// cannot be forged.
    /// </summary>
    public IList<TokenClaimHeader> ClaimHeaders { get; } = [];

    /// <summary>Remove the token before forwarding, so the backend never sees it.</summary>
    public bool RemoveToken { get; set; }

    /// <summary>Headers that cannot carry a claim: the proxy and the protocol need them.</summary>
    private static readonly HashSet<string> ReservedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Authorization", "Cookie", "Connection", "Content-Length", "Content-Type", "Content-Encoding", "Transfer-Encoding",
        "Upgrade", "Keep-Alive", "Proxy-Authorization", "TE", "Trailer", "Forwarded", "X-Forwarded-For", "X-Forwarded-Proto",
        "X-Forwarded-Host", "X-Real-IP",
    };

    /// <summary>True for a header name (RFC 9110 token characters).</summary>
    public static bool IsHeaderName(string? name) =>
        name is { Length: > 0 and <= 100 } && name.All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c, StringComparison.Ordinal));

    /// <summary>The problems of these options; <paramref name="providers"/> are the names of the identity providers.</summary>
    public IEnumerable<string> Validate(string label, IReadOnlySet<string> providers)
    {
        ArgumentNullException.ThrowIfNull(providers);

        if (string.IsNullOrWhiteSpace(Provider))
        {
            yield return $"{label}: the token needs an identity provider.";
        }
        else if (!providers.Contains(Provider))
        {
            yield return $"{label}: there is no identity provider '{Provider}' (add it on the Identity providers page first).";
        }

        if (!Enum.IsDefined(Mode) || !Enum.IsDefined(Source))
        {
            yield return $"{label}: the token has an unknown mode or source.";
        }

        if (Audiences.Count == 0)
        {
            yield return $"{label}: the token needs at least one audience (the API's application ID URI or client ID, e.g. api://shop): without one, a token for any application of the provider would be accepted.";
        }

        foreach (var (name, values) in new[] { ("audience", Audiences), ("scope", Scopes), ("role", Roles) })
        {
            if (values.Count > MaxItems)
            {
                yield return $"{label}: at most {MaxItems} of each {name}.";
            }

            foreach (var value in values)
            {
                if (string.IsNullOrWhiteSpace(value) || value.Length > MaxValueLength || value.Any(char.IsWhiteSpace) || value.Any(char.IsControl))
                {
                    yield return $"{label}: '{value}' is not a valid {name} (one word, at most {MaxValueLength} characters).";
                }
            }
        }

        if (Claims.Count > MaxItems || ClaimHeaders.Count > MaxItems || OpenPaths.Count > MaxItems)
        {
            yield return $"{label}: at most {MaxItems} required claims, claim headers and open paths.";
        }

        foreach (var claim in Claims)
        {
            if (!IsClaimName(claim.Claim))
            {
                yield return $"{label}: '{claim.Claim}' is not a valid claim name.";
            }

            if (claim.Values.Count == 0 || claim.Values.Any(v => string.IsNullOrEmpty(v) || v.Length > MaxValueLength || v.Any(char.IsControl)))
            {
                yield return $"{label}: the required claim '{claim.Claim}' needs one or more values of at most {MaxValueLength} characters.";
            }
        }

        if (ClockSkewSeconds is < 0 or > MaxClockSkewSeconds)
        {
            yield return $"{label}: the clock skew must be between 0 and {MaxClockSkewSeconds} seconds.";
        }

        if (Source != TokenSource.AuthorizationHeader && !IsHeaderName(SourceName))
        {
            yield return $"{label}: name the {(Source == TokenSource.Cookie ? "cookie" : "header")} that holds the token.";
        }

        foreach (var path in OpenPaths)
        {
            if (string.IsNullOrWhiteSpace(path) || !path.StartsWith('/') || path.Any(char.IsWhiteSpace) || path.Contains('?', StringComparison.Ordinal))
            {
                yield return $"{label}: '{path}' is not a path without token: it must start with '/'.";
            }
        }

        var headers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in ClaimHeaders)
        {
            if (!IsClaimName(header.Claim))
            {
                yield return $"{label}: '{header.Claim}' is not a valid claim name.";
            }

            if (!IsHeaderName(header.Header) || ReservedHeaders.Contains(header.Header) || header.Header.StartsWith(':'))
            {
                yield return $"{label}: '{header.Header}' cannot carry a claim to the backend (choose a header such as X-User-Id).";
            }
            else if (!headers.Add(header.Header))
            {
                yield return $"{label}: the header '{header.Header}' carries more than one claim.";
            }
            else if (Source == TokenSource.Header && string.Equals(header.Header, SourceName, StringComparison.OrdinalIgnoreCase))
            {
                yield return $"{label}: the header '{header.Header}' holds the token and cannot carry a claim.";
            }
        }
    }

    private static bool IsClaimName(string? name) =>
        name is { Length: > 0 and <= 100 } && !name.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));
}
