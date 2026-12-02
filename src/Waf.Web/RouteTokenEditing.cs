using FASoft.Waf.Core.Routing;

namespace FASoft.Waf.Web;

/// <summary>
/// The text fields of a route's token form (step 80): lists one per line, required claims as <c>claim = value, value</c>
/// and claim headers as <c>Header = claim</c>.
/// </summary>
public static class RouteTokenEditing
{
    /// <summary>The lines of <paramref name="text"/>, trimmed, without empty ones.</summary>
    public static IReadOnlyList<string> Lines(string? text) =>
        (text ?? string.Empty).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>A list as text, one per line.</summary>
    public static string Text(IEnumerable<string> values) => string.Join("\n", values);

    /// <summary>The required claims as text: <c>tid = 72f9…, 1a2b…</c>.</summary>
    public static string ClaimsText(IEnumerable<TokenClaimRequirement> claims) =>
        string.Join("\n", claims.Select(c => $"{c.Claim} = {string.Join(", ", c.Values)}"));

    /// <summary>The claim headers as text: <c>X-User-Id = oid</c>.</summary>
    public static string HeadersText(IEnumerable<TokenClaimHeader> headers) =>
        string.Join("\n", headers.Select(h => $"{h.Header} = {h.Claim}"));

    /// <summary>Reads the required claims; a line that is not <c>claim = value</c> is reported in <paramref name="errors"/>.</summary>
    public static IReadOnlyList<TokenClaimRequirement> ParseClaims(string? text, List<string> errors)
    {
        ArgumentNullException.ThrowIfNull(errors);
        var claims = new List<TokenClaimRequirement>();
        foreach (var line in Lines(text))
        {
            if (Split(line) is not { } pair || pair.Right.Length == 0)
            {
                errors.Add(FASoft.Waf.Web.Text.F("'{0}' is not a required claim: write it as claim = value, for example tid = 72f988bf-86f1-41af-91ab-2d7cd011db47.", line));
                continue;
            }

            var requirement = new TokenClaimRequirement { Claim = pair.Left };
            foreach (var value in pair.Right.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                requirement.Values.Add(value);
            }

            claims.Add(requirement);
        }

        return claims;
    }

    /// <summary>Reads the claim headers; a line that is not <c>Header = claim</c> is reported in <paramref name="errors"/>.</summary>
    public static IReadOnlyList<TokenClaimHeader> ParseHeaders(string? text, List<string> errors)
    {
        ArgumentNullException.ThrowIfNull(errors);
        var headers = new List<TokenClaimHeader>();
        foreach (var line in Lines(text))
        {
            if (Split(line) is not { } pair || pair.Right.Length == 0 || pair.Right.Contains(' ', StringComparison.Ordinal))
            {
                errors.Add(FASoft.Waf.Web.Text.F("'{0}' is not a claim header: write it as Header = claim, for example X-User-Id = oid.", line));
                continue;
            }

            headers.Add(new TokenClaimHeader { Header = pair.Left, Claim = pair.Right });
        }

        return headers;
    }

    private static (string Left, string Right)? Split(string line)
    {
        var equals = line.IndexOf('=', StringComparison.Ordinal);
        return equals <= 0 ? null : (line[..equals].Trim(), line[(equals + 1)..].Trim());
    }

    /// <summary>A short description of a route's token requirement, for the route editor and lists.</summary>
    public static string Summary(RouteTokenOptions token)
    {
        ArgumentNullException.ThrowIfNull(token);
        var mode = token.Mode switch
        {
            RouteTokenMode.Off => FASoft.Waf.Web.Text.T("off"),
            RouteTokenMode.LogOnly => FASoft.Waf.Web.Text.T("Log only"),
            _ => FASoft.Waf.Web.Text.T("Enforce"),
        };
        var scopes = token.Scopes.Count == 0 ? string.Empty : " · " + FASoft.Waf.Web.Text.T("scopes {0}", string.Join(", ", token.Scopes));
        return $"{mode} · {FASoft.Waf.Web.Text.T("provider {0}", token.Provider)} · {FASoft.Waf.Web.Text.T("audience {0}", string.Join(", ", token.Audiences))}{scopes}";
    }
}
