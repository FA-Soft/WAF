using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Proxy;

/// <summary>Helpers shared by the gateway's own pages (route sign-in, browser check) under <c>/.waf/</c>.</summary>
public static class GatewayPages
{
    /// <summary>A browser asking for a page: <c>Accept</c> names text/html.</summary>
    public static bool WantsPage(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Headers.Accept.Any(value => value is not null && value.Contains("text/html", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// The path to go back to after a gateway page: a path on this site, never another address and never one of the
    /// gateway's own pages; <paramref name="fallback"/> otherwise.
    /// </summary>
    public static string SafeReturn(string? returnUrl, string fallback)
    {
        if (string.IsNullOrEmpty(returnUrl)
            || returnUrl[0] != '/'
            || (returnUrl.Length > 1 && returnUrl[1] is '/' or '\\')
            || returnUrl.Any(char.IsControl)
            || returnUrl.Contains('\\', StringComparison.Ordinal)
            || CompiledRuleSet.IsGatewayPage(returnUrl)
            || returnUrl.Equals(CompiledRuleSet.GatewayPathPrefix.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            return fallback;
        }

        return returnUrl;
    }

    /// <summary>
    /// The page on this site that sent the visitor here (<c>Referer</c>), as a path and query; <paramref name="fallback"/>
    /// when there is none or it is another site.
    /// </summary>
    public static string SameSiteReferrer(HttpRequest request, string fallback)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Uri.TryCreate(request.Headers.Referer.ToString(), UriKind.Absolute, out var referrer)
            && referrer.Scheme is "http" or "https"
            && string.Equals(referrer.Host, request.Host.Host, StringComparison.OrdinalIgnoreCase)
                ? SafeReturn(referrer.PathAndQuery, fallback)
                : fallback;
    }

    /// <summary>Removes the cookies <paramref name="isOwn"/> recognises (by their "name=value" pair) from the request.</summary>
    public static void RemoveCookies(HttpRequest request, Func<string, bool> isOwn)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(isOwn);
        if (!request.Headers.TryGetValue("Cookie", out var values))
        {
            return;
        }

        var kept = new List<string>();
        var changed = false;
        foreach (var value in values)
        {
            foreach (var pair in (value ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (isOwn(pair))
                {
                    changed = true;
                }
                else
                {
                    kept.Add(pair);
                }
            }
        }

        if (changed)
        {
            if (kept.Count == 0)
            {
                request.Headers.Remove("Cookie");
            }
            else
            {
                request.Headers["Cookie"] = new StringValues(string.Join("; ", kept));
            }
        }
    }
}
