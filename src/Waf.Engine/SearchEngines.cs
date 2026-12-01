using System.Net;

namespace FASoft.Waf.Engine;

/// <summary>
/// Which clients are verified search engine crawlers (step 71), for the request path: answered from memory, never
/// waiting for a DNS lookup.
/// </summary>
public interface ISearchEngineVerifier
{
    /// <summary>
    /// True when <paramref name="address"/> was verified as a search engine crawler (reverse and forward DNS agree), false
    /// when it was checked and is not one; null when it was not checked (yet).
    /// </summary>
    bool? IsVerified(IPAddress address);

    /// <summary>
    /// A request came from <paramref name="address"/> with <paramref name="userAgent"/>: when the User-Agent claims to be
    /// a known crawler and the address was not checked recently, queues a DNS check. Returns at once; never throws.
    /// </summary>
    void Observe(IPAddress address, string? userAgent);
}

/// <summary>No verification (tests, or before the gateway starts its verifier): no client is a verified search engine.</summary>
public sealed class NoSearchEngineVerifier : ISearchEngineVerifier
{
    public static NoSearchEngineVerifier Instance { get; } = new();

    public bool? IsVerified(IPAddress address) => null;

    public void Observe(IPAddress address, string? userAgent)
    {
    }
}

/// <summary>
/// The search engine crawlers the gateway can verify: the word in their User-Agent and the domains their addresses'
/// reverse DNS names end with, as each search engine documents it.
/// </summary>
public static class SearchEngineCrawlers
{
    /// <summary>(User-Agent token, name, allowed host name suffixes).</summary>
    public static IReadOnlyList<(string Token, string Name, string[] Domains)> All { get; } =
    [
        ("Googlebot", "Google", ["googlebot.com", "google.com", "googleusercontent.com"]),
        ("Google-InspectionTool", "Google", ["googlebot.com", "google.com"]),
        ("GoogleOther", "Google", ["googlebot.com", "google.com"]),
        ("AdsBot-Google", "Google", ["googlebot.com", "google.com"]),
        ("Mediapartners-Google", "Google", ["googlebot.com", "google.com"]),
        ("Storebot-Google", "Google", ["googlebot.com", "google.com"]),
        ("bingbot", "Bing", ["search.msn.com"]),
        ("AdIdxBot", "Bing", ["search.msn.com"]),
        ("BingPreview", "Bing", ["search.msn.com"]),
        ("Applebot", "Apple", ["applebot.apple.com"]),
        ("DuckDuckBot", "DuckDuckGo", ["duckduckgo.com"]),
        ("YandexBot", "Yandex", ["yandex.ru", "yandex.net", "yandex.com"]),
        ("Baiduspider", "Baidu", ["baidu.com", "baidu.jp"]),
        ("Slurp", "Yahoo", ["crawl.yahoo.net"]),
        ("Qwantbot", "Qwant", ["qwant.com"]),
        ("SeznamBot", "Seznam", ["seznam.cz"]),
    ];

    /// <summary>The crawler <paramref name="userAgent"/> claims to be; null when it claims none.</summary>
    public static (string Token, string Name, string[] Domains)? Claimed(string? userAgent)
    {
        if (string.IsNullOrEmpty(userAgent))
        {
            return null;
        }

        foreach (var crawler in All)
        {
            if (userAgent.Contains(crawler.Token, StringComparison.OrdinalIgnoreCase))
            {
                return crawler;
            }
        }

        return null;
    }

    /// <summary>
    /// True when <paramref name="hostName"/> (from a reverse DNS lookup) is one of <paramref name="domains"/> or a name
    /// under one of them: <c>crawl-66-249-66-1.googlebot.com</c> is under <c>googlebot.com</c>,
    /// <c>evilgooglebot.com</c> is not.
    /// </summary>
    public static bool IsUnder(string hostName, IEnumerable<string> domains)
    {
        ArgumentNullException.ThrowIfNull(hostName);
        ArgumentNullException.ThrowIfNull(domains);
        var host = hostName.TrimEnd('.');
        foreach (var domain in domains)
        {
            if (host.Equals(domain, StringComparison.OrdinalIgnoreCase)
                || (host.Length > domain.Length + 1 && host.EndsWith(domain, StringComparison.OrdinalIgnoreCase) && host[^(domain.Length + 1)] == '.'))
            {
                return true;
            }
        }

        return false;
    }
}
