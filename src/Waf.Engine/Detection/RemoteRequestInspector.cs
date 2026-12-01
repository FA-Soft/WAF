using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using FASoft.Waf.Core.Configuration;

namespace FASoft.Waf.Engine.Detection;

/// <summary>
/// Server-side request forgery (SSRF) and remote file inclusion (RFI): values that make a backend fetch an internal
/// address or run a remote script. A check in code, not a regular expression, because the address in a URL has to be
/// parsed and decoded (decimal, hex and octal IPv4, IPv4-mapped IPv6, user-info tricks) before it can be judged.
/// </summary>
/// <remarks>
/// Runs on normalized values (decoded, lower-case). Only values with <c>://</c>, a leading <c>//</c>, or a parameter
/// name that suggests a URL are parsed, so clean values cost a single search. No DNS lookups: a host name that
/// resolves to an internal address (DNS rebinding) is only caught when it is a known name of that kind.
/// </remarks>
internal sealed partial class RemoteRequestInspector
{
    public const string CloudMetadataId = "ssrf-cloud-metadata";
    public const string InternalAddressId = "ssrf-internal-address";
    public const string BackendAddressId = "ssrf-backend-address";
    public const string DangerousSchemeId = "ssrf-dangerous-scheme";
    public const string StreamWrapperId = "rfi-stream-wrapper";
    public const string RemoteScriptId = "rfi-remote-script";

    /// <summary>At most this many URLs are looked at in one value.</summary>
    private const int MaxUrlsPerValue = 8;

    private static readonly HashSet<string> UrlNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "url", "uri", "link", "href", "target", "dest", "destination", "redirect", "return", "next", "continue", "goto",
        "callback", "webhook", "feed", "rss", "image", "img", "src", "source", "host", "hostname", "domain", "proxy",
        "endpoint", "server", "site", "fetch", "remote", "load", "avatar", "icon", "logo", "file_url", "download",
    };

    private static readonly HashSet<string> IncludeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "page", "file", "filename", "include", "inc", "path", "template", "tpl", "doc", "document", "view", "module", "mod",
        "load", "lang", "language", "folder", "dir", "conf", "config", "layout", "style", "show", "content", "cat", "pg",
        "home", "root", "prefix", "require", "read", "menu", "skin", "theme",
    };

    /// <summary>Schemes a backend should never be made to fetch for a visitor.</summary>
    private static readonly HashSet<string> DangerousSchemes = new(StringComparer.Ordinal)
    {
        "gopher", "dict", "file", "ldap", "ldaps", "tftp", "netdoc", "jar", "sftp",
    };

    /// <summary>Script and text files a remote file inclusion loads.</summary>
    private static readonly string[] ScriptExtensions = [".php", ".phtml", ".txt", ".sh", ".pl", ".py", ".cgi", ".inc", ".asp", ".aspx", ".jsp"];

    /// <summary>Cloud metadata services: an SSRF there hands out credentials.</summary>
    private static readonly IPAddress[] MetadataAddresses =
    [
        IPAddress.Parse("169.254.169.254"), // AWS, Azure, GCP, OpenStack, DigitalOcean …
        IPAddress.Parse("169.254.170.2"),   // AWS ECS task metadata
        IPAddress.Parse("100.100.100.200"), // Alibaba Cloud
        IPAddress.Parse("fd00:ec2::254"),   // AWS over IPv6
    ];

    private static readonly string[] MetadataHosts = ["metadata.google.internal", "metadata", "instance-data", "metadata.packet.net"];

    /// <summary>Addresses that are not on the internet: an SSRF there reaches the internal network.</summary>
    private static readonly IPNetwork[] InternalNetworks =
    [
        IPNetwork.Parse("0.0.0.0/8"),       // "this network", unspecified
        IPNetwork.Parse("10.0.0.0/8"),      // private
        IPNetwork.Parse("100.64.0.0/10"),   // carrier-grade NAT
        IPNetwork.Parse("127.0.0.0/8"),     // loopback
        IPNetwork.Parse("169.254.0.0/16"),  // link-local
        IPNetwork.Parse("172.16.0.0/12"),   // private
        IPNetwork.Parse("192.168.0.0/16"),  // private
        IPNetwork.Parse("::/128"),          // unspecified
        IPNetwork.Parse("::1/128"),         // loopback
        IPNetwork.Parse("fc00::/7"),        // unique local
        IPNetwork.Parse("fe80::/10"),       // link-local
    ];

    /// <summary>Public names that resolve to loopback, used to get around address checks.</summary>
    private static readonly string[] LoopbackNames = ["localhost", "localtest.me", "lvh.me", "vcap.me", "lacolhost.com"];

    /// <summary>DNS services that answer with the address written in the name (127.0.0.1.nip.io).</summary>
    private static readonly string[] EmbeddedAddressDomains = [".nip.io", ".sslip.io", ".xip.io", ".nip.direct"];

    /// <summary>Dots (also the ideographic ones a host can be written with) and the port colon.</summary>
    private static readonly System.Buffers.SearchValues<char> HostSeparators =
        System.Buffers.SearchValues.Create(['.', ':', (char)0x3002, (char)0xFF0E, (char)0xFF61]);

    private readonly HashSet<string> _backendHosts;
    private readonly HashSet<IPAddress> _backendAddresses;

    /// <param name="backendHosts">
    /// The addresses of the configuration's backends (route destinations and targets). IP addresses always count; host
    /// names only when they look internal (no dot, or an internal suffix such as <c>.lan</c>), because a backend reached
    /// through the site's own public name would otherwise make every return URL to the site look like SSRF.
    /// </param>
    public RemoteRequestInspector(IEnumerable<string>? backendHosts)
    {
        _backendHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _backendAddresses = [];
        foreach (var host in backendHosts ?? [])
        {
            var trimmed = host.Trim().Trim('[', ']').ToLowerInvariant();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (IPAddress.TryParse(trimmed, out var address))
            {
                _backendAddresses.Add(Unmap(address));
            }
            else if (!trimmed.Contains('.', StringComparison.Ordinal) || IsInternalSuffix(trimmed))
            {
                _backendHosts.Add(trimmed);
            }
        }
    }

    /// <summary>The first SSRF or RFI finding in <paramref name="normalized"/>, or null.</summary>
    public (AttackCategory Category, string Id, int Index, int Length)? Inspect(string normalized, string? name, bool ssrf, bool rfi)
    {
        // The common case first: no URL and no URL parameter. The name is only looked at for a value without "://".
        var hasUrl = normalized.Contains("://", StringComparison.Ordinal) || normalized.StartsWith("//", StringComparison.Ordinal);
        // A bare value (no scheme) only counts when it can be a host: with a dot or colon, or "localhost".
        var urlName = name is not null
            && (hasUrl || normalized.AsSpan().ContainsAny(HostSeparators) || normalized.Contains("localhost", StringComparison.Ordinal)) // normalized: lower case
            && IsUrlName(name);
        if (!hasUrl && !urlName)
        {
            return null;
        }

        if (rfi && StreamWrapperPattern().Match(normalized) is { Success: true } wrapper)
        {
            return (AttackCategory.RemoteFileInclusion, StreamWrapperId, wrapper.Index, wrapper.Length);
        }

        foreach (var url in Urls(normalized, urlName))
        {
            if (ssrf && Judge(url) is { } id)
            {
                return (AttackCategory.ServerSideRequestForgery, id, url.Start, url.Length);
            }

            if (rfi && IsRemoteScript(url, normalized, name))
            {
                return (AttackCategory.RemoteFileInclusion, RemoteScriptId, url.Start, url.Length);
            }
        }

        return null;
    }

    private static bool IsUrlName(string name)
    {
        var bare = name.TrimEnd(']').TrimStart('[');
        return UrlNames.Contains(bare)
            || bare.EndsWith("url", StringComparison.OrdinalIgnoreCase)
            || bare.EndsWith("uri", StringComparison.OrdinalIgnoreCase)
            || bare.EndsWith("_href", StringComparison.OrdinalIgnoreCase)
            || bare.EndsWith("callback", StringComparison.OrdinalIgnoreCase)
            || bare.EndsWith("webhook", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsIncludeName(string? name) => name is not null && IncludeNames.Contains(name.TrimEnd(']').TrimStart('['));

    /// <summary>A URL found in a value: its scheme (empty for <c>//host</c> and bare hosts), host and path.</summary>
    private readonly record struct FoundUrl(string Scheme, string Host, string Path, int Start, int Length, bool Bare = false);

    /// <summary>Every <c>scheme://authority</c> in the value; also a leading <c>//host</c>; and for URL parameters a bare <c>host[:port]</c>.</summary>
    private static IEnumerable<FoundUrl> Urls(string value, bool urlName)
    {
        var found = 0;
        var search = 0;
        while (found < MaxUrlsPerValue)
        {
            var at = value.IndexOf("://", search, StringComparison.Ordinal);
            if (at < 0)
            {
                break;
            }

            var schemeStart = at;
            while (schemeStart > 0 && IsSchemeChar(value[schemeStart - 1]))
            {
                schemeStart--;
            }

            var scheme = value[schemeStart..at];
            // jar:http://… and netdoc:… : the outer scheme counts too.
            var outer = schemeStart > 1 && value[schemeStart - 1] == ':' ? OuterScheme(value, schemeStart - 1) : null;
            yield return Parse(outer ?? scheme, value, at + 3, schemeStart);
            found++;
            search = at + 3;
        }

        if (found == 0 && value.StartsWith("//", StringComparison.Ordinal))
        {
            yield return Parse(string.Empty, value, 2, 0);
        }
        else if (found == 0 && urlName)
        {
            yield return Parse(string.Empty, value, 0, 0) with { Bare = true };
        }
    }

    private static string? OuterScheme(string value, int colon)
    {
        var start = colon;
        while (start > 0 && IsSchemeChar(value[start - 1]))
        {
            start--;
        }

        return start < colon ? value[start..colon] : null;
    }

    private static bool IsSchemeChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.';

    private static FoundUrl Parse(string scheme, string value, int authorityStart, int urlStart)
    {
        var end = authorityStart;
        while (end < value.Length && value[end] is not ('/' or '?' or '#' or ' ' or '\\' or '"' or '\'' or '<' or '>'))
        {
            end++;
        }

        var authority = value[authorityStart..end];
        var at = authority.LastIndexOf('@');
        var hostPort = at >= 0 ? authority[(at + 1)..] : authority;
        string host;
        if (hostPort.StartsWith('['))
        {
            var close = hostPort.IndexOf(']', StringComparison.Ordinal);
            host = close > 0 ? hostPort[1..close] : hostPort[1..];
        }
        else
        {
            var colon = hostPort.IndexOf(':', StringComparison.Ordinal);
            host = colon >= 0 ? hostPort[..colon] : hostPort;
        }

        // Dots a URL parser also accepts (ideographic and half-width full stops), and a trailing dot.
        host = host.Replace((char)0x3002, '.').Replace((char)0xFF0E, '.').Replace((char)0xFF61, '.').TrimEnd('.');
        var pathEnd = end;
        while (pathEnd < value.Length && value[pathEnd] is not ('?' or '#' or ' ' or '"' or '\'' or '<' or '>'))
        {
            pathEnd++;
        }

        return new FoundUrl(scheme, host, value[end..pathEnd], urlStart, pathEnd - urlStart);
    }

    /// <summary>The SSRF signature for this URL, or null when it points somewhere harmless.</summary>
    private string? Judge(FoundUrl url)
    {
        if (DangerousSchemes.Contains(url.Scheme))
        {
            return DangerousSchemeId;
        }

        if (url.Host.Length == 0)
        {
            return null;
        }

        // A bare value of a URL parameter (next=5, target=main) is only an address when it looks like one.
        if (url.Bare && !url.Host.Contains('.', StringComparison.Ordinal) && !url.Host.Contains(':', StringComparison.Ordinal) && url.Host != "localhost")
        {
            return null;
        }

        if (ParseAddress(url.Host) is { } address)
        {
            if (MetadataAddresses.Contains(address))
            {
                return CloudMetadataId;
            }

            if (_backendAddresses.Contains(address))
            {
                return BackendAddressId;
            }

            return InternalNetworks.Any(n => n.Contains(address)) ? InternalAddressId : null;
        }

        if (MetadataHosts.Contains(url.Host, StringComparer.Ordinal))
        {
            return CloudMetadataId;
        }

        if (_backendHosts.Contains(url.Host))
        {
            return BackendAddressId;
        }

        if (LoopbackNames.Any(n => url.Host == n || url.Host.EndsWith("." + n, StringComparison.Ordinal))
            || url.Host.EndsWith(".localhost", StringComparison.Ordinal))
        {
            return InternalAddressId;
        }

        // 169.254.169.254.nip.io, 127-0-0-1.sslip.io: the address is in the name.
        foreach (var domain in EmbeddedAddressDomains)
        {
            if (url.Host.EndsWith(domain, StringComparison.Ordinal) && EmbeddedAddress(url.Host[..^domain.Length]) is { } embedded)
            {
                return MetadataAddresses.Contains(embedded) ? CloudMetadataId
                    : InternalNetworks.Any(n => n.Contains(embedded)) ? InternalAddressId
                    : null;
            }
        }

        return null;
    }

    private static IPAddress? EmbeddedAddress(string labels)
    {
        // The last four dot- or dash-separated numbers: "app.127.0.0.1" or "127-0-0-1" or "a-169-254-169-254".
        var parts = labels.Split('.', '-');
        if (parts.Length < 4)
        {
            return null;
        }

        var last = string.Join('.', parts[^4..]);
        return IPAddress.TryParse(last, out var address) && address.AddressFamily == AddressFamily.InterNetwork ? address : null;
    }

    /// <summary>
    /// The host as an IP address, the way URL parsers read it: IPv6 (also IPv4-mapped) and IPv4 in every form
    /// <c>inet_aton</c> accepts (127.0.0.1, 127.1, 2130706433, 0x7f000001, 0177.0.0.1, 0x7f.0.0.1). Null for a host name.
    /// </summary>
    internal static IPAddress? ParseAddress(string host)
    {
        if (host.Contains(':', StringComparison.Ordinal))
        {
            return IPAddress.TryParse(host, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6 ? Unmap(v6) : null;
        }

        var parts = host.Split('.');
        if (parts.Length is < 1 or > 4)
        {
            return null;
        }

        var numbers = new ulong[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            if (!TryParseInetPart(parts[i], out numbers[i]))
            {
                return null;
            }
        }

        // a.b.c.d; a.b.c (c = 16 bits); a.b (b = 24 bits); a (32 bits).
        ulong value = 0;
        for (var i = 0; i < parts.Length - 1; i++)
        {
            if (numbers[i] > 255)
            {
                return null;
            }

            value = (value << 8) | numbers[i];
        }

        var lastBits = 8 * (5 - parts.Length);
        if (numbers[^1] >= (1UL << lastBits))
        {
            return null;
        }

        value = (value << lastBits) | numbers[^1];
        return new IPAddress([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);
    }

    private static bool TryParseInetPart(string part, out ulong number)
    {
        number = 0;
        if (part.Length is 0 or > 12)
        {
            return false;
        }

        if (part.StartsWith("0x", StringComparison.Ordinal))
        {
            return part.Length > 2 && ulong.TryParse(part.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out number);
        }

        if (part.Length > 1 && part[0] == '0')
        {
            foreach (var c in part)
            {
                if (c is < '0' or > '7')
                {
                    return false;
                }

                number = (number * 8) + (ulong)(c - '0');
            }

            return true;
        }

        return part.All(char.IsAsciiDigit) && ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out number);
    }

    private static IPAddress Unmap(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static bool IsInternalSuffix(string host) =>
        host.EndsWith(".local", StringComparison.Ordinal) || host.EndsWith(".lan", StringComparison.Ordinal)
        || host.EndsWith(".internal", StringComparison.Ordinal) || host.EndsWith(".home.arpa", StringComparison.Ordinal)
        || host.EndsWith(".intranet", StringComparison.Ordinal) || host.EndsWith(".corp", StringComparison.Ordinal)
        || host.EndsWith(".localdomain", StringComparison.Ordinal);

    /// <summary>
    /// A URL to a remote script or text file that a vulnerable <c>include</c> would run: always when the value ends
    /// with <c>?</c> or a null byte (the classic tricks to cut off an appended extension), else only in a parameter
    /// whose name suggests an include (<c>page</c>, <c>file</c>, <c>template</c>, …) and a path ending in a script
    /// or text extension. A link to a .php page in a return URL is ordinary.
    /// </summary>
    private static bool IsRemoteScript(FoundUrl url, string value, string? name)
    {
        if (url.Scheme is not ("http" or "https" or "ftp" or "") || url.Host.Length == 0 || !url.Host.Contains('.', StringComparison.Ordinal))
        {
            return false;
        }

        var tail = value.TrimEnd();
        if (tail.EndsWith('?') || value.Contains('\0', StringComparison.Ordinal))
        {
            return true;
        }

        return IsIncludeName(name) && ScriptExtensions.Any(e => url.Path.EndsWith(e, StringComparison.Ordinal));
    }

    /// <summary>PHP (and similar) stream wrappers that read input, files or archives, or run commands.</summary>
    [GeneratedRegex(@"\b(php|phar|zip|expect|glob|data|rar|ogg|ssh2|compress\.(zlib|bzip2))://", RegexOptions.CultureInvariant)]
    private static partial Regex StreamWrapperPattern();
}
