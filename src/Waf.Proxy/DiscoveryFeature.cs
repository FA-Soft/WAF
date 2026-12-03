using FASoft.Waf.Engine.Discovery;
using Microsoft.AspNetCore.Http;

namespace FASoft.Waf.Proxy;

/// <summary>
/// A forwarded request of a route with API discovery (step 82): what the WAF knows of it that the request log does not
/// (credentials before they are removed, the contract's verdict, a body sample). The request log turns it into an
/// <see cref="ApiObservation"/> when the response is complete.
/// </summary>
public sealed class DiscoveryFeature
{
    /// <summary>Cookie names that hold a session: the frameworks' defaults and anything named like a session or token.</summary>
    private static readonly string[] SessionCookieHints =
        ["session", "sess", "sid", "auth", "token", "jwt", "identity", ".aspnetcore.", "connect.sid", "phpsessid", "jsessionid", "laravel_session", "csrftoken"];

    public bool HasCredentials { get; init; }

    public bool? InContract { get; init; }

    public bool Deprecated { get; init; }

    public bool Stable { get; init; }

    public byte[]? RequestJson { get; set; }

    public byte[]? ResponseJson { get; set; }

    /// <summary>An <c>Authorization</c> header, or a cookie whose name says it holds a session or a token.</summary>
    public static bool CredentialsIn(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Headers.Authorization.Count > 0)
        {
            return true;
        }

        foreach (var name in request.Cookies.Keys)
        {
            var lower = name.ToLowerInvariant();
            if (Array.Exists(SessionCookieHints, hint => lower.Contains(hint, StringComparison.Ordinal)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>The media type of a <c>Content-Type</c> (<c>application/json</c>), lower case, without parameters; null without one.</summary>
    public static string? MediaType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
        {
            return null;
        }

        var type = contentType.Split(';', 2)[0].Trim().ToLowerInvariant();
        return type.Length is > 0 and <= 100 && type.Contains('/', StringComparison.Ordinal) ? type : null;
    }

    /// <summary>The client's network for the inventory's sources: the /24 of an IPv4 address, the /64 of an IPv6 one.</summary>
    public static string? NetworkOf(System.Net.IPAddress? address)
    {
        if (address is null)
        {
            return null;
        }

        var ip = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        var bytes = ip.GetAddressBytes();
        if (bytes.Length == 4)
        {
            bytes[3] = 0;
            return new System.Net.IPAddress(bytes) + "/24";
        }

        Array.Clear(bytes, 8, 8);
        return new System.Net.IPAddress(bytes) + "/64";
    }

    public static bool IsJson(string? mediaType) =>
        mediaType is not null && (mediaType == "application/json" || mediaType.EndsWith("+json", StringComparison.Ordinal));

    /// <summary>The observation of a forwarded request with this feature, when its response is complete.</summary>
    public ApiObservation Observation(HttpContext context, string route, int status, DateTimeOffset started, string? network)
    {
        ArgumentNullException.ThrowIfNull(context);
        return new ApiObservation(
            route,
            context.Request.Method,
            context.Request.Path.HasValue ? context.Request.Path.Value! : "/",
            started,
            status,
            context.Request.ContentLength is 0 ? null : MediaType(context.Request.ContentType),
            MediaType(context.Response.ContentType),
            HasCredentials,
            network,
            PathTemplates.QueryParameters(context.Request.QueryString.Value),
            InContract,
            Deprecated,
            Stable,
            RequestJson,
            ResponseJson);
    }
}
