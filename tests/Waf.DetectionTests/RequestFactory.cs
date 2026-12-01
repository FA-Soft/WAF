using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Proxy;

namespace FASoft.Waf.DetectionTests;

/// <summary>A request built around one corpus value, ready for <see cref="AttackDetector.Inspect"/>.</summary>
public sealed record PlacedRequest(IWafRequest Request, RequestBody? Body);

/// <summary>
/// Builds the request the gateway would see when a client sends a corpus value in a given place: an
/// <see cref="HttpContextWafRequest"/> over a <see cref="DefaultHttpContext"/>, as in the WAF middleware, with ordinary
/// browser headers around the value. Values are encoded once, as a client must send them (percent-encoding in the URL,
/// cookies and forms, JSON escaping in JSON), and the path is decoded as Kestrel decodes it (except <c>%2F</c>).
/// </summary>
public static class RequestFactory
{
    /// <summary>The header that carries the value for <see cref="Placement.Header"/>: not one the detector looks at by name.</summary>
    public const string CustomHeader = "X-Request-Info";

    private const string Boundary = "----WafCorpusBoundary7MA4YWxkTrZu0gW";

    private const string BrowserUserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    /// <summary>
    /// The request with <paramref name="value"/> at <paramref name="placement"/>, or null when it cannot be sent there
    /// (a header value with line breaks or non-ASCII characters, which Kestrel refuses before the WAF sees it).
    /// </summary>
    public static PlacedRequest? Build(Placement placement, string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("203.0.113.10");
        var request = context.Request;
        request.Method = HttpMethods.Get;
        request.Scheme = "https";
        request.Host = new HostString("www.example.com");
        request.Path = "/";
        request.Headers.UserAgent = BrowserUserAgent;
        request.Headers.Accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
        request.Headers.AcceptLanguage = "nl-BE,nl;q=0.9,en;q=0.8";

        RequestBody? body = null;
        switch (placement)
        {
            case Placement.Path:
            case Placement.RawPath:
                var path = placement == Placement.Path ? "/p/" + Uri.EscapeDataString(value) : value.StartsWith('/') ? value : "/" + value;
                if (DecodePath(path) is not { } decoded)
                {
                    return null;
                }

                request.Path = decoded;
                break;
            case Placement.Query:
                request.QueryString = new QueryString("?page=2&q=" + Uri.EscapeDataString(value));
                break;
            case Placement.Header:
                if (!IsHeaderSafe(value))
                {
                    return null;
                }

                request.Headers[CustomHeader] = value;
                break;
            case Placement.RawHeader:
                var colon = value.IndexOf(':', StringComparison.Ordinal);
                if (colon <= 0 || !IsHeaderSafe(value))
                {
                    return null;
                }

                request.Headers[value[..colon].Trim()] = value[(colon + 1)..].Trim();
                break;
            case Placement.UserAgent:
                if (!IsHeaderSafe(value))
                {
                    return null;
                }

                request.Headers.UserAgent = value;
                break;
            case Placement.Cookie:
                request.Headers.Cookie = "session=6f1c2b8e9a4d4e0f; pref=" + Uri.EscapeDataString(value);
                break;
            case Placement.RawCookie:
                if (!IsHeaderSafe(value))
                {
                    return null;
                }

                request.Headers.Cookie = value;
                break;
            case Placement.Form:
                body = Post(request, "application/x-www-form-urlencoded", "name=Anna&comment=" + Uri.EscapeDataString(value));
                break;
            case Placement.Json:
                body = Post(request, "application/json", JsonSerializer.Serialize(new Dictionary<string, string> { ["name"] = "Anna", ["comment"] = value }));
                break;
            case Placement.RawJson:
                body = Post(request, "application/json", value);
                break;
            case Placement.Multipart:
                body = Post(request, $"multipart/form-data; boundary={Boundary}",
                    $"--{Boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nAnna\r\n" +
                    $"--{Boundary}\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n{value}\r\n--{Boundary}--\r\n");
                break;
            case Placement.MultipartFile:
                body = Post(request, $"multipart/form-data; boundary={Boundary}",
                    $"--{Boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nAnna\r\n" +
                    $"--{Boundary}\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"note.txt\"\r\nContent-Type: text/plain\r\n\r\n{value}\r\n--{Boundary}--\r\n");
                break;
            case Placement.JsonMislabelled:
                body = Post(request, "image/png", JsonSerializer.Serialize(new Dictionary<string, string> { ["name"] = "Anna", ["comment"] = value }));
                break;
            case Placement.FormGzip:
                body = Post(request, "application/x-www-form-urlencoded", Gzip("name=Anna&comment=" + Uri.EscapeDataString(value)), "gzip");
                break;
            case Placement.Xml:
            case Placement.RawXml:
                body = Post(request, "application/xml", value);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(placement), placement, null);
        }

        return new PlacedRequest(new HttpContextWafRequest(context), body);
    }

    private static RequestBody Post(HttpRequest request, string contentType, string content) =>
        Post(request, contentType, Encoding.UTF8.GetBytes(content), null);

    private static RequestBody Post(HttpRequest request, string contentType, byte[] bytes, string? contentEncoding)
    {
        request.Method = HttpMethods.Post;
        request.ContentType = contentType;
        request.ContentLength = bytes.Length;
        if (contentEncoding is not null)
        {
            request.Headers.ContentEncoding = contentEncoding;
        }

        return new RequestBody(contentType, bytes, contentEncoding);
    }

    private static byte[] Gzip(string text)
    {
        using var output = new MemoryStream();
        using (var gzip = new System.IO.Compression.GZipStream(output, System.IO.Compression.CompressionLevel.Fastest))
        {
            gzip.Write(Encoding.UTF8.GetBytes(text));
        }

        return output.ToArray();
    }

    /// <summary>Visible ASCII and tabs only: what Kestrel accepts in a header value by default.</summary>
    private static bool IsHeaderSafe(string value) => value.All(c => c is '\t' or (>= ' ' and <= '~'));

    /// <summary>
    /// Percent-decodes a path with ASP.NET Core's own decoder, as Kestrel does: everything except <c>%2F</c>, which stays
    /// encoded. Null when Kestrel would refuse the request (a null character in the path).
    /// </summary>
    private static PathString? DecodePath(string encoded)
    {
        try
        {
            return PathString.FromUriComponent(encoded);
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }
}
