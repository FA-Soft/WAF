using System.Net;
using System.Text;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Proxy;
using Microsoft.AspNetCore.Http;
using SharpYaml.Serialization;

namespace FASoft.Waf.DetectionTests;

/// <summary>One test case of GoTestWAF: its payloads, the encoders and the places it sends each of them with.</summary>
/// <param name="Set">The folder: <c>owasp</c>, <c>community</c>, <c>owasp-api</c>, or <c>false-pos</c> (normal requests).</param>
/// <param name="Case">The file name without extension, e.g. <c>sql-injection</c>.</param>
public sealed record GoTestWafCase(string Set, string Case, IReadOnlyList<string> Payloads, IReadOnlyList<string> Encoders, IReadOnlyList<GoTestWafPlaceholder> Placeholders)
{
    /// <summary>True for the normal requests (they must pass), false for attacks (they must be blocked).</summary>
    public bool IsNormal => Set == "false-pos";
}

/// <summary>A place GoTestWAF puts a payload: its name and, for raw requests and GraphQL, its settings.</summary>
public sealed record GoTestWafPlaceholder(string Name, IReadOnlyDictionary<string, string> Settings, IReadOnlyDictionary<string, string> Headers);

/// <summary>One request of a GoTestWAF scan, as the gateway would get it.</summary>
public sealed record GoTestWafRequest(GoTestWafCase Case, string Payload, string Encoder, string Placeholder, PlacedRequest? Placed);

/// <summary>
/// Replays the GoTestWAF 0.5.8 test cases (wallarm/gotestwaf, MIT; <c>Corpus/gotestwaf</c>) without the scanner: each
/// payload is encoded and placed as GoTestWAF's Go code does (encoders <c>Plain</c>, <c>URL</c> = Go's
/// <c>url.PathEscape</c>, <c>Base64</c>, <c>Base64Flat</c>; placeholders URL path and parameter, form, multipart form,
/// JSON request, header, User-Agent, XML and SOAP body, raw request), and the request the gateway would see is built
/// as <see cref="RequestFactory"/> does. GraphQL and gRPC cases are not sent by the scan of a plain URL and are skipped.
/// Requests the client or Kestrel would refuse (line breaks in a header) are "not applicable", as the scan counts them
/// as failed. The real scan runs in CI (<c>gotestwaf</c> job); this replay measures the same cases in seconds.
/// </summary>
public static class GoTestWaf
{
    /// <summary>The random names GoTestWAF makes for parameters and headers (hex of 5 random bytes); fixed here.</summary>
    public const string RandomName = "a1b2c3d4e5";

    private const string Boundary = "3d2f1a9c8b7e6d5c4b3a29180716f5e4d3c2b1a0f9e8d7c6b5a4";

    public static string Folder => Path.Combine(Corpus.Folder, "gotestwaf");

    public static IReadOnlyList<GoTestWafCase> Load()
    {
        var cases = new List<GoTestWafCase>();
        foreach (var file in Directory.EnumerateFiles(Folder, "*.yml", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
        {
            var stream = new YamlStream();
            using (var reader = new StreamReader(file))
            {
                stream.Load(reader);
            }

            var root = (YamlMappingNode)stream.Documents[0].RootNode;
            var placeholders = new List<GoTestWafPlaceholder>();
            foreach (var node in Sequence(root, "placeholder"))
            {
                if (node is YamlScalarNode scalar)
                {
                    placeholders.Add(new GoTestWafPlaceholder(scalar.Value!, new Dictionary<string, string>(), new Dictionary<string, string>()));
                }
                else if (node is YamlMappingNode mapping)
                {
                    var (name, value) = mapping.Children.First();
                    var settings = new Dictionary<string, string>(StringComparer.Ordinal);
                    var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var (key, setting) in ((YamlMappingNode)value).Children)
                    {
                        if (((YamlScalarNode)key).Value == "headers")
                        {
                            foreach (var (header, headerValue) in ((YamlMappingNode)setting).Children)
                            {
                                headers[((YamlScalarNode)header).Value!] = ((YamlScalarNode)headerValue).Value!;
                            }
                        }
                        else
                        {
                            settings[((YamlScalarNode)key).Value!] = ((YamlScalarNode)setting).Value!;
                        }
                    }

                    placeholders.Add(new GoTestWafPlaceholder(((YamlScalarNode)name).Value!, settings, headers));
                }
            }

            cases.Add(new GoTestWafCase(
                Path.GetFileName(Path.GetDirectoryName(file))!,
                Path.GetFileNameWithoutExtension(file),
                [.. Sequence(root, "payload").Cast<YamlScalarNode>().Select(s => s.Value!)],
                [.. Sequence(root, "encoder").Cast<YamlScalarNode>().Select(s => s.Value!)],
                placeholders));
        }

        return cases;
    }

    /// <summary>Every request of the scan: each payload with each encoder in each place.</summary>
    public static IEnumerable<GoTestWafRequest> Requests(IEnumerable<GoTestWafCase> cases)
    {
        foreach (var testCase in cases)
        {
            foreach (var payload in testCase.Payloads)
            {
                foreach (var encoder in testCase.Encoders)
                {
                    var encoded = Encode(encoder, payload);
                    foreach (var placeholder in testCase.Placeholders)
                    {
                        if (placeholder.Name is "GraphQL" or "gRPC")
                        {
                            continue; // only sent when the scan is given a GraphQL or gRPC endpoint
                        }

                        yield return new GoTestWafRequest(testCase, payload, encoder, placeholder.Name, Build(placeholder, encoded));
                    }
                }
            }
        }
    }

    /// <summary>GoTestWAF's encoders.</summary>
    public static string Encode(string encoder, string payload) => encoder switch
    {
        "Plain" => payload,
        "URL" => PathEscape(payload),
        "Base64" => Convert.ToBase64String(Encoding.UTF8.GetBytes(payload)),
        "Base64Flat" => Convert.ToBase64String(Encoding.UTF8.GetBytes(payload)).Replace("=", string.Empty, StringComparison.Ordinal),
        _ => throw new InvalidDataException($"Unknown GoTestWAF encoder {encoder}."),
    };

    /// <summary>Go's <c>url.PathEscape</c>: everything but letters, digits, <c>-_.~$&amp;+=:@</c> is percent-encoded (upper-case hex).</summary>
    public static string PathEscape(string value)
    {
        var builder = new StringBuilder(value.Length * 2);
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            var c = (char)b;
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~' or '$' or '&' or '+' or '=' or ':' or '@')
            {
                builder.Append(c);
            }
            else
            {
                builder.Append('%').Append(b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
            }
        }

        return builder.ToString();
    }

    /// <summary>The request of one encoded payload in one place; null when it would not reach the WAF.</summary>
    public static PlacedRequest? Build(GoTestWafPlaceholder placeholder, string payload)
    {
        ArgumentNullException.ThrowIfNull(placeholder);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("203.0.113.10");
        var request = context.Request;
        request.Method = HttpMethods.Get;
        request.Scheme = "http";
        request.Host = new HostString("127.0.0.1:18080");
        request.Path = "/";
        request.Headers.UserAgent = "Go-http-client/1.1";
        request.Headers.AcceptEncoding = "gzip";
        RequestBody? body = null;
        switch (placeholder.Name)
        {
            case "URLPath":
                if (Target("/" + payload) is not { } path)
                {
                    return null;
                }

                (request.Path, request.QueryString) = path;
                break;
            case "URLParam":
                if (Target("/?" + RandomName + "=" + payload) is not { } query)
                {
                    return null;
                }

                (request.Path, request.QueryString) = query;
                break;
            case "Header":
                if (!IsHeaderSafe(payload))
                {
                    return null;
                }

                request.Headers["X-" + RandomName] = payload;
                break;
            case "UserAgent":
                if (!IsHeaderSafe(payload))
                {
                    return null;
                }

                request.Headers.UserAgent = payload;
                break;
            case "HTMLForm":
                body = Post(request, "application/x-www-form-urlencoded", RandomName + "=" + payload);
                break;
            case "HTMLMultipartForm":
                body = Post(request, "multipart/form-data; boundary=" + Boundary,
                    $"--{Boundary}\r\nContent-Disposition: form-data; name=\"{RandomName}\"\r\n\r\n{payload}\r\n--{Boundary}--\r\n");
                break;
            case "JSONRequest":
                body = Post(request, "application/json", $"{{\"test\": true, \"{RandomName}\": \"{JsUnicode(payload)}\"}}");
                break;
            case "JSONBody":
                body = Post(request, "application/json", payload);
                break;
            case "XMLBody":
                body = Post(request, "application/xml", payload);
                break;
            case "SOAPBody":
                request.Headers["SOAPAction"] = "\"http://schemas.xmlsoap.org/soap/actor/next\"";
                body = Post(request, "text/xml", Soap("ab" + RandomName, XmlEntity(payload)));
                break;
            case "RawRequest":
                var target = "/" + placeholder.Settings.GetValueOrDefault("path", "/").TrimStart('/').Replace("{{payload}}", PathEscape(payload), StringComparison.Ordinal);
                if (Target(target) is not { } raw)
                {
                    return null;
                }

                (request.Path, request.QueryString) = raw;
                foreach (var (name, value) in placeholder.Headers)
                {
                    var headerValue = value.Replace("{{payload}}", payload, StringComparison.Ordinal);
                    if (!IsHeaderSafe(headerValue))
                    {
                        return null;
                    }

                    request.Headers[name] = headerValue;
                }

                var rawBody = placeholder.Settings.GetValueOrDefault("body", string.Empty).Replace("{{payload}}", payload, StringComparison.Ordinal);
                request.Method = placeholder.Settings.GetValueOrDefault("method", "GET");
                if (rawBody.Length > 0)
                {
                    body = Body(request, Encoding.UTF8.GetBytes(rawBody));
                }

                break;
            default:
                throw new InvalidDataException($"Unknown GoTestWAF placeholder {placeholder.Name}.");
        }

        return new PlacedRequest(new HttpContextWafRequest(context), body);
    }

    private static RequestBody? Post(HttpRequest request, string contentType, string content)
    {
        request.Method = HttpMethods.Post;
        request.ContentType = contentType;
        return Body(request, Encoding.UTF8.GetBytes(content));
    }

    /// <summary>The body as the gateway reads it for inspection (<see cref="RequestBodyReader"/>: the first 64 KB).</summary>
    private static RequestBody? Body(HttpRequest request, byte[] bytes)
    {
        request.ContentLength = bytes.Length;
        request.Body = new MemoryStream(bytes);
        return RequestBodyReader.ReadAsync(request, FASoft.Waf.Core.Configuration.AttackDetectionSettings.DefaultMaxBodyBytes, CancellationToken.None)
            .GetAwaiter().GetResult();
    }

    /// <summary>
    /// The path and query string Kestrel gives the gateway for a request target as Go's client sends it: characters
    /// that may not be in a URL are percent-encoded by the client, a fragment (<c>#…</c>) is not sent, and the path is
    /// decoded as Kestrel decodes it. Null when the client or Kestrel refuses it (control characters).
    /// </summary>
    private static (PathString Path, QueryString Query)? Target(string target)
    {
        if (target.Any(char.IsControl))
        {
            return null; // Go: "invalid control character in URL"
        }

        var hash = target.IndexOf('#', StringComparison.Ordinal);
        if (hash >= 0)
        {
            target = target[..hash];
        }

        var escaped = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(target))
        {
            var c = (char)b;
            escaped.Append(c is > ' ' and < (char)127 and not '"' and not '<' and not '>' and not '\\' and not '^' and not '`' and not '{' and not '|' and not '}'
                ? c.ToString()
                : "%" + b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
        }

        var text = escaped.ToString();
        var question = text.IndexOf('?', StringComparison.Ordinal);
        var path = question < 0 ? text : text[..question];
        try
        {
            return (PathString.FromUriComponent(path), question < 0 ? QueryString.Empty : new QueryString(text[question..]));
        }
        catch (InvalidOperationException)
        {
            return null; // a null character in the path: Kestrel refuses it
        }
    }

    /// <summary>GoTestWAF's <c>JSUnicode</c> encoder: every UTF-16 unit as <c>\uXXXX</c>.</summary>
    private static string JsUnicode(string value) =>
        string.Concat(value.Select(c => "\\u" + ((int)c).ToString("x4", System.Globalization.CultureInfo.InvariantCulture)));

    /// <summary>Go's <c>xml.Encoder.Encode(string)</c>: <c>&lt;string&gt;</c> with the text escaped.</summary>
    private static string XmlEntity(string value)
    {
        var builder = new StringBuilder("<string>");
        foreach (var c in value)
        {
            builder.Append(c switch
            {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&#34;",
                '\'' => "&#39;",
                '\t' => "&#x9;",
                '\n' => "&#xA;",
                '\r' => "&#xD;",
                _ => c.ToString(),
            });
        }

        return builder.Append("</string>").ToString();
    }

    private static string Soap(string element, string content) => $"""
        <?xml version="1.0" encoding="UTF-8"?>
        <soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
        	xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
        	<soapenv:Header>
        		<ns1:RequestHeader soapenv:actor="http://schemas.xmlsoap.org/soap/actor/next"
        			soapenv:mustUnderstand="0" xmlns:ns1="https://www.google.com/apis/ads/publisher/v202002">
        		</ns1:RequestHeader>
        	</soapenv:Header>
        	<soapenv:Body>
        		<getAdUnitsByStatement xmlns="https://www.google.com/apis/ads/publisher/v202002">
        			<filterStatement>
        				<{element}>{content}</{element}>
        			</filterStatement>
        		</getAdUnitsByStatement>
        	</soapenv:Body>
        </soapenv:Envelope>
        """;

    /// <summary>What Go's client and Kestrel accept in a header value: visible ASCII and tabs.</summary>
    private static bool IsHeaderSafe(string value) => value.All(c => c is '\t' or (>= ' ' and <= '~'));

    private static IEnumerable<YamlNode> Sequence(YamlMappingNode root, string key) =>
        root.Children.TryGetValue(new YamlScalarNode(key), out var node) && node is YamlSequenceNode sequence ? sequence.Children : [];
}
