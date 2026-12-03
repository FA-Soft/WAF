using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using FASoft.Waf.Core;

namespace FASoft.Waf.Engine;

/// <summary>
/// Builds the syslog messages of the event export (step 76): an RFC 5424 header and a JSON or CEF body. Only the fields
/// below are ever sent: never the query string, a header or cookie value, a body, the detail of an event (it can hold a
/// matching snippet) or the details of an audit entry.
/// </summary>
/// <remarks>
/// Header: <c>&lt;PRI&gt;1 TIMESTAMP HOSTNAME wafgateway - MSGID - MSG</c>, facility local0 (16), the severity by event;
/// MSGID is the event (e.g. <c>AttackBlocked</c>, <c>signin.succeeded</c>). No byte order mark before the body, so
/// JSON parsers read it as it is.
/// </remarks>
public static class SyslogMessages
{
    /// <summary>The syslog APP-NAME.</summary>
    public const string AppName = "wafgateway";

    /// <summary>Facility local0.</summary>
    public const int Facility = 16;

    public const string CefVendor = "FA-Soft";

    private const int MaxMessageId = 32;
    private const int MaxHostName = 255;
    private const int MaxCefName = 512;

    private static readonly JsonWriterOptions WriterOptions = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The whole syslog message (without transport framing), UTF-8.</summary>
    /// <param name="item">The event.</param>
    /// <param name="format">JSON or CEF.</param>
    /// <param name="gateway">This gateway's name (the syslog HOSTNAME, and a field of the body).</param>
    /// <param name="configurationVersion">The active configuration version; 0 when none.</param>
    public static byte[] Build(ExportItem item, ExportFormat format, string gateway, long configurationVersion)
    {
        var (syslogSeverity, _) = Severity(item);
        var header = string.Create(CultureInfo.InvariantCulture,
            $"<{(Facility * 8) + syslogSeverity}>1 {Time(Timestamp(item))} {HostName(gateway)} {AppName} - {MessageId(item)} - ");
        var body = format == ExportFormat.Cef ? Cef(item, gateway, configurationVersion) : Json(item, gateway, configurationVersion);
        var bytes = new byte[Encoding.UTF8.GetByteCount(header) + body.Length];
        var written = Encoding.UTF8.GetBytes(header, bytes);
        body.CopyTo(bytes.AsSpan(written));
        return bytes;
    }

    /// <summary>The JSON body.</summary>
    public static byte[] Json(ExportItem item, string gateway, long configurationVersion)
    {
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var json = new Utf8JsonWriter(buffer, WriterOptions))
        {
            json.WriteStartObject();
            json.WriteString("time", Time(Timestamp(item)));
            json.WriteString("gateway", gateway);
            if (item.Request is { } request)
            {
                var (category, list) = Reason(request);
                json.WriteString("type", "request");
                json.WriteString("event", (request.Event?.ToString()) ?? request.Action.ToString());
                json.WriteString("action", request.Action.ToString());
                json.WriteNumber("status", request.StatusCode);
                json.WriteString("clientIp", request.ClientIp);
                Optional(json, "country", request.Country);
                json.WriteString("method", request.Method);
                json.WriteString("host", request.Host);
                json.WriteString("path", request.Path);
                Optional(json, "route", request.RouteName);
                Optional(json, "rule", request.RuleName);
                Optional(json, "category", category);
                Optional(json, "list", list);
                if (request.Score is { } score)
                {
                    json.WriteNumber("score", score);
                }

                json.WriteNumber("durationMs", Math.Round(request.LatencyMs, 1));
            }
            else if (item.Security is { } security)
            {
                json.WriteString("type", "security");
                json.WriteString("event", security.Name);
                json.WriteString("category", security.Category);
                Optional(json, "user", security.User);
                Optional(json, "clientIp", security.ClientIp);
                json.WriteString("summary", security.Summary);
            }

            if (configurationVersion > 0)
            {
                json.WriteNumber("configVersion", configurationVersion);
            }

            json.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>The CEF body: <c>CEF:0|FA-Soft|WAF Gateway|version|event|name|severity|extension</c>.</summary>
    public static byte[] Cef(ExportItem item, string gateway, long configurationVersion)
    {
        var (_, severity) = Severity(item);
        var text = new StringBuilder(512);
        text.Append("CEF:0|").Append(CefHeader(CefVendor)).Append('|').Append(CefHeader(ProductInfo.Name)).Append('|').Append(CefHeader(ProductInfo.Version)).Append('|');
        var extension = new StringBuilder(384);
        Extension(extension, "rt", Timestamp(item).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture));
        Extension(extension, "dvchost", gateway);
        if (item.Request is { } request)
        {
            var (category, list) = Reason(request);
            var signature = (request.Event?.ToString()) ?? request.Action.ToString();
            var reason = category ?? list ?? request.RuleName;
            var name = string.IsNullOrEmpty(reason) ? Words(signature) : $"{Words(signature)} ({reason})";
            text.Append(CefHeader(signature)).Append('|').Append(CefHeader(Cap(name, MaxCefName))).Append('|').Append(severity.ToString(CultureInfo.InvariantCulture)).Append('|');

            Extension(extension, "cat", "request");
            Extension(extension, "act", request.Action.ToString());
            Extension(extension, "src", request.ClientIp);
            Extension(extension, "requestMethod", request.Method);
            Extension(extension, "dhost", request.Host);
            Extension(extension, "request", request.Path);
            Custom(extension, "cn1", "httpStatus", request.StatusCode.ToString(CultureInfo.InvariantCulture));
            Custom(extension, "cs1", "route", request.RouteName);
            Custom(extension, "cs2", "rule", request.RuleName);
            Custom(extension, "cs3", "attackCategory", category);
            Custom(extension, "cs4", "country", request.Country);
            Custom(extension, "cs5", "ipList", list);
            Custom(extension, "cn2", "anomalyScore", request.Score?.ToString(CultureInfo.InvariantCulture));
        }
        else if (item.Security is { } security)
        {
            text.Append(CefHeader(security.Name)).Append('|').Append(CefHeader(Cap(security.Summary, MaxCefName))).Append('|').Append(severity.ToString(CultureInfo.InvariantCulture)).Append('|');
            Extension(extension, "cat", security.Category);
            Extension(extension, "suser", security.User);
            Extension(extension, "src", security.ClientIp);
            Extension(extension, "msg", security.Summary);
        }

        if (configurationVersion > 0)
        {
            Custom(extension, "cn3", "configVersion", configurationVersion.ToString(CultureInfo.InvariantCulture));
        }

        text.Append(extension);
        return Encoding.UTF8.GetBytes(text.ToString());
    }

    /// <summary>The syslog severity (0 emergency … 7 debug) and the CEF severity (0 to 10) of an event.</summary>
    public static (int Syslog, int Cef) Severity(ExportItem item)
    {
        if (item.Security is { } security)
        {
            return security.Name switch
            {
                SecurityEvent.WafUnavailable => (2, 9),
                "signin.locked-out" => (4, 6),
                SecurityEvent.Test => (6, 1),
                _ => (5, 3),
            };
        }

        return item.Request?.Event switch
        {
            WafEventKind.FailClosed => (2, 9),
            WafEventKind.AttackBlocked => (4, 7),
            WafEventKind.RuleBlocked or WafEventKind.BodyTooLarge or WafEventKind.RateLimited or WafEventKind.Banned or WafEventKind.ChallengeFailed
                or WafEventKind.ContractRefused or WafEventKind.TokenRefused or WafEventKind.GraphQlRefused => (4, 5),
            WafEventKind.ChallengePassed => (6, 1),
            null => (6, 1),
            _ => (5, 3), // detected, logged, challenged, below the threshold
        };
    }

    /// <summary>The syslog MSGID: the event, at most 32 printable ASCII characters.</summary>
    public static string MessageId(ExportItem item)
    {
        var id = item.Security?.Name ?? (item.Request is { } request ? (request.Event?.ToString()) ?? request.Action.ToString() : "-");
        return HeaderField(id, MaxMessageId);
    }

    /// <summary>A syslog HOSTNAME: printable ASCII without spaces, at most 255 characters.</summary>
    public static string HostName(string name) => HeaderField(name, MaxHostName);

    private static DateTimeOffset Timestamp(ExportItem item) => item.Request?.Timestamp ?? item.Security?.Timestamp ?? DateTimeOffset.UnixEpoch;

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    /// <summary>The attack category and the IP list of a request, from its classification.</summary>
    private static (string? Category, string? List) Reason(RequestLogEntry request)
    {
        var (kind, name) = TrafficClassifier.Classify(request, failed: false);
        var attack = request.Event is WafEventKind.AttackBlocked or WafEventKind.AttackDetected;
        return (attack && name.Length > 0 ? name : null, kind == TrafficKind.IpListBlocked && name.Length > 0 ? name : null);
    }

    private static string HeaderField(string? value, int max)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "-";
        }

        var builder = new StringBuilder(Math.Min(value.Length, max));
        foreach (var c in value)
        {
            if (builder.Length == max)
            {
                break;
            }

            builder.Append(c is > (char)32 and < (char)127 ? c : '-');
        }

        return builder.ToString();
    }

    private static void Optional(Utf8JsonWriter json, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            json.WriteString(name, value);
        }
    }

    /// <summary>"AttackBlocked" → "Attack blocked".</summary>
    private static string Words(string pascal)
    {
        var builder = new StringBuilder(pascal.Length + 4);
        for (var i = 0; i < pascal.Length; i++)
        {
            var c = pascal[i];
            if (i > 0 && char.IsUpper(c))
            {
                builder.Append(' ').Append(char.ToLowerInvariant(c));
            }
            else
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }

    private static string Cap(string value, int max) => value.Length <= max ? value : value[..max];

    /// <summary>A CEF header field: backslash and pipe escaped, no line breaks.</summary>
    private static string CefHeader(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);

    /// <summary>Appends <c>key=value</c> (value escaped: backslash, equals sign, line breaks); nothing for an empty value.</summary>
    private static void Extension(StringBuilder extension, string key, string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        if (extension.Length > 0)
        {
            extension.Append(' ');
        }

        extension.Append(key).Append('=');
        foreach (var c in value)
        {
            _ = c switch
            {
                '\\' => extension.Append("\\\\"),
                '=' => extension.Append("\\="),
                '\r' => extension.Append("\\r"),
                '\n' => extension.Append("\\n"),
                _ => extension.Append(c),
            };
        }
    }

    /// <summary>A CEF custom field and its label (e.g. <c>cs1=web cs1Label=route</c>); nothing for an empty value.</summary>
    private static void Custom(StringBuilder extension, string key, string label, string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        Extension(extension, key, value);
        Extension(extension, key + "Label", label);
    }
}
