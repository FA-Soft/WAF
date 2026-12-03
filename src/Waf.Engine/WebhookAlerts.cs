using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace FASoft.Waf.Engine;

/// <summary>The kinds of alerts a webhook can receive (step 76.2); stored as their names.</summary>
public static class AlertKinds
{
    /// <summary>The WAF went fail-closed, and back.</summary>
    public const string FailClosed = "fail-closed";

    /// <summary>A certificate expires within 14 days, or Let's Encrypt could not obtain or renew it.</summary>
    public const string Certificate = "certificate";

    /// <summary>Unusual traffic (the notices of the traffic counts), and its end.</summary>
    public const string Traffic = "traffic";

    /// <summary>An admin signed in from an address not seen for that account before, or an account was locked out.</summary>
    public const string SignIn = "sign-in";

    /// <summary>The high-availability pair is out of sync or out of contact for more than 5 minutes, and back.</summary>
    public const string HighAvailability = "high-availability";

    /// <summary>
    /// API discovery (step 82): a new endpoint on a route whose API is marked stable, or a call without credentials that
    /// an endpoint answered although it normally gets them.
    /// </summary>
    public const string ApiDiscovery = "api-discovery";

    public static IReadOnlyList<string> All { get; } = [FailClosed, Certificate, Traffic, SignIn, HighAvailability, ApiDiscovery];
}

/// <summary>How serious an alert is.</summary>
public enum AlertSeverity
{
    /// <summary>Something that was wrong is fine again.</summary>
    Resolved,

    Info,

    Warning,

    Critical,
}

/// <summary>An alert for the webhooks (step 76.2).</summary>
/// <param name="Kind">One of <see cref="AlertKinds"/>: what the webhook chose to receive.</param>
/// <param name="Name">What happened exactly, e.g. <c>waf.unavailable</c>, <c>certificate.expiring</c>.</param>
/// <param name="Severity">How serious.</param>
/// <param name="Title">One line, e.g. "The WAF is unavailable".</param>
/// <param name="Text">What happened and what to do, in a few sentences.</param>
/// <param name="Time">When it happened.</param>
/// <param name="Facts">Details as name and value, e.g. the host name and the days left.</param>
public sealed record Alert(string Kind, string Name, AlertSeverity Severity, string Title, string Text, DateTimeOffset Time, IReadOnlyList<KeyValuePair<string, string>> Facts);

/// <summary>
/// The bodies of the webhook messages: plain JSON, Microsoft Teams (an Adaptive Card, as a Workflows webhook expects it) or
/// Slack (an incoming webhook's text and blocks), and the HMAC-SHA256 signature over a timestamp and the body.
/// </summary>
public static class WebhookPayloads
{
    /// <summary>The header with the signature: <c>sha256=</c> and the hex HMAC-SHA256 of <c>timestamp + "." + body</c>.</summary>
    public const string SignatureHeader = "X-WAF-Signature";

    /// <summary>The header with the timestamp (Unix seconds) that is signed with the body.</summary>
    public const string TimestampHeader = "X-WAF-Timestamp";

    /// <summary>The header with the alert's name, e.g. <c>waf.unavailable</c>.</summary>
    public const string EventHeader = "X-WAF-Event";

    /// <summary>The header with an id per alert, the same for every attempt (to recognise a repeated delivery).</summary>
    public const string DeliveryHeader = "X-WAF-Delivery";

    private static readonly JsonWriterOptions Options = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>The body for <paramref name="format"/> (<c>json</c>, <c>teams</c> or <c>slack</c>), UTF-8.</summary>
    public static byte[] Build(Alert alert, string format, string gateway)
    {
        ArgumentNullException.ThrowIfNull(alert);
        var buffer = new ArrayBufferWriter<byte>(1024);
        using (var json = new Utf8JsonWriter(buffer, Options))
        {
            switch (format)
            {
                case "teams":
                    Teams(json, alert, gateway);
                    break;
                case "slack":
                    Slack(json, alert, gateway);
                    break;
                default:
                    Plain(json, alert, gateway);
                    break;
            }
        }

        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>The value of <see cref="SignatureHeader"/>: <c>sha256=</c> and the lower-case hex HMAC-SHA256.</summary>
    public static string Signature(string secret, long timestamp, ReadOnlySpan<byte> body)
    {
        ArgumentNullException.ThrowIfNull(secret);
        var prefix = Encoding.UTF8.GetBytes(timestamp.ToString(CultureInfo.InvariantCulture) + ".");
        var signed = new byte[prefix.Length + body.Length];
        prefix.CopyTo(signed, 0);
        body.CopyTo(signed.AsSpan(prefix.Length));
        return "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), signed));
    }

    private static string Severity(AlertSeverity severity) => severity.ToString().ToLowerInvariant();

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static void Plain(Utf8JsonWriter json, Alert alert, string gateway)
    {
        json.WriteStartObject();
        json.WriteString("alert", alert.Name);
        json.WriteString("kind", alert.Kind);
        json.WriteString("severity", Severity(alert.Severity));
        json.WriteString("title", alert.Title);
        json.WriteString("text", alert.Text);
        json.WriteString("time", Time(alert.Time));
        json.WriteString("gateway", gateway);
        json.WriteStartObject("facts");
        foreach (var (name, value) in alert.Facts)
        {
            json.WriteString(name, value);
        }

        json.WriteEndObject();
        json.WriteEndObject();
    }

    /// <summary>A message with an Adaptive Card, as the "When a Teams webhook request is received" workflow posts it.</summary>
    private static void Teams(Utf8JsonWriter json, Alert alert, string gateway)
    {
        json.WriteStartObject();
        json.WriteString("type", "message");
        json.WriteStartArray("attachments");
        json.WriteStartObject();
        json.WriteString("contentType", "application/vnd.microsoft.card.adaptive");
        json.WriteNull("contentUrl");
        json.WriteStartObject("content");
        json.WriteString("$schema", "http://adaptivecards.io/schemas/adaptive-card.json");
        json.WriteString("type", "AdaptiveCard");
        json.WriteString("version", "1.4");
        json.WriteStartArray("body");

        json.WriteStartObject();
        json.WriteString("type", "TextBlock");
        json.WriteString("text", alert.Title);
        json.WriteString("weight", "Bolder");
        json.WriteString("size", "Medium");
        json.WriteString("color", alert.Severity switch
        {
            AlertSeverity.Critical => "Attention",
            AlertSeverity.Warning => "Warning",
            AlertSeverity.Resolved => "Good",
            _ => "Default",
        });
        json.WriteBoolean("wrap", true);
        json.WriteEndObject();

        json.WriteStartObject();
        json.WriteString("type", "TextBlock");
        json.WriteString("text", alert.Text);
        json.WriteBoolean("wrap", true);
        json.WriteEndObject();

        json.WriteStartObject();
        json.WriteString("type", "FactSet");
        json.WriteStartArray("facts");
        foreach (var (name, value) in alert.Facts.Prepend(new("Gateway", gateway)).Append(new("Time", Time(alert.Time))))
        {
            json.WriteStartObject();
            json.WriteString("title", name);
            json.WriteString("value", value);
            json.WriteEndObject();
        }

        json.WriteEndArray();
        json.WriteEndObject();

        json.WriteEndArray();
        json.WriteEndObject();
        json.WriteEndObject();
        json.WriteEndArray();
        json.WriteEndObject();
    }

    /// <summary>A Slack incoming-webhook message: a text (for notifications) and blocks.</summary>
    private static void Slack(Utf8JsonWriter json, Alert alert, string gateway)
    {
        var icon = alert.Severity switch
        {
            AlertSeverity.Critical => ":red_circle:",
            AlertSeverity.Warning => ":warning:",
            AlertSeverity.Resolved => ":white_check_mark:",
            _ => ":information_source:",
        };
        json.WriteStartObject();
        json.WriteString("text", $"{icon} {Mrkdwn(alert.Title)} ({Mrkdwn(gateway)})");
        json.WriteStartArray("blocks");

        json.WriteStartObject();
        json.WriteString("type", "section");
        json.WriteStartObject("text");
        json.WriteString("type", "mrkdwn");
        json.WriteString("text", $"{icon} *{Mrkdwn(alert.Title)}*\n{Mrkdwn(alert.Text)}");
        json.WriteEndObject();
        json.WriteEndObject();

        if (alert.Facts.Count > 0)
        {
            json.WriteStartObject();
            json.WriteString("type", "section");
            json.WriteStartArray("fields");
            foreach (var (name, value) in alert.Facts.Take(10)) // Slack shows at most 10 fields
            {
                json.WriteStartObject();
                json.WriteString("type", "mrkdwn");
                json.WriteString("text", $"*{Mrkdwn(name)}*\n{Mrkdwn(value)}");
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }

        json.WriteStartObject();
        json.WriteString("type", "context");
        json.WriteStartArray("elements");
        json.WriteStartObject();
        json.WriteString("type", "mrkdwn");
        json.WriteString("text", $"{Mrkdwn(gateway)} · {Time(alert.Time)}");
        json.WriteEndObject();
        json.WriteEndArray();
        json.WriteEndObject();

        json.WriteEndArray();
        json.WriteEndObject();
    }

    /// <summary>Slack's three control characters escaped, so a value cannot make a link or a mention.</summary>
    private static string Mrkdwn(string text) =>
        text.Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal);
}
