using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FASoft.Waf.Engine;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Step 76.2: the webhook bodies (JSON, Teams, Slack) and their signature.</summary>
public sealed class WebhookPayloadsTests
{
    private static readonly Alert Expiring = new(
        AlertKinds.Certificate, "certificate.expiring", AlertSeverity.Warning, "The certificate for <shop> & co expires in 9 days",
        "After 2026-12-11 browsers refuse the site.", new DateTimeOffset(2026, 12, 2, 10, 0, 0, TimeSpan.Zero),
        [new("Host", "shop.example.com"), new("Days left", "9")]);

    private static JsonElement Parse(byte[] body) => JsonDocument.Parse(body).RootElement.Clone();

    [Fact]
    public void Plain_json_has_the_alert_its_facts_and_the_gateway()
    {
        var root = Parse(WebhookPayloads.Build(Expiring, "json", "gw1"));

        Assert.Equal("certificate.expiring", root.GetProperty("alert").GetString());
        Assert.Equal("certificate", root.GetProperty("kind").GetString());
        Assert.Equal("warning", root.GetProperty("severity").GetString());
        Assert.Equal("2026-12-02T10:00:00Z", root.GetProperty("time").GetString());
        Assert.Equal("gw1", root.GetProperty("gateway").GetString());
        Assert.Equal("shop.example.com", root.GetProperty("facts").GetProperty("Host").GetString());
        Assert.Equal("9", root.GetProperty("facts").GetProperty("Days left").GetString());
    }

    [Fact]
    public void Teams_gets_an_adaptive_card_with_the_facts()
    {
        var root = Parse(WebhookPayloads.Build(Expiring, "teams", "gw1"));

        Assert.Equal("message", root.GetProperty("type").GetString());
        var attachment = root.GetProperty("attachments")[0];
        Assert.Equal("application/vnd.microsoft.card.adaptive", attachment.GetProperty("contentType").GetString());
        var card = attachment.GetProperty("content");
        Assert.Equal("AdaptiveCard", card.GetProperty("type").GetString());
        var body = card.GetProperty("body");
        Assert.Equal(Expiring.Title, body[0].GetProperty("text").GetString());
        Assert.Equal("Warning", body[0].GetProperty("color").GetString());
        var facts = body[2].GetProperty("facts").EnumerateArray().Select(f => (f.GetProperty("title").GetString(), f.GetProperty("value").GetString())).ToList();
        Assert.Contains(("Gateway", "gw1"), facts);
        Assert.Contains(("Host", "shop.example.com"), facts);
    }

    [Fact]
    public void Slack_gets_text_and_blocks_with_its_control_characters_escaped()
    {
        var root = Parse(WebhookPayloads.Build(Expiring, "slack", "gw1"));

        Assert.Equal(":warning: The certificate for &lt;shop&gt; &amp; co expires in 9 days (gw1)", root.GetProperty("text").GetString());
        var blocks = root.GetProperty("blocks");
        Assert.Contains("*The certificate for &lt;shop&gt; &amp; co expires in 9 days*", blocks[0].GetProperty("text").GetProperty("text").GetString(), StringComparison.Ordinal);
        Assert.Equal("*Host*\nshop.example.com", blocks[1].GetProperty("fields")[0].GetProperty("text").GetString());
        Assert.Equal("context", blocks[2].GetProperty("type").GetString());
    }

    [Fact]
    public void The_signature_is_the_hmac_sha256_of_timestamp_dot_body_with_the_secret()
    {
        var body = WebhookPayloads.Build(Expiring, "json", "gw1");
        var expected = "sha256=" + Convert.ToHexStringLower(
            HMACSHA256.HashData(Encoding.UTF8.GetBytes("s3cret"), (byte[])[.. Encoding.UTF8.GetBytes("1796206530."), .. body]));

        Assert.Equal(expected, WebhookPayloads.Signature("s3cret", 1796206530, body));
        Assert.NotEqual(expected, WebhookPayloads.Signature("other", 1796206530, body));
        Assert.NotEqual(expected, WebhookPayloads.Signature("s3cret", 1796206531, body));
    }

    [Fact]
    public void Resolved_and_critical_alerts_have_their_colour_and_icon()
    {
        var down = Expiring with { Severity = AlertSeverity.Critical };
        var back = Expiring with { Severity = AlertSeverity.Resolved };

        Assert.Equal("Attention", Parse(WebhookPayloads.Build(down, "teams", "gw1")).GetProperty("attachments")[0].GetProperty("content").GetProperty("body")[0].GetProperty("color").GetString());
        Assert.Equal("Good", Parse(WebhookPayloads.Build(back, "teams", "gw1")).GetProperty("attachments")[0].GetProperty("content").GetProperty("body")[0].GetProperty("color").GetString());
        Assert.StartsWith(":red_circle:", Parse(WebhookPayloads.Build(down, "slack", "gw1")).GetProperty("text").GetString(), StringComparison.Ordinal);
        Assert.Equal("resolved", Parse(WebhookPayloads.Build(back, "json", "gw1")).GetProperty("severity").GetString());
    }
}
