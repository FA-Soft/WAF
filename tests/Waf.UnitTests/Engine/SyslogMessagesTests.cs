using System.Text;
using System.Text.Json;
using FASoft.Waf.Engine;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Step 76: the syslog messages of the event export (RFC 5424 with a JSON or CEF body) and the filters.</summary>
public sealed class SyslogMessagesTests
{
    private static readonly DateTimeOffset Time = new(2026, 12, 2, 10, 15, 30, 123, TimeSpan.Zero);

    private static RequestLogEntry Attack() => new(
        Time, "81.82.83.84", "POST", "www.example.com", "/login", "website", RequestAction.Blocked, WafEventKind.AttackBlocked, "941100",
        "CrossSiteScripting in Body field 'q': <script>alert('secret-token')</script>", null, 403, 12.34, Country: "BE", Score: 9,
        Findings: "secret-finding");

    private static RequestLogEntry Forwarded() => new(
        Time, "10.0.0.7", "GET", "www.example.com", "/", "website", RequestAction.Forwarded, null, null, null, "http://10.0.0.5:8080/", 200, 3.2);

    private static string Text(byte[] bytes) => Encoding.UTF8.GetString(bytes);

    /// <summary>The body after the RFC 5424 header (seven fields separated by spaces).</summary>
    private static string Body(string message)
    {
        var index = 0;
        for (var i = 0; i < 7; i++)
        {
            index = message.IndexOf(' ', index) + 1;
        }

        return message[index..];
    }

    [Fact]
    public void The_header_follows_rfc_5424_with_facility_local0_and_the_event_as_message_id()
    {
        var message = Text(SyslogMessages.Build(new ExportItem(Attack(), null), ExportFormat.Json, "gw 1", 58));

        // <PRI> = local0 (16) * 8 + warning (4) = 132; the host name without spaces; no structured data.
        Assert.StartsWith("<132>1 2026-12-02T10:15:30.123Z gw-1 wafgateway - AttackBlocked - {", message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_json_body_has_the_fields_of_the_request_and_never_its_detail_or_findings()
    {
        var message = Text(SyslogMessages.Build(new ExportItem(Attack(), null), ExportFormat.Json, "gw1", 58));
        using var json = JsonDocument.Parse(Body(message));
        var root = json.RootElement;

        Assert.Equal("2026-12-02T10:15:30.123Z", root.GetProperty("time").GetString());
        Assert.Equal("gw1", root.GetProperty("gateway").GetString());
        Assert.Equal("request", root.GetProperty("type").GetString());
        Assert.Equal("AttackBlocked", root.GetProperty("event").GetString());
        Assert.Equal("Blocked", root.GetProperty("action").GetString());
        Assert.Equal(403, root.GetProperty("status").GetInt32());
        Assert.Equal("81.82.83.84", root.GetProperty("clientIp").GetString());
        Assert.Equal("BE", root.GetProperty("country").GetString());
        Assert.Equal("POST", root.GetProperty("method").GetString());
        Assert.Equal("www.example.com", root.GetProperty("host").GetString());
        Assert.Equal("/login", root.GetProperty("path").GetString());
        Assert.Equal("website", root.GetProperty("route").GetString());
        Assert.Equal("941100", root.GetProperty("rule").GetString());
        Assert.Equal("CrossSiteScripting", root.GetProperty("category").GetString());
        Assert.Equal(9, root.GetProperty("score").GetInt32());
        Assert.Equal(58, root.GetProperty("configVersion").GetInt64());

        Assert.DoesNotContain("secret", message, StringComparison.Ordinal);
        Assert.DoesNotContain("script>", message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_cef_body_has_an_escaped_header_and_extension()
    {
        var entry = Attack() with { Path = "/a|b=c\\d", RouteName = "web|site" };
        var message = Text(SyslogMessages.Build(new ExportItem(entry, null), ExportFormat.Cef, "gw1", 58));
        var body = Body(message);

        Assert.StartsWith($"CEF:0|FA-Soft|WAF Gateway|{FASoft.Waf.Core.ProductInfo.Version}|AttackBlocked|Attack blocked (CrossSiteScripting)|7|", body, StringComparison.Ordinal);
        Assert.Contains("src=81.82.83.84", body, StringComparison.Ordinal);
        Assert.Contains("requestMethod=POST", body, StringComparison.Ordinal);
        Assert.Contains("dhost=www.example.com", body, StringComparison.Ordinal);
        Assert.Contains(@"request=/a|b\=c\\d", body, StringComparison.Ordinal);
        Assert.Contains("cs1=web|site cs1Label=route", body, StringComparison.Ordinal);
        Assert.Contains("cs2=941100 cs2Label=rule", body, StringComparison.Ordinal);
        Assert.Contains("cs3=CrossSiteScripting cs3Label=attackCategory", body, StringComparison.Ordinal);
        Assert.Contains("cn1=403 cn1Label=httpStatus", body, StringComparison.Ordinal);
        Assert.Contains("cn2=9 cn2Label=anomalyScore", body, StringComparison.Ordinal);
        Assert.Contains("cn3=58 cn3Label=configVersion", body, StringComparison.Ordinal);
        Assert.Contains("rt=" + Time.ToUnixTimeMilliseconds(), body, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", message, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', message);
    }

    [Fact]
    public void A_security_event_carries_the_user_and_summary_and_escapes_line_breaks()
    {
        var security = new SecurityEvent(Time, "signin.locked-out", "SignIn", "fau", "192.0.2.1", "Signed in failed\ntoo often: locked out.");

        var json = Text(SyslogMessages.Build(new ExportItem(null, security), ExportFormat.Json, "gw1", 0));
        var cef = Text(SyslogMessages.Build(new ExportItem(null, security), ExportFormat.Cef, "gw1", 0));

        Assert.StartsWith("<132>1 ", json, StringComparison.Ordinal); // warning
        Assert.Contains(" signin.locked-out - ", json, StringComparison.Ordinal);
        using var document = JsonDocument.Parse(Body(json));
        Assert.Equal("security", document.RootElement.GetProperty("type").GetString());
        Assert.Equal("fau", document.RootElement.GetProperty("user").GetString());
        Assert.Equal("SignIn", document.RootElement.GetProperty("category").GetString());
        Assert.False(document.RootElement.TryGetProperty("configVersion", out _));
        Assert.DoesNotContain('\n', json);

        Assert.Contains("|signin.locked-out|Signed in failed too often: locked out.|6|", cef, StringComparison.Ordinal);
        Assert.Contains(@"msg=Signed in failed\ntoo often: locked out.", cef, StringComparison.Ordinal);
        Assert.Contains("suser=fau", cef, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', cef);
    }

    [Theory]
    [InlineData(SecurityEvent.WafUnavailable, 2, 9)]
    [InlineData(SecurityEvent.WafAvailable, 5, 3)]
    [InlineData("config.saved", 5, 3)]
    public void Security_events_have_a_severity(string name, int syslog, int cef) =>
        Assert.Equal((syslog, cef), SyslogMessages.Severity(new ExportItem(null, new SecurityEvent(Time, name, "Gateway", null, null, "x"))));

    [Fact]
    public void A_forwarded_request_is_informational_and_a_fail_closed_one_critical()
    {
        Assert.Equal((6, 1), SyslogMessages.Severity(new ExportItem(Forwarded(), null)));
        var failClosed = Forwarded() with { Action = RequestAction.FailClosed, Event = WafEventKind.FailClosed, StatusCode = 503 };
        Assert.Equal((2, 9), SyslogMessages.Severity(new ExportItem(failClosed, null)));
        Assert.Equal("Forwarded", SyslogMessages.MessageId(new ExportItem(Forwarded(), null)));
    }

    [Fact]
    public void The_filters_include_each_other()
    {
        var detected = Forwarded() with { Event = WafEventKind.AttackDetected };

        Assert.False(ExportFilters.Accepts(ExportFilter.Security, Attack()));
        Assert.True(ExportFilters.Accepts(ExportFilter.Blocked, Attack()));
        Assert.True(ExportFilters.Accepts(ExportFilter.Blocked, detected));
        Assert.False(ExportFilters.Accepts(ExportFilter.Blocked, Forwarded()));
        Assert.True(ExportFilters.Accepts(ExportFilter.All, Forwarded()));
    }

    [Fact]
    public void Header_fields_are_printable_ascii_and_capped()
    {
        Assert.Equal("-", SyslogMessages.HostName(""));
        Assert.Equal("gw-n-d", SyslogMessages.HostName("gwén d"));
        var longName = new SecurityEvent(Time, new string('x', 40), "Gateway", null, null, "x");
        Assert.Equal(32, SyslogMessages.MessageId(new ExportItem(null, longName)).Length);
    }
}
