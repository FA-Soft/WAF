using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Proxy;
using FASoft.Waf.UnitTests.Engine;
using Microsoft.AspNetCore.Http;

namespace FASoft.Waf.UnitTests.Detection;

/// <summary>Step 84: the evasion tricks and new categories GoTestWAF found gaps in, each on its own.</summary>
public sealed class EvasionTests
{
    private static readonly AttackDetector Detector = new(new AttackDetectionSettings());

    private static AttackFinding? Query(string rawQuery) => Detector.Inspect(new FakeRequest { QueryString = "?" + rawQuery });

    private static AttackFinding? Form(string body) =>
        Detector.Inspect(new FakeRequest { Method = "POST" }, new RequestBody("application/x-www-form-urlencoded", Encoding.UTF8.GetBytes(body)));

    [Theory]
    [InlineData("%C0%AE%C0%AE%C0%AF%C0%AE%C0%AE%C0%AFetc%C0%AFpasswd", "../../etc/passwd")] // overlong UTF-8
    [InlineData("-1 /*!%55NiOn*/%20/*!50000%53eLEct*/ 1", "-1 union select 1")] // MySQL versioned comments
    [InlineData("j&#X41vascript:alert(1)", "javascript:alert(1)")] // a reference without ';'
    [InlineData("&lt;svg/onload&equals;alert&lpar;1&rpar;&gt;", "<svg/onload=alert(1)>")] // HTML5 names
    [InlineData("java%e2%80%8bscript:%ef%bb%bfalert(1)", "javascript:alert(1)")] // zero-width space and byte-order mark
    [InlineData("cat${IFS}/etc/passwd;echo$IFS$9x", "cat /etc/passwd;echo x")]
    [InlineData("\"autof<x>ocus o<x>nfocus=alert<x>(1)", "\"autofocus onfocus=alert(1)")]
    [InlineData("a/*unterminated<script>", "a/*unterminated<script>")] // not a comment: would hide the rest
    public void The_normalizer_undoes_the_tricks(string raw, string expected) =>
        Assert.Equal(expected, InputNormalizer.Normalize(raw));

    [Theory]
    [InlineData("q=(&(uid=admin)(!(&(1=0)(userPassword=q))))", AttackCategory.LdapInjection)]
    [InlineData("q=*)(|(objectclass=*))", AttackCategory.LdapInjection)]
    [InlineData("q=userPassword:2.5.13.18:=123", AttackCategory.LdapInjection)]
    [InlineData("q=%0D%0ARCPT%20TO:%20x@evil.example%0D%0A", AttackCategory.MailInjection)]
    [InlineData("q=%0D%0AA1%20FETCH%201", AttackCategory.MailInjection)]
    [InlineData("q=%0D%0AQUIT%0D%0A", AttackCategory.MailInjection)]
    [InlineData("q=%E5%98%8DSet-Cookie:%20x=1", AttackCategory.HeaderInjection)] // 嘍: a CR in Latin-1 servers
    public void New_categories_and_tricks_are_found(string query, AttackCategory category) =>
        Assert.Equal(category, Query(query)?.Category);

    [Fact]
    public void A_server_side_include_is_found_also_when_another_category_matches_first() =>
        Assert.Contains(Detector.Analyze(new FakeRequest { QueryString = "?q=%3C!--%23exec%20cmd=%22id%22--%3E" }).Findings,
            f => f is { Category: AttackCategory.ServerSideInclude, SignatureId: "ssi-directive" });

    [Fact]
    public void Padding_and_binary_data_are_not_decoded_as_base64() =>
        Assert.Null(Query("q=" + new string('A', 4096)));

    [Theory]
    [InlineData("q=Hello%0D%0AQuit%20smoking%20today")] // a line that starts with "quit" in a text
    [InlineData("q=(a%26b)")]
    [InlineData("q=See%20RFC%205321%20(SMTP)%3A%20MAIL%20FROM")]
    [InlineData("filter[status]=open&sort=-name&page=2")]
    [InlineData("q=O%27Brien%20%26%20Sons")]
    public void Normal_values_are_not_taken_for_the_new_categories(string query) => Assert.Null(Query(query));

    [Fact]
    public void Base64_of_an_attack_is_found_and_base64_of_normal_text_or_tokens_is_not()
    {
        static string B64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=');

        var finding = Query("q=" + B64("' UNION SELECT password FROM users--"));
        Assert.Equal(AttackCategory.SqlInjection, finding?.Category);
        Assert.StartsWith("base64: ", finding!.Snippet, StringComparison.Ordinal);
        Assert.NotNull(Query("q=" + B64("\r\nQUIT\r\n"))); // short: 11 characters
        Assert.NotNull(Form("x=" + B64("<script>alert(1)</script>").Replace("+", "%2B", StringComparison.Ordinal)));

        Assert.Null(Query("q=" + B64("Hello, this is a perfectly normal note about the order.")));
        Assert.Null(Query("state=" + B64("{\"returnUrl\":\"/account\",\"nonce\":\"8f2c1a\"}")));
        Assert.Null(Query("sid=c2Vzc2lvbi1pZC0yMDI2LTEyLTAz&token=" + Convert.ToBase64String(new byte[] { 0x8f, 0x01, 0xfe, 0x42, 0x00, 0x99, 0x13, 0x37, 0xc4 })));
        Assert.Null(Query("word=administrators"));

        // Off for a route: the decoded text is not inspected.
        var off = BodyInspectionPolicy.For(new AttackDetectionSettings(), new FASoft.Waf.Core.Routing.RouteInspectionOptions { InspectBase64 = false });
        Assert.Null(Detector.Inspect(new FakeRequest { QueryString = "?q=" + B64("' UNION SELECT password FROM users--") }, null, off));
    }

    [Fact]
    public void An_attack_split_at_an_unencoded_ampersand_is_found_in_the_whole_query_or_form()
    {
        Assert.Equal(AttackCategory.CrossSiteScripting, Query("x=&gt;+src+onerror=confirm&amp;lpar;1&amp;rpar;&lt;")?.Category);
        Assert.Equal(AttackCategory.LdapInjection, Query("x=%28&%28uid=admin%29%28%21%28&%281=0%29%29%29")?.Category);
        Assert.Equal(AttackCategory.CommandInjection, Form("cmd=127.0.0.1 && ls /etc")?.Category);
    }

    [Fact]
    public void A_utf7_xml_document_is_read_as_utf7()
    {
        const string Xml = "<?xml version=\"1.0\" encoding=\"UTF-7\"?>\n+ADwAIQ-DOCTYPE foo+AFs +ADwAIQ-ENTITY xxe SYSTEM +ACI-http://example.net/x+ACI +AD4AXQA+";
        var finding = Detector.Inspect(new FakeRequest { Method = "POST" }, new RequestBody("application/xml", Encoding.UTF8.GetBytes(Xml)));
        Assert.Equal(AttackCategory.XmlExternalEntity, finding?.Category);
        Assert.Equal("<!DOCTYPE foo[ <!ENTITY", BodyContent.DecodeUtf7("+ADwAIQ-DOCTYPE foo+AFs +ADwAIQ-ENTITY"));
    }

    [Fact]
    public async Task The_end_of_a_body_larger_than_the_limit_is_read_and_inspected()
    {
        var padding = new string('A', 100 * 1024);
        var bytes = Encoding.UTF8.GetBytes("x=" + padding + "%27%20UNION%20SELECT%20password%20FROM%20users");
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.ContentLength = bytes.Length;
        context.Request.Body = new MemoryStream(bytes);

        var body = (await RequestBodyReader.ReadAsync(context.Request, 64 * 1024, CancellationToken.None))!;
        Assert.True(body.IsTruncated);
        Assert.Equal(AttackDetector.TailBytes, body.Tail.Length);
        Assert.Equal(0, context.Request.Body.Position); // rewound for the proxy

        var finding = Detector.Inspect(new FakeRequest { Method = "POST" }, body);
        Assert.Equal(AttackCategory.SqlInjection, finding?.Category);
        Assert.Null(Detector.Inspect(new FakeRequest { Method = "POST" }, body with { Tail = default })); // the first part alone hides it
    }

    [Fact]
    public void A_configuration_of_version_3_gets_the_new_categories_in_log_only_mode()
    {
        var detection = GatewayConfigurationJson.Parse("""{ "SchemaVersion": 3 }""").Configuration!.Settings.AttackDetection;
        Assert.Equal(
            (DetectionMode.LogOnly, DetectionMode.LogOnly, DetectionMode.LogOnly, DetectionMode.Block),
            (detection.LdapInjection, detection.MailInjection, detection.ServerSideInclude, detection.ServerSideRequestForgery));
        Assert.Equal(DetectionMode.Block, new AttackDetectionSettings().LdapInjection); // a new installation blocks
    }
}
