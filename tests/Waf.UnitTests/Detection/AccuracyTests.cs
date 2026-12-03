using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Detection;

/// <summary>Fewer false positives and fewer missed attacks in the detection corpus (after step 84), each on its own.</summary>
public sealed class AccuracyTests
{
    private static readonly AttackDetector Detector = new(new AttackDetectionSettings());

    private static AttackFinding? Value(string value) => Detector.InspectValue(value, RequestLocation.QueryString, "q");

    private static AttackFinding? Body(string contentType, string body) =>
        Detector.Inspect(new FakeRequest { Method = "POST" }, new RequestBody(contentType, Encoding.UTF8.GetBytes(body)));

    [Theory]
    [InlineData("admin'--")]
    [InlineData("admin'#")]
    [InlineData("admin'/*")]
    [InlineData("admin')--")]
    [InlineData("1 and 'a'='a'--")] // even quotes, but the comment runs to the end: a number field
    [InlineData("a\\'b'-- rest")] // an escaped quote makes the count unreliable
    [InlineData("admin';")]
    public void A_quote_and_a_comment_that_end_an_injected_string_are_found(string value) =>
        Assert.Equal(AttackSignatures.CommentTerminatorId, Value(value)?.SignatureId);

    [Theory]
    [InlineData("> Quote: \"It's the best\" -- a customer")]
    [InlineData("It's 'fine' -- really")]
    [InlineData("<p><a href=\"#top\">Back to top</a></p>")]
    [InlineData("<rect fill=\"#c00\"/>")]
    [InlineData("console.log(\"done\");")]
    [InlineData("let s = 'Hello ${name}';")]
    [InlineData("$('#main').hide();")]
    [InlineData("const css = { color: \"#fff\" };")]
    [InlineData("echo \"done\" # print the status")]
    public void Quotes_and_comments_in_text_and_code_are_not_taken_for_sql_injection(string value) =>
        Assert.Null(Value(value));

    [Theory]
    [InlineData("' or true--")]
    [InlineData("') or ('x')=('x")]
    [InlineData("' or ''-'")]
    [InlineData(" ORDER BY 3--")]
    [InlineData("1' ORDER BY 3")]
    [InlineData(" HAVING 1=1")]
    [InlineData(" OR x=x#")]
    [InlineData("IF(7423=7424) SELECT 7423 ELSE DROP FUNCTION xcjl--")]
    [InlineData(" RLIKE (SELECT (CASE WHEN (4346=4346) THEN 0x61 ELSE 0x28 END))")]
    [InlineData("RANDOMBLOB(500000000/2)")]
    [InlineData(" AND 5650=CONVERT(INT,(SELECT CHAR(113)+CHAR(106)))")]
    [InlineData("sleep(5)#")]
    public void More_sql_injection_probes_are_found(string value) =>
        Assert.Equal(AttackCategory.SqlInjection, Value(value)?.Category);

    [Theory]
    [InlineData("sleep(8 hours) is healthy")]
    [InlineData("Order by 5 pm for same-day delivery")]
    [InlineData("../ is the parent folder")]
    [InlineData("Tom & Jerry - the movie")]
    public void Prose_that_looks_like_a_probe_is_not_flagged(string value) => Assert.Null(Value(value));

    [Theory]
    [InlineData("%0Aid%0A")]
    [InlineData("%22%0A/usr/bin/id%0A%22")]
    [InlineData("%0a ping -i 30 127.0.0.1 %0a")]
    public void A_command_after_a_line_break_is_found(string value) =>
        Assert.Equal(AttackDetector.NewlineCommandSignatureId, Value(value)?.SignatureId);

    [Theory]
    [InlineData("\\n/bin/ls -al\\n")]
    [InlineData("\\nid\\n")]
    [InlineData(";id\\n")]
    [InlineData("& ping -n 30 127.0.0.1 &")]
    [InlineData(";netstat -a;")]
    [InlineData(";system('id')")]
    public void Other_command_injection_forms_are_found(string value) =>
        Assert.Equal(AttackCategory.CommandInjection, Value(value)?.Category);

    [Fact]
    public void A_line_break_in_a_body_counts_only_when_it_was_encoded_once_more_than_the_body_needs()
    {
        const string Form = "application/x-www-form-urlencoded";
        Assert.Equal(AttackCategory.HeaderInjection, Body(Form, "q=/%250d%250aSet-Cookie:crlf=injection")?.Category);
        Assert.Equal(AttackDetector.NewlineCommandSignatureId, Body(Form, "q=%250Aid%250A")?.SignatureId);
        Assert.Equal(AttackCategory.HeaderInjection, Body("application/json", """{"q":"/%0d%0aSet-Cookie:crlf=injection"}""")?.Category);

        // A text area: its line breaks are what the form or JSON carries anyway.
        Assert.Null(Body(Form, "q=Our+office%0D%0ALocation%3A+Brussels%0D%0Aid%0D%0A"));
        Assert.Null(Body("application/json", """{"q":"Our office\nLocation: Brussels\nid\n"}"""));
    }

    [Fact]
    public void Only_the_path_of_a_referer_is_checked_for_path_traversal()
    {
        static AttackFinding? Referer(string url) =>
            Detector.Inspect(new FakeRequest { Headers = { ["Referer"] = url } });

        Assert.Null(Referer("https://www.example.com/products/union-jack-flag?ref=../related"));
        Assert.Equal(AttackCategory.PathTraversal, Referer("https://www.example.com/../../etc/passwd?x=1")?.Category);
        Assert.Equal(AttackCategory.CrossSiteScripting, Referer("https://www.example.com/?q=<script>alert(1)</script>")?.Category);
    }

    [Theory]
    [InlineData("<foo><![CDATA[<]]>SCRIPT<![CDATA[>]]>alert('XSS');<![CDATA[<]]>/SCRIPT<![CDATA[>]]></foo>", AttackCategory.CrossSiteScripting)]
    [InlineData("<HTML xmlns:xss><?import namespace=\"xss\" implementation=\"http://evil.example/xss.htc\">", AttackCategory.CrossSiteScripting)]
    [InlineData("<SPAN DATASRC=#I DATAFLD=C DATAFORMATAS=HTML></SPAN>", AttackCategory.CrossSiteScripting)]
    [InlineData("<xsl:value-of select=\"php:function('passthru','ls -la')\"/>", AttackCategory.CommandInjection)]
    public void Xml_bodies_with_hidden_script_are_found(string xml, AttackCategory category) =>
        Assert.Equal(category, Body("application/xml", xml)?.Category);

    [Theory]
    [InlineData("<p>&lt;script&gt; tags are not allowed in comments.</p>")]
    [InlineData("<p>Use &#60;em&#62; for emphasis.</p>")]
    public void Escaped_tags_in_html_are_text(string html) => Assert.Null(Value(html));

    [Fact]
    public void Escaped_tags_without_html_around_them_are_still_decoded() =>
        Assert.Equal(AttackCategory.CrossSiteScripting, Value("&lt;script&gt;alert(1)&lt;/script&gt;")?.Category);

    [Theory]
    [InlineData("{{self}}")]
    [InlineData("{{ request }}")]
    [InlineData("{$smarty.version}")]
    [InlineData("${self.module.cache.util.os.system(\"id\")}")]
    [InlineData("{{['id']|filter('system')}}")]
    public void Template_probes_are_found(string value) =>
        Assert.Equal(AttackCategory.TemplateInjection, Value(value)?.Category);

    [Theory]
    [InlineData("etc/passwd")]
    [InlineData("C:\\inetpub\\wwwroot\\global.asa")]
    [InlineData("%25%5c..%25%5c..%25%5c..%25%5c..winnt/desktop.ini")]
    public void More_path_traversal_forms_are_found(string value) =>
        Assert.Equal(AttackCategory.PathTraversal, Value(value)?.Category);
}
