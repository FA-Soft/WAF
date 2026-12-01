using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.DetectionTests;

/// <summary>The value ends up where the placement says, encoded as a client sends it.</summary>
public class RequestFactoryTests
{
    private const string SqlInjection = "1' OR '1'='1";

    private static readonly AttackDetector Detector = new(DetectionRun.Settings());

    [Theory]
    [InlineData(Placement.Path, RequestLocation.Path)]
    [InlineData(Placement.Query, RequestLocation.QueryString)]
    [InlineData(Placement.Cookie, RequestLocation.Cookie)]
    [InlineData(Placement.Form, RequestLocation.Body)]
    [InlineData(Placement.Json, RequestLocation.Body)]
    public void Attack_is_found_where_it_was_placed(Placement placement, RequestLocation expected)
    {
        var placed = RequestFactory.Build(placement, SqlInjection)!;

        var finding = Detector.Inspect(placed.Request, placed.Body);

        Assert.Equal(AttackCategory.SqlInjection, finding?.Category);
        Assert.Equal(expected, finding?.Location);
    }

    [Fact]
    public void Path_is_decoded_like_kestrel_except_slashes()
    {
        var placed = RequestFactory.Build(Placement.Path, "../a b")!;

        Assert.Equal("/p/..%2Fa b", placed.Request.Path);
    }

    [Fact]
    public void Query_is_percent_encoded_once()
    {
        var placed = RequestFactory.Build(Placement.Query, "a&b=%41")!;

        Assert.Equal("page=2&q=a%26b%3D%2541", placed.Request.QueryString);
    }

    [Fact]
    public void Custom_header_carries_the_value_and_the_browser_headers_stay()
    {
        var placed = RequestFactory.Build(Placement.Header, SqlInjection)!;

        Assert.Equal(SqlInjection, placed.Request.GetHeader(RequestFactory.CustomHeader));
        Assert.StartsWith("Mozilla/5.0", placed.Request.GetHeader("User-Agent"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Placement.Header, "a\r\nb")]
    [InlineData(Placement.UserAgent, "café")]
    [InlineData(Placement.RawHeader, "no colon here")]
    public void Values_kestrel_would_refuse_in_a_header_are_not_applicable(Placement placement, string value) =>
        Assert.Null(RequestFactory.Build(placement, value));

    [Fact]
    public void Raw_header_line_sets_that_header()
    {
        var placed = RequestFactory.Build(Placement.RawHeader, "Accept-Language: nl-BE,nl;q=0.9")!;

        Assert.Equal("nl-BE,nl;q=0.9", placed.Request.GetHeader("Accept-Language"));
    }

    [Fact]
    public void Multipart_body_holds_the_value_in_a_form_field()
    {
        var placed = RequestFactory.Build(Placement.Multipart, "hello")!;

        Assert.StartsWith("multipart/form-data; boundary=", placed.Body!.ContentType, StringComparison.Ordinal);
        Assert.Contains("name=\"comment\"\r\n\r\nhello\r\n", Encoding.UTF8.GetString(placed.Body.Content.Span), StringComparison.Ordinal);
        Assert.Equal("POST", placed.Request.Method);
    }
}
