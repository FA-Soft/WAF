using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Detection;

/// <summary>Step 68: exclusions per location, name, signature and method.</summary>
public class NarrowExclusionTests
{
    private static AttackDetector Detector(params DetectionExclusion[] exclusions)
    {
        var settings = new AttackDetectionSettings();
        foreach (var exclusion in exclusions)
        {
            settings.Exclusions.Add(exclusion);
        }

        return new AttackDetector(settings);
    }

    private static DetectionExclusion Field(string path, string name, params string[] signatureIds)
    {
        var exclusion = new DetectionExclusion { PathPrefix = path };
        exclusion.Locations.Add(ExclusionLocation.Body);
        exclusion.Names.Add(name);
        foreach (var id in signatureIds)
        {
            exclusion.SignatureIds.Add(id);
        }

        return exclusion;
    }

    private static FakeRequest Post(string path = "/cms/editor") => new() { Method = "POST", Path = path };

    private static RequestBody Form(string form) => new("application/x-www-form-urlencoded", Encoding.UTF8.GetBytes(form));

    private static RequestBody Json(string json) => new("application/json", Encoding.UTF8.GetBytes(json));

    private static readonly string Script = Uri.EscapeDataString("<script>alert(1)</script>");

    [Fact]
    public void A_field_exclusion_allows_html_in_that_field_and_still_blocks_it_in_another()
    {
        var detector = Detector(Field("/cms/editor", "content"));

        Assert.Null(detector.Inspect(Post(), Form("content=" + Script + "&title=Hello")));
        var finding = detector.Inspect(Post(), Form("content=Hello&title=" + Script));
        Assert.Equal((AttackCategory.CrossSiteScripting, "title", false), (finding?.Category, finding?.Name, finding?.LogOnly));
        Assert.NotNull(detector.Inspect(Post("/blog/post"), Form("content=" + Script))); // only on its path
    }

    [Fact]
    public void A_field_exclusion_does_not_apply_to_the_query_or_a_header_of_the_same_name()
    {
        var detector = Detector(Field("/", "content"));
        var request = Post() with { QueryString = "content=" + Script };

        Assert.NotNull(detector.Inspect(request));
        var header = Post();
        header.Headers["Content"] = "<script>alert(1)</script>";
        Assert.NotNull(detector.Inspect(header));
    }

    [Fact]
    public void A_signature_exclusion_keeps_the_other_signatures_of_the_category()
    {
        var detector = Detector(Field("/", "content", "xss-script-tag"));

        Assert.Null(detector.Inspect(Post(), Form("content=" + Uri.EscapeDataString("<script>x</script>"))));
        var other = detector.Inspect(Post(), Form("content=" + Uri.EscapeDataString("<img src=x onerror=alert(1)>")));
        Assert.Equal("xss-event-handler-tag", other?.SignatureId);

        // A value with both: the excluded signature is skipped, the other still blocks.
        var both = detector.Analyze(Post(), Form("content=" + Uri.EscapeDataString("<script>x</script><img src=x onerror=alert(1)>")));
        Assert.True(both.Blocks);
        Assert.Equal("xss-event-handler-tag", both.Deciding!.SignatureId);
        Assert.Equal("xss-script-tag", Assert.Single(both.Skipped).Finding.SignatureId);
    }

    [Fact]
    public void Json_values_are_named_by_their_path_and_excluded_with_wildcards()
    {
        const string body = """{"items":[{"html":"ok"},{"html":"<script>x</script>","title":"<script>y</script>"}]}""";

        var found = Detector().Analyze(Post(), Json(body), BodyInspectionPolicy.Default, complete: true);
        Assert.Equal(["items[1].html", "items[1].title"], found.Findings.Select(f => f.Name));

        var detector = Detector(Field("/", "items[*].html"));
        var result = detector.Analyze(Post(), Json(body), BodyInspectionPolicy.Default, complete: true);
        Assert.Equal("items[1].title", Assert.Single(result.Findings).Name);
    }

    [Fact]
    public void Header_and_cookie_names_match_with_wildcards_case_insensitively()
    {
        var exclusion = new DetectionExclusion { PathPrefix = "/" };
        exclusion.Names.Add("X-Custom-*");
        exclusion.Names.Add("_ga*");
        var detector = Detector(exclusion);

        var request = Post();
        request.Headers["x-custom-filter"] = "' OR '1'='1";
        request.Headers["Cookie"] = "_ga_ABC=../../etc/passwd";
        Assert.Null(detector.Inspect(request));

        request.Headers["X-Other"] = "' OR '1'='1";
        Assert.Equal("X-Other", detector.Inspect(request)?.Name);
    }

    [Fact]
    public void A_method_limits_an_exclusion()
    {
        var exclusion = new DetectionExclusion { PathPrefix = "/cms" };
        exclusion.Methods.Add("POST");
        var detector = Detector(exclusion);

        Assert.Null(detector.Inspect(Post() with { QueryString = "q=" + Script }));
        Assert.NotNull(detector.Inspect(Post() with { Method = "GET", QueryString = "q=" + Script }));
    }

    [Fact]
    public void Old_exclusions_behave_as_before_and_can_be_explained()
    {
        var category = new DetectionExclusion { PathPrefix = "/cms" };
        category.Categories.Add(AttackCategory.CrossSiteScripting);
        var detector = Detector(category);
        var request = Post() with { QueryString = "a=" + Script + "&b=" + Uri.EscapeDataString("' OR '1'='1") };

        var result = detector.Analyze(request, null, BodyInspectionPolicy.Default, complete: true);
        Assert.Equal([AttackCategory.SqlInjection], result.Findings.Select(f => f.Category));
        Assert.Empty(result.Skipped); // switched off before inspecting

        var explained = detector.Analyze(request, null, BodyInspectionPolicy.Default, complete: true, explainExclusions: true);
        Assert.Equal(result.Findings, explained.Findings);
        var skipped = Assert.Single(explained.Skipped);
        Assert.Equal((AttackCategory.CrossSiteScripting, 0), (skipped.Finding.Category, skipped.ExclusionIndex));
    }

    [Theory]
    [InlineData("content", "content", true)]
    [InlineData("content", "CONTENT", true)]
    [InlineData("items[*].html", "items[12].html", true)]
    [InlineData("items[*].html", "items[1].title", false)]
    [InlineData("X-Custom-*", "x-custom-a", true)]
    [InlineData("_ga*", "_ga", true)]
    [InlineData("*", "anything", true)]
    [InlineData("a*b*c", "aXbYc", true)]
    [InlineData("a*b*c", "aXbY", false)]
    [InlineData("content", "content2", false)]
    public void Names_match_with_wildcards(string pattern, string name, bool matches) =>
        Assert.Equal(matches, AttackDetector.NameMatches(pattern, name));

    [Fact]
    public void Empty_filters_are_left_out_of_the_json()
    {
        var configuration = new GatewayConfiguration();
        configuration.Settings.AttackDetection.Exclusions.Add(new DetectionExclusion { PathPrefix = "/cms" });
        configuration.Settings.AttackDetection.Exclusions.Add(Field("/x", "content", "xss-script-tag"));

        var json = GatewayConfigurationJson.Serialize(configuration);
        var parsed = GatewayConfigurationJson.Parse(json);

        Assert.True(parsed.IsValid, string.Join("; ", parsed.Errors));
        Assert.Equal(1, CountOf(json, "\"Locations\""));
        Assert.Equal(1, CountOf(json, "\"Names\""));
        Assert.Equal(0, CountOf(json, "\"Methods\""));
        var field = parsed.Configuration!.Settings.AttackDetection.Exclusions[1];
        Assert.Equal((ExclusionLocation.Body, "content", "xss-script-tag"), (field.Locations[0], field.Names[0], field.SignatureIds[0]));
    }

    [Theory]
    [InlineData("names", " ", "a name must not be empty")]
    [InlineData("signatures", "XSS script", "a signature id has lower-case letters")]
    [InlineData("methods", "P O S T", "a method is a word")]
    public void Invalid_filters_are_rejected(string field, string value, string error)
    {
        var exclusion = new DetectionExclusion { PathPrefix = "/" };
        var list = field switch { "names" => exclusion.Names, "signatures" => exclusion.SignatureIds, _ => exclusion.Methods };
        list.Add(value);
        var configuration = new GatewayConfiguration();
        configuration.Settings.AttackDetection.Exclusions.Add(exclusion);

        Assert.Contains(GatewayConfigurationValidator.Validate(configuration), e => e.Contains(error, StringComparison.Ordinal));
    }

    private static int CountOf(string text, string part) => (text.Length - text.Replace(part, string.Empty, StringComparison.Ordinal).Length) / part.Length;
}
