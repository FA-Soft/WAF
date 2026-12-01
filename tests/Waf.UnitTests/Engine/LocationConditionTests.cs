using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using static FASoft.Waf.UnitTests.Engine.RuleBuilder;

namespace FASoft.Waf.UnitTests.Engine;

public class LocationConditionTests
{
    private static readonly DateTimeOffset LookedUp = new(2026, 11, 29, 0, 0, 0, TimeSpan.Zero);

    private static ClientLocation From(string? country, string? region = null, long? asn = null, bool proxy = false) =>
        new(country, Region: region, Asn: asn, IsProxy: proxy, LookedUpAt: LookedUp);

    private static bool Blocks(RuleCondition condition, ClientLocation? location) =>
        Compile(Rule("r", RuleAction.Block, 10, condition)).Evaluate(new FakeRequest { Location = location }).IsBlocked;

    private static RuleCondition Location(ConditionField field, ConditionOperator op, bool negate, bool matchUnknown, params string[] values)
    {
        var condition = negate ? WhenNot(field, op, values) : When(field, op, values);
        condition.MatchUnknownLocation = matchUnknown;
        return condition;
    }

    [Theory]
    [InlineData("CN", true)]
    [InlineData("RU", true)]
    [InlineData("BE", false)]
    [InlineData("cn", true)] // codes compare case-insensitively
    public void A_rule_on_countries_blocks_requests_from_them(string country, bool blocked)
    {
        Assert.Equal(blocked, Blocks(When(ConditionField.Country, ConditionOperator.Equals, "CN", "RU"), From(country)));
    }

    [Theory]
    [InlineData("BE", false)]
    [InlineData("NL", false)]
    [InlineData("US", true)]
    public void Only_these_countries_is_a_negated_condition(string country, bool blocked)
    {
        Assert.Equal(blocked, Blocks(WhenNot(ConditionField.Country, ConditionOperator.Equals, "BE", "NL"), From(country)));
    }

    [Theory]
    [InlineData(false, false, false)] // default: an unknown location does not match, nothing is blocked by mistake
    [InlineData(false, true, true)]   // strict: it matches
    [InlineData(true, false, false)]  // "only BE/NL": unknown passes by default, even though the condition is negated
    [InlineData(true, true, true)]    // "only BE/NL", strict: unknown is refused
    public void An_unknown_location_matches_only_when_the_condition_says_so(bool negate, bool matchUnknown, bool blocked)
    {
        var condition = Location(ConditionField.Country, ConditionOperator.Equals, negate, matchUnknown, "BE", "NL");

        Assert.Equal(blocked, Blocks(condition, null));
        Assert.Equal(blocked, Blocks(condition, From(null))); // looked up, but the service did not know the country
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void A_local_network_address_never_matches_a_location_condition(bool negate, bool matchUnknown)
    {
        Assert.False(Blocks(Location(ConditionField.Country, ConditionOperator.Equals, negate, matchUnknown, "BE"), ClientLocation.Local));
    }

    [Fact]
    public void Regions_compare_case_insensitively_and_with_every_text_operator()
    {
        Assert.True(Blocks(When(ConditionField.Region, ConditionOperator.Equals, "flanders"), From("BE", "Flanders")));
        Assert.True(Blocks(When(ConditionField.Region, ConditionOperator.StartsWith, "Noord"), From("NL", "Noord-Holland")));
        Assert.True(Blocks(When(ConditionField.Region, ConditionOperator.Regex, "^(Wallonia|Brussels)"), From("BE", "Brussels")));
        Assert.False(Blocks(When(ConditionField.Region, ConditionOperator.Equals, "Wallonia"), From("BE", "Flanders")));
    }

    [Fact]
    public void Networks_and_proxies_are_matched()
    {
        Assert.True(Blocks(When(ConditionField.Asn, ConditionOperator.Equals, "16509", "14618"), From("US", asn: 16509)));
        Assert.False(Blocks(When(ConditionField.Asn, ConditionOperator.Equals, "16509"), From("US", asn: 15169)));
        Assert.True(Blocks(When(ConditionField.IsProxy, ConditionOperator.Equals, "true"), From("NL", proxy: true)));
        Assert.False(Blocks(When(ConditionField.IsProxy, ConditionOperator.Equals, "true"), From("NL", proxy: false)));
    }

    [Fact]
    public void A_country_from_the_offline_file_says_nothing_about_proxies()
    {
        // Only the location service knows proxies: a location without a lookup is "not known" for this field.
        Assert.False(Blocks(When(ConditionField.IsProxy, ConditionOperator.Equals, "false"), new ClientLocation("BE")));
        Assert.True(Blocks(Location(ConditionField.IsProxy, ConditionOperator.Equals, false, true, "true"), new ClientLocation("BE")));
    }

    [Fact]
    public void A_request_without_location_support_is_not_known()
    {
        // IWafRequest.Location defaults to null for requests that do not provide one.
        IWafRequest request = new PlainRequest();
        Assert.Null(request.Location);
    }

    private sealed class PlainRequest : IWafRequest
    {
        public System.Net.IPAddress ClientIp => System.Net.IPAddress.Loopback;
        public string Host => "x";
        public string Path => "/";
        public string QueryString => string.Empty;
        public string Method => "GET";
        public string? RouteName => null;
        public string? GetHeader(string name) => null;
        public IEnumerable<KeyValuePair<string, string>> Headers => [];
    }
}
