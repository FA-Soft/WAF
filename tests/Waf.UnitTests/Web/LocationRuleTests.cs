using System.Globalization;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Web;

public class LocationRuleTests
{
    private static GatewayConfiguration WithRule(params RuleCondition[] conditions)
    {
        var configuration = new GatewayConfiguration();
        var rule = new WafRule { Name = "geo" };
        foreach (var condition in conditions)
        {
            rule.Conditions.Add(condition);
        }

        configuration.Rules.Add(rule);
        return configuration;
    }

    private static RuleCondition Condition(ConditionField field, ConditionOperator op, params string[] values)
    {
        var condition = new RuleCondition { Field = field, Operator = op };
        foreach (var value in values)
        {
            condition.Values.Add(value);
        }

        return condition;
    }

    [Fact]
    public void Valid_location_conditions_pass_the_check()
    {
        var errors = GatewayConfigurationValidator.Validate(WithRule(
            Condition(ConditionField.Country, ConditionOperator.Equals, "BE", "nl"),
            Condition(ConditionField.Region, ConditionOperator.Regex, "^Fland"),
            Condition(ConditionField.Asn, ConditionOperator.Equals, "15169"),
            new RuleCondition { Field = ConditionField.IsProxy, Operator = ConditionOperator.Equals, Values = { "true" }, MatchUnknownLocation = true }));

        Assert.Empty(errors);
    }

    [Theory]
    [InlineData(ConditionField.Country, ConditionOperator.Equals, "XX", "'XX' is not a country code")]
    [InlineData(ConditionField.Country, ConditionOperator.Equals, "BEL", "'BEL' is not a country code")]
    [InlineData(ConditionField.Country, ConditionOperator.Contains, "BE", "operator Contains cannot be used with Country")]
    [InlineData(ConditionField.Asn, ConditionOperator.Equals, "AS15169", "'AS15169' is not a network number")]
    [InlineData(ConditionField.IsProxy, ConditionOperator.Equals, "yes", "'yes' must be true or false")]
    public void Invalid_location_conditions_are_refused_with_a_message(ConditionField field, ConditionOperator op, string value, string message)
    {
        var errors = GatewayConfigurationValidator.Validate(WithRule(Condition(field, op, value)));

        Assert.Contains(errors, e => e.Contains(message, StringComparison.Ordinal));
    }

    [Fact]
    public void Match_unknown_location_is_only_for_location_fields()
    {
        var condition = Condition(ConditionField.Path, ConditionOperator.StartsWith, "/admin");
        condition.MatchUnknownLocation = true;

        Assert.Contains(GatewayConfigurationValidator.Validate(WithRule(condition)), e => e.Contains("MatchUnknownLocation is only used", StringComparison.Ordinal));
    }

    [Fact]
    public void The_editor_accepts_codes_separated_by_commas_and_stores_them_in_upper_case()
    {
        var row = new ConditionFormModel { Field = ConditionField.Country, Operator = ConditionOperator.Equals, Values = "be, nl\nfr", MatchUnknownLocation = true };

        var condition = row.ToCondition();

        Assert.Equal(["BE", "NL", "FR"], condition.Values);
        Assert.True(condition.MatchUnknownLocation);
        Assert.True(ConditionFormModel.From(condition).MatchUnknownLocation);

        // Not a location field: the setting is dropped, so the configuration stays valid.
        var path = new ConditionFormModel { Field = ConditionField.Path, Values = "/x", MatchUnknownLocation = true }.ToCondition();
        Assert.False(path.MatchUnknownLocation);
    }

    [Fact]
    public void Conditions_on_the_location_are_described_in_words()
    {
        var ui = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");
            var onlyBenelux = new RuleCondition { Field = ConditionField.Country, Operator = ConditionOperator.Equals, Negate = true, MatchUnknownLocation = true, Values = { "BE", "NL" } };
            var description = Describe.Condition(onlyBenelux);
            Assert.StartsWith("the country is not Belgium (BE) or Netherlands (NL)", description, StringComparison.Ordinal);
            Assert.EndsWith("(or not known yet)", description, StringComparison.Ordinal);

            var proxy = new RuleCondition { Field = ConditionField.IsProxy, Operator = ConditionOperator.Equals, Values = { "true" } };
            Assert.Equal("the client is a known proxy", Describe.Condition(proxy));
        }
        finally
        {
            CultureInfo.CurrentUICulture = ui;
        }
    }

    [Fact]
    public void The_countries_preset_refuses_other_countries_and_optionally_unknown_ones()
    {
        var running = new GatewayConfiguration();
        var preset = Presets.Find("allow-countries")!;
        var model = Presets.NewModel(preset, []);
        model.PathPrefix = "/admin";
        model.Countries = "be nl";
        model.RefuseUnknown = true;

        var preview = Presets.Preview(preset, model, running);

        Assert.True(preview.CanApply, string.Join("; ", preview.InputProblems.Concat(preview.ValidationErrors)));
        var rule = Assert.Single(preview.Candidate!.Rules);
        Assert.Equal("countries-admin", rule.Name);
        var country = Assert.Single(rule.Conditions, c => c.Field == ConditionField.Country);
        Assert.Equal((true, true), (country.Negate, country.MatchUnknownLocation));
        Assert.Equal(["BE", "NL"], country.Values);

        model.Countries = "BE, XX";
        Assert.Contains(Presets.Preview(preset, model, running).InputProblems, p => p.Contains("'XX'", StringComparison.Ordinal));
    }

    [Fact]
    public void Block_this_country_opens_a_new_rule_for_it()
    {
        var configuration = new GatewayConfiguration();
        configuration.Rules.Add(new WafRule { Name = "block-country-cn", Conditions = { new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = { "/" } } } });

        Assert.Equal("CN", LogActions.ParseCountry(" cn "));
        Assert.Null(LogActions.ParseCountry("XX"));
        Assert.Equal("rules/new?action=Block&country=CN", LogActions.BlockCountryUrl("CN"));

        var model = LogActions.NewCountryBlock("CN", configuration, 3);
        Assert.Equal("block-country-cn-2", model.Name); // the name is taken already
        var condition = Assert.Single(model.Conditions);
        Assert.Equal((ConditionField.Country, ConditionOperator.Equals, "CN"), (condition.Field, condition.Operator, condition.Values));
    }

    [Fact]
    public void The_request_log_filters_by_country()
    {
        var query = LogQuery.Parse(new Microsoft.AspNetCore.Http.QueryCollection(new Dictionary<string, Microsoft.Extensions.Primitives.StringValues> { ["country"] = "be" }));

        Assert.Equal("BE", query.Country);
        Assert.True(query.IsFiltered);
        Assert.Equal("BE", query.ToFilter(DateTimeOffset.UtcNow).Country);
        Assert.Contains("country=BE", query.UrlWith("ip", "1.2.3.4"), StringComparison.Ordinal);
        Assert.Null(LogQuery.Parse(new Microsoft.AspNetCore.Http.QueryCollection(new Dictionary<string, Microsoft.Extensions.Primitives.StringValues> { ["country"] = "B1" })).Country);
    }
}
