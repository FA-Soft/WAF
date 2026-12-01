using System.Text.Json;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;
using static FASoft.Waf.UnitTests.Engine.RuleBuilder;

namespace FASoft.Waf.UnitTests.Web;

/// <summary>The browser check in the administration pages (step 71).</summary>
public class ChallengeAdminTests
{
    private static string Serialize(object value) => JsonSerializer.Serialize(value, GatewayConfigurationJson.Options);

    [Fact]
    public void Challenge_actions_read_as_plain_language()
    {
        var rule = Rule("c", RuleAction.Challenge, 1);

        Assert.Equal("Challenge (browser check; other clients get 403)", Describe.Action(rule, false));
        Assert.Equal("Challenge (detection only: logged, not enforced)", Describe.Action(rule, true));
        rule.NonBrowserAnswer = ChallengeFallback.TooManyRequests;
        Assert.Equal("Challenge (browser check; other clients get 429)", Describe.Action(rule, false));
    }

    [Fact]
    public void A_challenging_rate_limit_says_so()
    {
        var limit = new RateLimitRule { Name = "x", PermitLimit = 5, WhenOverLimit = RateLimitAnswer.Challenge };

        Assert.Equal("5 requests per minute per client IP, then a browser check", Describe.RateLimit(limit));
    }

    [Theory]
    [InlineData("true", false, "the client is a verified search engine")]
    [InlineData("false", false, "the client is not a verified search engine")]
    [InlineData("true", true, "the client is not a verified search engine")]
    public void The_search_engine_condition_reads_as_plain_language(string value, bool negate, string expected)
    {
        var condition = negate
            ? WhenNot(ConditionField.VerifiedSearchEngine, ConditionOperator.Equals, value)
            : When(ConditionField.VerifiedSearchEngine, ConditionOperator.Equals, value);

        Assert.Equal(expected, Describe.Condition(condition));
    }

    [Fact]
    public void A_challenge_rule_round_trips_through_the_form()
    {
        var rule = Rule("check", RuleAction.Challenge, 10, When(ConditionField.VerifiedSearchEngine, ConditionOperator.Equals, "false"));
        rule.NonBrowserAnswer = ChallengeFallback.TooManyRequests;

        var back = RuleFormModel.FromRule(rule, 1, ["website"]).ToRule();

        Assert.Equal(Serialize(rule), Serialize(back));
    }

    [Fact]
    public void The_non_browser_answer_is_only_written_for_challenge_rules_and_when_not_the_default()
    {
        var form = RuleFormModel.FromRule(Rule("block", RuleAction.Block, 10), 1, []);
        form.NonBrowserAnswer = ChallengeFallback.TooManyRequests;
        Assert.Null(form.ToRule().NonBrowserAnswer);

        form.Action = RuleAction.Challenge;
        form.NonBrowserAnswer = ChallengeFallback.Forbidden;
        Assert.Null(form.ToRule().NonBrowserAnswer);
    }

    [Fact]
    public void The_search_engine_condition_is_always_an_equals_test()
    {
        var condition = new ConditionFormModel { Field = ConditionField.VerifiedSearchEngine, Operator = ConditionOperator.StartsWith, Values = "TRUE" };

        var result = condition.ToCondition();

        Assert.Equal((ConditionOperator.Equals, "true"), (result.Operator, Assert.Single(result.Values)));
    }

    [Fact]
    public void A_challenging_rate_limit_round_trips_and_refuse_is_not_written()
    {
        var limit = new RateLimitRule { Name = "per-ip", PermitLimit = 10, WhenOverLimit = RateLimitAnswer.Challenge };

        var form = RateLimitFormModel.FromLimit(limit, 1, []);
        Assert.Equal(RateLimitAnswer.Challenge, form.ToLimit().WhenOverLimit);
        form.WhenOverLimit = RateLimitAnswer.Refuse;
        Assert.Null(form.ToLimit().WhenOverLimit);
    }

    [Fact]
    public void The_tester_says_a_request_would_be_challenged()
    {
        var engine = WafEngine.Build(Config(Rule("check-login", RuleAction.Challenge, 1, When(ConditionField.Path, ConditionOperator.StartsWith, "/login"))));

        var result = RequestTester.Run(engine, new TestRequestModel { Path = "/login", Route = "website" });

        Assert.False(result.Blocked);
        Assert.True(result.Challenged);
        Assert.StartsWith("Would be challenged by rule 'check-login'", result.Summary, StringComparison.Ordinal);
        Assert.Contains(result.Details, d => d.Contains("403", StringComparison.Ordinal));
    }

    [Fact]
    public void The_tester_lets_a_visitor_with_a_pass_through()
    {
        var engine = WafEngine.Build(Config(Rule("check-login", RuleAction.Challenge, 1)));

        var result = RequestTester.Run(engine, new TestRequestModel { Path = "/login", Route = "website", HasChallengePass = true });

        Assert.False(result.Challenged);
        Assert.Contains(result.Details, d => d.Contains("valid pass", StringComparison.Ordinal));
    }

    [Fact]
    public void The_tester_knows_verified_search_engines()
    {
        var engine = WafEngine.Build(Config(Rule("check", RuleAction.Challenge, 1, When(ConditionField.VerifiedSearchEngine, ConditionOperator.Equals, "false"))));

        Assert.True(RequestTester.Run(engine, new TestRequestModel { Route = "website" }).Challenged);
        Assert.False(RequestTester.Run(engine, new TestRequestModel { Route = "website", VerifiedSearchEngine = true }).Challenged);
    }

    [Theory]
    [InlineData(TrafficKind.ChallengeShown, TrafficOutcome.Good)]
    [InlineData(TrafficKind.ChallengePassed, TrafficOutcome.Good)]
    [InlineData(TrafficKind.ChallengeFailed, TrafficOutcome.Bad)]
    public void Challenge_kinds_count_as_good_or_bad(TrafficKind kind, TrafficOutcome outcome) =>
        Assert.Equal(outcome, TrafficClassifier.OutcomeOf(kind));

    [Theory]
    [InlineData(RequestAction.Challenged, WafEventKind.Challenged, TrafficKind.ChallengeShown)]
    [InlineData(RequestAction.ChallengePassed, WafEventKind.ChallengePassed, TrafficKind.ChallengePassed)]
    [InlineData(RequestAction.ChallengeFailed, WafEventKind.ChallengeFailed, TrafficKind.ChallengeFailed)]
    public void Challenge_outcomes_are_classified(RequestAction action, WafEventKind kind, TrafficKind expected)
    {
        var entry = new RequestLogEntry(DateTimeOffset.UnixEpoch, "198.51.100.7", "GET", "www.example.com", "/login", "website", action, kind, "check-login", null, null, 302, 1);

        Assert.Equal(expected, TrafficClassifier.Classify(entry, failed: false).Kind);
    }

    [Fact]
    public void Both_challenge_presets_are_in_the_library()
    {
        Assert.NotNull(Presets.Find(Presets.ChallengeCountriesId));
        Assert.NotNull(Presets.Find("challenge-over-limit"));
    }
}
