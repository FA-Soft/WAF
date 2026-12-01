using System.Net;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.RateLimiting;
using static FASoft.Waf.UnitTests.Engine.RuleBuilder;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>The Challenge action, the "challenge" answer of rate limits and the verified search engine condition (step 71).</summary>
public class ChallengeRuleTests
{
    private readonly ManualTimeProvider _time = new();

    [Fact]
    public void A_challenge_rule_decides_for_a_client_without_a_pass()
    {
        var decision = Compile(Rule("check", RuleAction.Challenge, 10), Rule("block", RuleAction.Block, 20)).Evaluate(new FakeRequest());

        Assert.True(decision.IsChallenged);
        Assert.False(decision.IsBlocked);
        Assert.Equal("check", decision.DecidingRule!.RuleName);
        Assert.Equal(ChallengeFallback.Forbidden, decision.DecidingRule.NonBrowserAnswer);
    }

    [Fact]
    public void A_client_with_a_pass_continues_with_the_next_rules()
    {
        var rules = Compile(Rule("check", RuleAction.Challenge, 10), Rule("block", RuleAction.Block, 20));

        var decision = rules.Evaluate(new FakeRequest { HasChallengePass = true });

        Assert.True(decision.IsBlocked);
        Assert.Equal(["check", "block"], decision.Matches.Select(m => m.RuleName));
        Assert.True(decision.Matches[0].Passed);
    }

    [Fact]
    public void A_client_with_a_pass_and_no_other_rule_is_allowed()
    {
        var decision = Compile(Rule("check", RuleAction.Challenge, 10)).Evaluate(new FakeRequest { HasChallengePass = true });

        Assert.Equal(WafVerdict.Allow, decision.Verdict);
        Assert.Null(decision.DecidingRule);
    }

    [Fact]
    public void The_non_browser_answer_is_carried_to_the_decision()
    {
        var rule = Rule("check", RuleAction.Challenge, 10);
        rule.NonBrowserAnswer = ChallengeFallback.TooManyRequests;

        Assert.Equal(ChallengeFallback.TooManyRequests, Compile(rule).Evaluate(new FakeRequest()).DecidingRule!.NonBrowserAnswer);
    }

    [Fact]
    public void Detection_only_records_a_would_be_challenge_and_continues()
    {
        var rule = Rule("check", RuleAction.Challenge, 10);
        rule.DetectionOnly = true;

        var decision = Compile(rule).Evaluate(new FakeRequest());

        Assert.Equal(WafVerdict.Allow, decision.Verdict);
        Assert.True(Assert.Single(decision.Matches).DetectionOnly);
    }

    [Theory]
    [InlineData("/.waf/challenge")]
    [InlineData("/.WAF/access/sign-in")]
    public void The_gateways_own_pages_are_never_challenged(string path)
    {
        var decision = Compile(Rule("check", RuleAction.Challenge, 10), Rule("block-scripts", RuleAction.Block, 20, When(ConditionField.Path, ConditionOperator.Contains, "nothing-here")))
            .Evaluate(new FakeRequest { Path = path });

        Assert.Equal(WafVerdict.Allow, decision.Verdict);
    }

    [Fact]
    public void Gateway_pages_still_get_blocked()
    {
        var decision = Compile(Rule("check", RuleAction.Challenge, 10), Rule("block", RuleAction.Block, 20)).Evaluate(new FakeRequest { Path = "/.waf/challenge" });

        Assert.True(decision.IsBlocked);
    }

    [Fact]
    public void Non_browser_answer_needs_the_challenge_action()
    {
        var rule = Rule("block", RuleAction.Block, 10);
        rule.NonBrowserAnswer = ChallengeFallback.TooManyRequests;

        Assert.Contains(GatewayConfigurationValidator.Validate(Config(rule)), e => e.Contains("only used with the Challenge action", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(7, false)]
    [InlineData(8, true)]
    [InlineData(24, true)]
    [InlineData(25, false)]
    public void Difficulty_must_be_in_range(int difficulty, bool valid)
    {
        var configuration = Config();
        configuration.Settings.Challenge = new ChallengeSettings { Difficulty = difficulty };

        Assert.Equal(valid, GatewayConfigurationValidator.Validate(configuration).Count == 0);
    }

    [Fact]
    public void Default_settings_are_not_written_so_old_configurations_keep_their_text()
    {
        var configuration = Config(Rule("block", RuleAction.Block, 10));
        var limit = new RateLimitRule { Name = "per-ip", PermitLimit = 10 };
        configuration.RateLimits.Add(limit);

        var json = GatewayConfigurationJson.Serialize(configuration);

        Assert.DoesNotContain("\"Challenge\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("NonBrowserAnswer", json, StringComparison.Ordinal);
        Assert.DoesNotContain("WhenOverLimit", json, StringComparison.Ordinal);
        Assert.Equal(ChallengeSettings.DefaultDifficulty, configuration.Settings.ChallengeOrDefault.Difficulty);
    }

    [Fact]
    public void Challenge_settings_survive_a_round_trip()
    {
        var configuration = Config(Rule("check", RuleAction.Challenge, 10));
        configuration.Rules[0].NonBrowserAnswer = ChallengeFallback.TooManyRequests;
        configuration.Settings.Challenge = new ChallengeSettings { Difficulty = 16, PassMinutes = 30 };
        configuration.RateLimits.Add(new RateLimitRule { Name = "per-ip", PermitLimit = 10, WhenOverLimit = RateLimitAnswer.Challenge });

        var parsed = GatewayConfigurationJson.Parse(GatewayConfigurationJson.Serialize(configuration));
        Assert.True(parsed.IsValid, string.Join(" ", parsed.Errors));
        var copy = parsed.Configuration!;

        Assert.Equal(RuleAction.Challenge, copy.Rules[0].Action);
        Assert.Equal(ChallengeFallback.TooManyRequests, copy.Rules[0].NonBrowserAnswer);
        Assert.Equal((16, 30), (copy.Settings.Challenge!.Difficulty, copy.Settings.Challenge.PassMinutes));
        Assert.Equal(RateLimitAnswer.Challenge, copy.RateLimits[0].WhenOverLimit);
        Assert.Equal(16, WafEngine.Build(copy).Challenge.Difficulty);
    }

    private RateLimiter Limiter(RateLimitRule limit)
    {
        var configuration = Config();
        configuration.RateLimits.Add(limit);
        return new RateLimiter(configuration, _time);
    }

    [Fact]
    public void Over_a_challenging_limit_a_client_without_a_pass_gets_the_check()
    {
        var limiter = Limiter(new RateLimitRule { Name = "per-ip", PermitLimit = 1, WhenOverLimit = RateLimitAnswer.Challenge });
        var client = new FakeRequest();

        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(client).Outcome);
        var decision = limiter.Check(client);

        Assert.Equal(RateLimitOutcome.Challenge, decision.Outcome);
        Assert.Equal("per-ip", decision.RuleName);
        Assert.False(decision.IsLimited);
    }

    [Fact]
    public void Over_a_challenging_limit_a_client_with_a_pass_gets_429()
    {
        var limiter = Limiter(new RateLimitRule { Name = "per-ip", PermitLimit = 1, WhenOverLimit = RateLimitAnswer.Challenge });
        var client = new FakeRequest { HasChallengePass = true };
        limiter.Check(client);

        Assert.Equal(RateLimitOutcome.Limited, limiter.Check(client).Outcome);
    }

    [Fact]
    public void A_challenging_limit_does_not_count_the_check_itself()
    {
        var limiter = Limiter(new RateLimitRule { Name = "per-ip", PermitLimit = 1, WhenOverLimit = RateLimitAnswer.Challenge });
        var client = new FakeRequest();
        limiter.Check(client);
        limiter.Check(client);

        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(client with { Path = "/.waf/challenge" }).Outcome);
    }

    [Fact]
    public void A_refusing_limit_wins_over_a_challenging_one()
    {
        var configuration = Config();
        configuration.RateLimits.Add(new RateLimitRule { Name = "challenge", PermitLimit = 1, WhenOverLimit = RateLimitAnswer.Challenge });
        configuration.RateLimits.Add(new RateLimitRule { Name = "refuse", PermitLimit = 1 });
        var limiter = new RateLimiter(configuration, _time);
        var client = new FakeRequest();
        limiter.Check(client);

        var decision = limiter.Check(client);

        Assert.Equal((RateLimitOutcome.Limited, "refuse"), (decision.Outcome, decision.RuleName));
    }

    [Theory]
    [InlineData(true, "true", false, true)]
    [InlineData(false, "true", false, false)]
    [InlineData(null, "true", false, false)]
    [InlineData(null, "false", false, true)]
    [InlineData(true, "false", false, false)]
    [InlineData(true, "true", true, false)]
    public void Verified_search_engine_condition(bool? verified, string value, bool negate, bool matches)
    {
        var condition = negate
            ? WhenNot(ConditionField.VerifiedSearchEngine, ConditionOperator.Equals, value)
            : When(ConditionField.VerifiedSearchEngine, ConditionOperator.Equals, value);
        var rules = Compile(Rule("crawler", RuleAction.Block, 10, condition));

        Assert.Equal(matches, rules.Evaluate(new FakeRequest { IsVerifiedSearchEngine = verified }).IsBlocked);
    }

    [Theory]
    [InlineData("yes")]
    [InlineData("")]
    public void Verified_search_engine_values_are_true_or_false(string value)
    {
        var rule = Rule("crawler", RuleAction.Block, 10, When(ConditionField.VerifiedSearchEngine, ConditionOperator.Equals, value));

        Assert.NotEmpty(GatewayConfigurationValidator.Validate(Config(rule)));
    }

    [Theory]
    [InlineData("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Google")]
    [InlineData("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "Bing")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0", null)]
    [InlineData(null, null)]
    public void Crawlers_are_recognised_by_their_user_agent(string? userAgent, string? name) =>
        Assert.Equal(name, SearchEngineCrawlers.Claimed(userAgent)?.Name);

    [Theory]
    [InlineData("crawl-66-249-66-1.googlebot.com", true)]
    [InlineData("crawl-66-249-66-1.googlebot.com.", true)]
    [InlineData("googlebot.com", true)]
    [InlineData("evilgooglebot.com", false)]
    [InlineData("googlebot.com.attacker.example", false)]
    [InlineData("msnbot-157-55-39-1.search.msn.com", false)]
    public void Reverse_names_must_be_under_the_crawlers_domain(string hostName, bool under) =>
        Assert.Equal(under, SearchEngineCrawlers.IsUnder(hostName, ["googlebot.com", "google.com"]));
}
