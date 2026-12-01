using System.Net;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Step 70: IP reputation lists, their parsing and lookup, and the IpList condition.</summary>
public class IpListTests
{
    private static IpRangeSet Set(string text, bool includeLocal = false) =>
        IpRangeSet.Create([.. IpListParser.Parse(text).Networks], includeLocal);

    private static IPAddress Ip(string text) => IPAddress.Parse(text);

    [Fact]
    public void Lists_in_the_usual_formats_are_read()
    {
        const string Text = """
            ; Spamhaus DROP List 2026/12/01 - (c) 2026 The Spamhaus Project
            ; https://www.spamhaus.org/drop/drop.txt
            1.10.16.0/20 ; SBL256894
            # FireHOL style comment
            2.56.192.0/22
            203.0.113.7   # a single address, documentation range
            2001:db8:1::/48
            not an address
            999.1.1.1

            """;

        var parsed = IpListParser.Parse(Text);

        Assert.Equal(["1.10.16.0/20", "2.56.192.0/22", "203.0.113.7/32", "2001:db8:1::/48"], parsed.Networks.Select(n => n.ToString()));
        Assert.Equal((2, false), (parsed.InvalidLines, parsed.Truncated));
    }

    [Fact]
    public void A_list_is_cut_off_at_the_maximum()
    {
        var text = new StringBuilder();
        for (var i = 0; i <= IpListParser.MaxEntries; i++)
        {
            text.Append(CultureInvariant($"{10 + (i >> 16) % 200}.{(i >> 8) & 255}.{i & 255}.1")).Append('\n');
        }

        var parsed = IpListParser.Parse(text.ToString());

        Assert.Equal((IpListParser.MaxEntries, true), (parsed.Networks.Count, parsed.Truncated));
    }

    private static string CultureInvariant(FormattableString text) => FormattableString.Invariant(text);

    [Theory]
    [InlineData("1.10.16.0", true)]
    [InlineData("1.10.31.255", true)]
    [InlineData("1.10.32.0", false)]
    [InlineData("1.10.15.255", false)]
    [InlineData("2.56.193.4", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("2001:db8:1:ffff::1", true)]
    [InlineData("2001:db8:2::1", false)]
    [InlineData("::ffff:1.10.16.9", true)] // IPv4-mapped
    public void Addresses_are_found_in_ranges(string address, bool listed)
    {
        var set = Set("1.10.16.0/20\n2.56.192.0/22\n2001:db8:1::/48", includeLocal: true);

        Assert.Equal(listed, set.Contains(Ip(address)));
    }

    [Fact]
    public void Overlapping_and_adjacent_ranges_are_merged()
    {
        var set = Set("10.0.0.0/25\n10.0.0.128/25\n10.0.0.64/26\n0.0.0.0/0", includeLocal: true);

        Assert.True(set.Contains(Ip("255.255.255.255")));
        Assert.Equal(4, set.Entries);
    }

    [Fact]
    public void Local_addresses_are_never_on_a_list_unless_asked()
    {
        const string Bogons = "10.0.0.0/8\n127.0.0.0/8\n192.168.0.0/16\nfc00::/7";

        Assert.False(Set(Bogons).Contains(Ip("192.168.1.10")));
        Assert.False(Set(Bogons).Contains(Ip("127.0.0.1")));
        Assert.True(Set(Bogons, includeLocal: true).Contains(Ip("192.168.1.10")));
    }

    private sealed class Lists(Dictionary<string, IpRangeSet> sets) : IIpListSource
    {
        public IpRangeSet? Find(string name) => sets.GetValueOrDefault(name);
    }

    private static GatewayConfiguration WithListRule(bool negate = false, params string[] lists)
    {
        var configuration = new GatewayConfiguration();
        foreach (var name in lists)
        {
            configuration.IpLists.Add(new IpListSubscription { Name = name, Url = $"https://lists.example/{name}.txt" });
        }

        var condition = new RuleCondition { Field = ConditionField.IpList, Operator = ConditionOperator.Equals, Negate = negate };
        foreach (var name in lists)
        {
            condition.Values.Add(name);
        }

        configuration.Rules.Add(new WafRule { Name = "bad-networks", Action = RuleAction.Block, Conditions = { condition } });
        return configuration;
    }

    [Fact]
    public void A_rule_blocks_clients_on_a_list_and_names_the_list()
    {
        var source = new Lists(new() { ["drop"] = Set("1.10.16.0/20"), ["tor"] = Set("185.220.101.4") });
        var rules = CompiledRuleSet.Compile(WithListRule(false, "drop", "tor"), source);

        Assert.True(rules.Evaluate(FakeRequest.From("1.10.17.1")).IsBlocked);
        Assert.Equal("tor", rules.IpListOf("bad-networks", FakeRequest.From("185.220.101.4")));
        Assert.False(rules.Evaluate(FakeRequest.From("8.8.8.8")).IsBlocked);
        Assert.Null(rules.IpListOf("bad-networks", FakeRequest.From("8.8.8.8")));
    }

    [Fact]
    public void A_list_that_was_not_downloaded_yet_holds_nobody()
    {
        Assert.False(CompiledRuleSet.Compile(WithListRule(false, "drop"), new Lists([])).Evaluate(FakeRequest.From("1.10.17.1")).IsBlocked);
        Assert.False(CompiledRuleSet.Compile(WithListRule(false, "drop")).Evaluate(FakeRequest.From("1.10.17.1")).IsBlocked);
    }

    [Fact]
    public void A_refreshed_list_counts_without_a_new_rule_set()
    {
        var holder = new IpListHolder();
        var rules = CompiledRuleSet.Compile(WithListRule(false, "drop"), holder);
        Assert.False(rules.Evaluate(FakeRequest.From("1.10.17.1")).IsBlocked);

        holder.Set("drop", Set("1.10.16.0/20"));

        Assert.True(rules.Evaluate(FakeRequest.From("1.10.17.1")).IsBlocked);
    }

    [Fact]
    public void A_rate_limit_can_use_a_list()
    {
        var configuration = WithListRule(false, "tor");
        configuration.Rules.Clear();
        configuration.RateLimits.Add(new RateLimitRule
        {
            Name = "tor-slow", PermitLimit = 1, WindowSeconds = 60,
            Conditions = { new RuleCondition { Field = ConditionField.IpList, Operator = ConditionOperator.Equals, Values = { "tor" } } },
        });
        var limiter = new FASoft.Waf.Engine.RateLimiting.RateLimiter(configuration, new ManualTimeProvider(), new Lists(new() { ["tor"] = Set("185.220.101.4") }));

        Assert.Equal(FASoft.Waf.Engine.RateLimiting.RateLimitOutcome.Allowed, limiter.Check(FakeRequest.From("185.220.101.4")).Outcome);
        Assert.Equal(FASoft.Waf.Engine.RateLimiting.RateLimitOutcome.Limited, limiter.Check(FakeRequest.From("185.220.101.4")).Outcome);
        Assert.Equal(FASoft.Waf.Engine.RateLimiting.RateLimitOutcome.Allowed, limiter.Check(FakeRequest.From("8.8.8.8")).Outcome);
        Assert.Equal(FASoft.Waf.Engine.RateLimiting.RateLimitOutcome.Allowed, limiter.Check(FakeRequest.From("8.8.8.8")).Outcome);
    }

    [Fact]
    public void Subscriptions_and_list_conditions_are_validated()
    {
        var configuration = WithListRule(false, "drop");
        configuration.IpLists.Add(new IpListSubscription { Name = "Bad Name", Url = "http://insecure.example/list.txt", RefreshHours = 0 });
        configuration.Rules.Add(new WafRule
        {
            Name = "unknown-list",
            Conditions = { new RuleCondition { Field = ConditionField.IpList, Operator = ConditionOperator.Equals, Values = { "missing" } } },
        });
        configuration.Rules.Add(new WafRule
        {
            Name = "wrong-operator",
            Conditions = { new RuleCondition { Field = ConditionField.IpList, Operator = ConditionOperator.Contains, Values = { "drop" } } },
        });

        var errors = GatewayConfigurationValidator.Validate(configuration);

        Assert.Contains(errors, e => e.Contains("lower-case letters", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("https://", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("refresh every", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("there is no IP list 'missing'", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("cannot be used with IpList", StringComparison.Ordinal));
        Assert.Empty(GatewayConfigurationValidator.Validate(WithListRule(false, "drop")));
    }

    [Fact]
    public void Configurations_without_lists_keep_their_json()
    {
        Assert.DoesNotContain("IpLists", GatewayConfigurationJson.Serialize(new GatewayConfiguration()), StringComparison.Ordinal);
        var parsed = GatewayConfigurationJson.Parse(GatewayConfigurationJson.Serialize(WithListRule(false, "drop"))).Configuration!;
        Assert.Equal("drop", parsed.IpLists.Single().Name);
    }

    [Fact]
    public void Blocks_by_a_list_are_counted_as_their_own_kind()
    {
        var entry = new RequestLogEntry(DateTimeOffset.UtcNow, "1.10.17.1", "GET", "www.example.com", "/", "website", RequestAction.Blocked,
            WafEventKind.RuleBlocked, "bad-networks", TrafficClassifier.IpListDetailPrefix + "drop'", null, 403, 1);

        Assert.Equal((TrafficKind.IpListBlocked, "drop"), TrafficClassifier.Classify(entry, failed: false));
        Assert.Equal(TrafficOutcome.Bad, TrafficClassifier.OutcomeOf(TrafficKind.IpListBlocked));
        Assert.Equal((TrafficKind.RuleBlocked, "bad-networks"), TrafficClassifier.Classify(entry with { Detail = null }, failed: false));
    }

    [Fact]
    public void The_preset_subscribes_to_the_lists_and_adds_the_rule()
    {
        var configuration = new GatewayConfiguration();
        var preset = Presets.Find("block-bad-networks")!;

        preset.Apply(new PresetFormModel(), configuration);
        preset.Apply(new PresetFormModel(), configuration); // twice: nothing doubles

        Assert.Equal(Presets.BadNetworkLists, configuration.IpLists.Select(l => l.Name));
        Assert.All(configuration.IpLists, l => Assert.StartsWith("https://", l.Url, StringComparison.Ordinal));
        var rule = Assert.Single(configuration.Rules);
        Assert.Equal((RuleAction.Block, ConditionField.IpList), (rule.Action, rule.Conditions.Single().Field));
        Assert.Empty(GatewayConfigurationValidator.Validate(configuration));
        Assert.Equal("The client IP is on the IP list 'spamhaus-drop', 'spamhaus-drop-v6' or 'firehol-level1'", Describe.Conditions(rule.Conditions));
    }

    [Fact]
    public void Every_ready_made_list_is_https()
    {
        Assert.All(IpListCatalog.All, s => Assert.StartsWith("https://", s.Url, StringComparison.Ordinal));
        Assert.Equal(IpListCatalog.All.Count, IpListCatalog.All.Select(s => s.Name).Distinct().Count());
        Assert.True(LocalAddress.IsLocal(Ip("10.1.2.3")));
    }
}
