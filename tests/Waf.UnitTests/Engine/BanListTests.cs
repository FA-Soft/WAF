using System.Net;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Automatic and manual bans (step 72).</summary>
public class BanListTests
{
    private static readonly IPAddress Attacker = IPAddress.Parse("81.82.83.84");
    private static readonly AutoBanSettings Settings = new() { BlockedRequests = 5, WindowMinutes = 5, BanMinutes = 30, MaxBanHours = 24 };

    private readonly ManualTimeProvider _time = new();
    private readonly BanList _bans;

    public BanListTests() => _bans = new BanList(_time);

    private Ban? Block(IPAddress address, int times, AutoBanSettings? settings = null, Func<IPAddress, bool>? exempt = null)
    {
        Ban? ban = null;
        for (var i = 0; i < times; i++)
        {
            ban = _bans.RecordBlocked(address, settings ?? Settings, exempt ?? (_ => false)) ?? ban;
        }

        return ban;
    }

    [Fact]
    public void Enough_blocked_requests_within_the_window_start_a_ban()
    {
        Assert.Null(Block(Attacker, 4));

        var ban = Block(Attacker, 1);

        Assert.NotNull(ban);
        Assert.Equal("81.82.83.84", ban.Network);
        Assert.Equal(TimeSpan.FromMinutes(30), ban.Until - ban.Since);
        Assert.Equal("5 blocked requests within 5 minutes", ban.Reason);
        Assert.Same(ban, _bans.Find(Attacker));
        Assert.Null(_bans.Find(IPAddress.Parse("81.82.83.85")));
    }

    [Fact]
    public void Blocked_requests_spread_over_more_than_the_window_do_not()
    {
        for (var i = 0; i < 10; i++)
        {
            Assert.Null(Block(Attacker, 2));
            _time.Advance(TimeSpan.FromMinutes(6));
        }
    }

    [Fact]
    public void A_ban_ends_and_every_next_one_lasts_twice_as_long_up_to_the_maximum()
    {
        var durations = new List<TimeSpan>();
        for (var i = 0; i < 8; i++)
        {
            var ban = Block(Attacker, 5)!;
            durations.Add(ban.Until - ban.Since);
            _time.Now = ban.Until.AddSeconds(1);
            Assert.Null(_bans.Find(Attacker));
        }

        Assert.Equal([0.5, 1, 2, 4, 8, 16, 24, 24], durations.Select(d => d.TotalHours));
    }

    [Fact]
    public void An_address_is_forgiven_a_day_after_its_last_ban()
    {
        var first = Block(Attacker, 5)!;
        _time.Now = first.Until + BanList.ForgiveAfter + TimeSpan.FromMinutes(1);

        Assert.Equal(1, Block(Attacker, 5)!.Offence);
    }

    [Fact]
    public void IPv6_addresses_are_banned_with_their_64()
    {
        var ban = Block(IPAddress.Parse("2001:db8:1:2::10"), 5)!;

        Assert.Equal("2001:db8:1:2::/64", ban.Network);
        Assert.NotNull(_bans.Find(IPAddress.Parse("2001:db8:1:2:ffff::1")));
        Assert.Null(_bans.Find(IPAddress.Parse("2001:db8:1:3::10")));
    }

    [Fact]
    public void Exempt_and_protected_addresses_and_switched_off_bans_never_ban()
    {
        Assert.Null(Block(Attacker, 50, exempt: _ => true));
        Assert.Null(Block(Attacker, 50, new AutoBanSettings { Enabled = false, BlockedRequests = 5 }));

        _bans.Protect(Attacker, TimeSpan.FromDays(1));
        Assert.Null(Block(Attacker, 50));
        Assert.True(_bans.IsProtected(Attacker));
    }

    [Fact]
    public void Protecting_an_address_lifts_its_automatic_ban_but_not_a_manual_one()
    {
        Block(Attacker, 5);
        var other = IPAddress.Parse("92.93.94.95");
        _bans.BanNow(other, TimeSpan.FromHours(1), "abuse", "admin");
        var lifted = new List<Ban>();
        _bans.Unbanned += lifted.Add;

        _bans.Protect(Attacker, TimeSpan.FromDays(1));
        _bans.Protect(other, TimeSpan.FromDays(1));

        Assert.Null(_bans.Find(Attacker));
        Assert.NotNull(_bans.Find(other));
        Assert.Equal(["81.82.83.84"], lifted.Select(b => b.Network));
    }

    [Fact]
    public void Ban_now_and_unban()
    {
        var banned = new List<Ban>();
        var lifted = new List<Ban>();
        _bans.Banned += banned.Add;
        _bans.Unbanned += lifted.Add;

        var ban = _bans.BanNow(Attacker, TimeSpan.FromMinutes(10), " scraping ", "admin");

        Assert.True(ban.Manual);
        Assert.Equal(("scraping", "admin"), (ban.Reason, ban.By));
        Assert.Equal([ban], _bans.Active());
        Assert.Same(ban, _bans.Unban(Attacker));
        Assert.Null(_bans.Find(Attacker));
        Assert.Null(_bans.Unban(Attacker));
        Assert.Equal([ban], banned);
        Assert.Equal([ban], lifted);
    }

    [Fact]
    public void Requests_of_a_banned_address_are_not_counted_again()
    {
        Block(Attacker, 5);
        var events = 0;
        _bans.Banned += _ => events++;

        Assert.Null(Block(Attacker, 20));
        Assert.Equal(0, events);
    }

    [Fact]
    public void Stored_bans_are_restored_and_ended_ones_left_out()
    {
        var now = _time.GetUtcNow();
        _bans.Restore(
        [
            new Ban("81.82.83.84", now.AddMinutes(-5), now.AddMinutes(25), "20 blocked requests within 5 minutes", 2, null),
            new Ban("2001:db8:1:2::/64", now.AddHours(-2), now.AddHours(-1), "old", 1, null),
        ]);

        Assert.NotNull(_bans.Find(Attacker));
        Assert.Null(_bans.Find(IPAddress.Parse("2001:db8:1:2::1")));
        _time.Advance(TimeSpan.FromMinutes(30));
        Assert.Equal(3, Block(Attacker, 5)!.Offence);
    }

    [Fact]
    public void Synchronizing_takes_over_another_gateways_bans_and_lifts_the_others()
    {
        var now = _time.GetUtcNow();
        _bans.BanNow(IPAddress.Parse("92.93.94.95"), TimeSpan.FromHours(1), "only here", "admin");
        var banned = new List<string>();
        var lifted = new List<string>();
        _bans.Banned += b => banned.Add(b.Network);
        _bans.Unbanned += b => lifted.Add(b.Network);

        var primary = new Ban("81.82.83.84", now, now.AddMinutes(30), "20 blocked requests within 5 minutes", 1, null);
        Assert.Equal(2, _bans.Synchronize([primary, new Ban("2001:db8::/64", now.AddHours(-2), now.AddHours(-1), "ended", 1, null)]));

        Assert.Equal([primary], _bans.Active());
        Assert.Equal(["81.82.83.84"], banned);
        Assert.Equal(["92.93.94.95"], lifted);
        Assert.Equal(0, _bans.Synchronize([primary])); // nothing changed
    }

    [Theory]
    [InlineData("81.82.83.84", true)]
    [InlineData("2001:db8:1:2::/64", true)]
    [InlineData(" 2001:db8::1 ", true)]
    [InlineData("example.com", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Networks_are_parsed(string? text, bool valid) => Assert.Equal(valid, BanList.TryParseNetwork(text, out _));

    [Fact]
    public void Settings_are_validated_and_defaults_are_not_written()
    {
        var configuration = RuleBuilder.Config();
        Assert.DoesNotContain("AutoBan", GatewayConfigurationJson.Serialize(configuration), StringComparison.Ordinal);
        Assert.DoesNotContain("\"Connections\"", GatewayConfigurationJson.Serialize(configuration), StringComparison.Ordinal);

        configuration.Settings.AutoBan = new AutoBanSettings { BlockedRequests = 1 };
        configuration.Settings.Connections = new ConnectionSettings { PerClientConnections = 1 };

        var errors = GatewayConfigurationValidator.Validate(configuration);
        Assert.Contains(errors, e => e.Contains("Settings.AutoBan.BlockedRequests", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Settings.Connections.PerClientConnections", StringComparison.Ordinal));
    }

    [Fact]
    public void The_engine_knows_the_networks_of_allow_rules()
    {
        var configuration = RuleBuilder.Config(
            RuleBuilder.Rule("office", RuleAction.Allow, 1, RuleBuilder.When(ConditionField.ClientIp, ConditionOperator.InCidr, "203.0.113.0/24")),
            RuleBuilder.Rule("not-office", RuleAction.Allow, 2, RuleBuilder.WhenNot(ConditionField.ClientIp, ConditionOperator.InCidr, "198.51.100.0/24")),
            RuleBuilder.Rule("block", RuleAction.Block, 3, RuleBuilder.When(ConditionField.ClientIp, ConditionOperator.InCidr, "192.0.2.0/24")));
        configuration.Settings.AutoBan = new AutoBanSettings();

        var engine = WafEngine.Build(configuration);

        Assert.Equal(["203.0.113.0/24"], engine.AllowedNetworks.Select(n => n.ToString()));
        Assert.NotNull(engine.AutoBan);
        Assert.Null(WafEngine.Build(RuleBuilder.Config()).AutoBan);
    }
}
