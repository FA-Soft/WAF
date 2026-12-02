using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.RateLimiting;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.Proxy;
using static FASoft.Waf.UnitTests.Engine.RuleBuilder;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Rate-limit counters and route sign-in sessions kept across restarts and configuration changes (step 73).</summary>
public class KeptStateTests
{
    private readonly ManualTimeProvider _time = new();

    private static GatewayConfiguration WithLimit(int permits = 3, int windowSeconds = 60, string name = "per-ip")
    {
        var configuration = Config();
        configuration.RateLimits.Add(new RateLimitRule { Name = name, PermitLimit = permits, WindowSeconds = windowSeconds });
        return configuration;
    }

    private static FakeRequest Client => FakeRequest.From("81.82.83.84");

    private static void Exhaust(RateLimiter limiter, int permits)
    {
        for (var i = 0; i < permits; i++)
        {
            Assert.False(limiter.Check(Client).IsLimited);
        }

        Assert.True(limiter.Check(Client).IsLimited);
    }

    [Fact]
    public void A_limited_client_stays_limited_after_a_restart_for_the_rest_of_its_window()
    {
        var before = new RateLimiter(WithLimit(), _time);
        Exhaust(before, 3);
        var snapshot = StateKeeper.ReadSnapshot(StateKeeper.WriteSnapshot(before.Export()));

        _time.Advance(TimeSpan.FromSeconds(10)); // down for 10 seconds
        var after = new RateLimiter(WithLimit(), _time);

        Assert.Equal(1, after.Import(snapshot));
        Assert.True(after.Check(Client).IsLimited);
        Assert.False(after.Check(FakeRequest.From("92.93.94.95")).IsLimited);
    }

    [Fact]
    public void Windows_age_by_the_time_the_gateway_was_down()
    {
        var before = new RateLimiter(WithLimit(), _time);
        Exhaust(before, 3);
        var snapshot = before.Export();

        _time.Advance(TimeSpan.FromMinutes(3)); // two windows later: nothing of it counts any more
        var after = new RateLimiter(WithLimit(), _time);
        after.Import(snapshot);

        Assert.False(after.Check(Client).IsLimited);
    }

    [Theory]
    [InlineData(4, 60, "per-ip")]
    [InlineData(3, 120, "per-ip")]
    [InlineData(3, 60, "renamed")]
    public void A_changed_limit_starts_with_empty_counters(int permits, int windowSeconds, string name)
    {
        var before = new RateLimiter(WithLimit(), _time);
        Exhaust(before, 3);

        var after = new RateLimiter(WithLimit(permits, windowSeconds, name), _time);

        Assert.Equal(0, after.Import(before.Export()));
        Assert.False(after.Check(Client).IsLimited);
    }

    [Fact]
    public void A_configuration_change_keeps_the_counters_of_unchanged_limits()
    {
        var holder = new WafEngineHolder();
        holder.Activate(WafEngine.Build(WithLimit(), _time));
        Exhaust(holder.Current!.RateLimiter, 3);

        var changed = WithLimit();
        changed.Rules.Add(Rule("block-admin", RuleAction.Block, 1, When(ConditionField.Path, ConditionOperator.StartsWith, "/admin")));
        holder.Activate(WafEngine.Build(changed, _time));

        Assert.True(holder.Current!.RateLimiter.Check(Client).IsLimited);
    }

    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 1, 2, 3 })]
    [InlineData(new byte[] { (byte)'W', (byte)'A', (byte)'F', (byte)'R', (byte)'L', (byte)'1', 5, 0, 0, 0 })]
    public void A_damaged_snapshot_is_refused(byte[] bytes) =>
        Assert.Throws<InvalidDataException>(() => StateKeeper.ReadSnapshot(bytes));

    [Fact]
    public void Snapshot_round_trips_routes_and_networks()
    {
        IReadOnlyList<RateLimitCounterState> states =
        [
            new("abc", UInt128.MaxValue, "website", 42, 7, 3),
            new("def", 0, null, -1, 0, 1),
        ];

        Assert.Equal(states, StateKeeper.ReadSnapshot(StateKeeper.WriteSnapshot(states)));
    }

    // -------------------------------------------------------------------------------------------------------------------

    private sealed class Everyone : IRouteAccessDirectory
    {
        public string Stamp { get; set; } = "stamp-1";

        public bool IsReady => true;

        public bool Allows(string userId, string securityStamp, RouteAccessPolicy policy) => securityStamp == Stamp;
    }

    private static readonly RouteAccessPolicy Policy = new("intranet", ["alice"], [], 30, 0, "/");

    [Fact]
    public void Sessions_are_written_when_new_and_then_at_most_every_30_seconds()
    {
        var sessions = new RouteAccessSessions(_time) { TrackChanges = true };
        var token = sessions.Start("intranet", "user-1", "stamp-1", 30, 0);
        var directory = new Everyone();

        var (changed, removed) = sessions.TakeChanges();
        Assert.Single(changed);
        Assert.Empty(removed);
        Assert.DoesNotContain(token, changed[0].Key, StringComparison.Ordinal); // only the hash

        _time.Advance(TimeSpan.FromSeconds(10));
        sessions.Touch(token, Policy, directory);
        Assert.Empty(sessions.TakeChanges().Changed);

        _time.Advance(TimeSpan.FromSeconds(25));
        sessions.Touch(token, Policy, directory);
        Assert.Single(sessions.TakeChanges().Changed);

        sessions.End(token);
        Assert.Equal([changed[0].Key], sessions.TakeChanges().Removed);
    }

    [Fact]
    public void Restored_sessions_are_valid_within_their_limits_and_still_checked()
    {
        var before = new RouteAccessSessions(_time) { TrackChanges = true };
        var open = before.Start("intranet", "user-1", "stamp-1", 30, 0);
        var expiring = before.Start("intranet", "user-2", "stamp-1", 1, 0);
        var kept = before.Snapshot();

        _time.Advance(TimeSpan.FromMinutes(5)); // the restart took five minutes
        var after = new RouteAccessSessions(_time);
        var directory = new Everyone();

        Assert.Equal(1, after.Restore(kept));
        Assert.Equal(RouteAccessCheck.Valid, after.Touch(open, Policy, directory));
        Assert.Equal(RouteAccessCheck.Unknown, after.Touch(expiring, Policy, directory));
        Assert.Equal(before.List().Single(s => s.UserId == "user-1").Id, after.List().Single().Id);

        directory.Stamp = "stamp-2"; // a password change while the gateway was down
        Assert.Equal(RouteAccessCheck.Refused, after.Touch(open, Policy, directory));
    }

    [Fact]
    public void Synchronizing_takes_over_another_gateways_sessions_and_ends_the_others()
    {
        var primary = new RouteAccessSessions(_time);
        var kept = primary.Start("intranet", "user-1", "stamp-1", 30, 0);
        var standby = new RouteAccessSessions(_time) { TrackChanges = true };
        var local = standby.Start("intranet", "user-2", "stamp-1", 30, 0);
        _ = standby.TakeChanges();

        Assert.Equal(2, standby.Synchronize(primary.Snapshot()));

        Assert.Equal(RouteAccessCheck.Valid, standby.Touch(kept, Policy, new Everyone()));
        Assert.Equal(RouteAccessCheck.Unknown, standby.Touch(local, Policy, new Everyone()));
        var (changed, removed) = standby.TakeChanges();
        Assert.Single(changed); // written to identity.db there too
        Assert.Single(removed);

        _time.Advance(TimeSpan.FromMinutes(1));
        primary.Touch(kept, Policy, new Everyone());
        Assert.Equal(0, standby.Synchronize(primary.Snapshot())); // only the last request moved on
        Assert.Equal(_time.GetUtcNow(), standby.List().Single().LastSeen);
    }

    [Fact]
    public void Without_tracking_removed_sessions_are_not_remembered()
    {
        var sessions = new RouteAccessSessions(_time);
        var token = sessions.Start("intranet", "user-1", "stamp-1", 30, 0);
        sessions.End(token);

        Assert.Empty(sessions.TakeChanges().Removed);
    }

    [Fact]
    public void Keeping_sign_ins_is_on_unless_switched_off_and_not_written_when_on()
    {
        var configuration = Config();
        Assert.True(configuration.Settings.KeepsSignInsAcrossRestarts);
        Assert.DoesNotContain("KeepSignInsAcrossRestarts", GatewayConfigurationJson.Serialize(configuration), StringComparison.Ordinal);

        configuration.Settings.KeepSignInsAcrossRestarts = false;
        Assert.False(WafEngine.Build(configuration).KeepsSignInsAcrossRestarts);
    }
}
