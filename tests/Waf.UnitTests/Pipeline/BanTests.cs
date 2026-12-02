using System.Net;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Proxy;
using FASoft.Waf.UnitTests.Engine;
using static FASoft.Waf.UnitTests.Engine.RuleBuilder;

namespace FASoft.Waf.UnitTests.Pipeline;

/// <summary>Counting blocked requests towards a ban, the exemptions, and refusing a banned address (step 72).</summary>
public sealed class BanTests : IDisposable
{
    private static readonly IPAddress Attacker = IPAddress.Parse("81.82.83.84");

    private readonly ManualTimeProvider _time = new();
    private readonly WafEngineHolder _engines = new();
    private readonly BanList _bans;
    private readonly AutoBans _autoBans;
    private readonly string _dataDirectory = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));

    public BanTests()
    {
        _bans = new BanList(_time);
        _autoBans = new AutoBans(_bans, _engines);
        var configuration = Config(Rule("office", RuleAction.Allow, 1, When(ConditionField.ClientIp, ConditionOperator.InCidr, "203.0.113.0/24")));
        configuration.Settings.TrustedProxies.Add("10.0.0.5");
        configuration.Settings.AutoBan = new AutoBanSettings { BlockedRequests = 3 };
        _engines.Activate(WafEngine.Build(configuration, _time));
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDirectory))
        {
            Directory.Delete(_dataDirectory, recursive: true);
        }
    }

    [Theory]
    [InlineData(RequestAction.Blocked, true)]
    [InlineData(RequestAction.RateLimited, true)]
    [InlineData(RequestAction.ChallengeFailed, true)]
    [InlineData(RequestAction.Forwarded, false)]
    [InlineData(RequestAction.Challenged, false)]
    [InlineData(RequestAction.NoRoute, false)]
    [InlineData(RequestAction.Banned, false)]
    public void Only_blocked_requests_count(RequestAction action, bool counts)
    {
        Ban? ban = null;
        for (var i = 0; i < 3; i++)
        {
            ban = _autoBans.Observe(Attacker, action) ?? ban;
        }

        Assert.Equal(counts, ban is not null);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("10.0.0.5")]
    [InlineData("203.0.113.40")]
    public void Loopback_trusted_proxies_and_allowed_networks_are_never_banned(string address)
    {
        var ip = IPAddress.Parse(address);
        for (var i = 0; i < 10; i++)
        {
            Assert.Null(_autoBans.Observe(ip, RequestAction.Blocked));
        }

        Assert.True(_autoBans.IsExempt(ip));
    }

    [Fact]
    public void Without_automatic_bans_nothing_is_counted()
    {
        _engines.Activate(WafEngine.Build(Config(), _time));

        for (var i = 0; i < 10; i++)
        {
            Assert.Null(_autoBans.Observe(Attacker, RequestAction.Blocked));
        }
    }

    [Fact]
    public async Task A_banned_address_gets_403_without_inspection()
    {
        _bans.BanNow(Attacker, TimeSpan.FromMinutes(30), "abuse", "admin");
        var events = new CapturingSink();
        var forwarded = 0;
        var middleware = new BanMiddleware(_ => { forwarded++; return Task.CompletedTask; }, _autoBans, events, _time);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = Attacker;
        context.Response.Body = new MemoryStream();

        await middleware.InvokeAsync(context);

        Assert.Equal(0, forwarded);
        Assert.Equal(StatusCodes.Status403Forbidden, context.Response.StatusCode);
        Assert.Equal("1800", context.Response.Headers.RetryAfter.ToString());
        var wafEvent = Assert.Single(events.Events);
        Assert.Equal(WafEventKind.Banned, wafEvent.Kind);
        Assert.StartsWith(TrafficClassifier.BannedDetailPrefix, wafEvent.Detail, StringComparison.Ordinal);

        var other = new DefaultHttpContext();
        other.Connection.RemoteIpAddress = IPAddress.Parse("92.93.94.95");
        await middleware.InvokeAsync(other);
        Assert.Equal(1, forwarded);
    }

    [Fact]
    public void Banned_requests_are_classified()
    {
        var entry = new RequestLogEntry(DateTimeOffset.UnixEpoch, "81.82.83.84", "GET", "www.example.com", "/", null, RequestAction.Banned, WafEventKind.Banned, null, null, null, 403, 1);

        Assert.Equal(TrafficKind.Banned, TrafficClassifier.Classify(entry, failed: false).Kind);
        Assert.Equal(TrafficOutcome.Bad, TrafficClassifier.OutcomeOf(TrafficKind.Banned));
    }

    [Fact]
    public async Task Bans_are_stored_listed_and_lifted_in_bans_db()
    {
        var store = new BanStore(new StoragePaths(_dataDirectory, _dataDirectory));
        var now = _time.GetUtcNow();
        var ban = new Ban("81.82.83.84", now, now.AddMinutes(30), "abuse", 1, "admin");
        var ended = new Ban("2001:db8:1:2::/64", now.AddHours(-2), now.AddHours(-1), "old", 1, null);

        await store.SaveAsync(ban, TestContext.Current.CancellationToken);
        await store.SaveAsync(ended, TestContext.Current.CancellationToken);

        Assert.Equal([ban], await store.GetActiveAsync(now, TestContext.Current.CancellationToken));
        Assert.True(await store.MarkRemovedAsync("81.82.83.84", "wafctl", now.AddMinutes(1), TestContext.Current.CancellationToken));
        Assert.False(await store.MarkRemovedAsync("81.82.83.84", "wafctl", now.AddMinutes(2), TestContext.Current.CancellationToken));
        Assert.Empty(await store.GetActiveAsync(now, TestContext.Current.CancellationToken));
        Assert.Equal(["81.82.83.84"], (await store.GetRemovedSinceAsync(now, TestContext.Current.CancellationToken)).Select(r => r.Network));
    }
}
