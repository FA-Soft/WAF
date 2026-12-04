using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Data.Sqlite;
using FASoft.Waf.Core.Tls;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Web;

/// <summary>The built-in dashboards of the Performance page (the Grafana dashboards without Grafana).</summary>
public sealed class BuiltInDashboardTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 12, 0, 30, TimeSpan.Zero);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));
    private readonly SqliteMetricsStore _store;

    public BuiltInDashboardTests()
    {
        _store = new SqliteMetricsStore(Path.Combine(_directory, "metrics.db"));
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private static PerformanceQuery Parse(string query) => PerformanceQuery.Parse(new QueryCollection(QueryHelpers.ParseQuery(query)));

    private sealed class Vitals(Dictionary<string, Dictionary<string, double>> latest) : IGatewayVitals
    {
        public DateTimeOffset Started => Now.AddHours(-26).AddMinutes(-5);

        public IReadOnlyDictionary<string, double> Latest(string metric) => latest.TryGetValue(metric, out var values) ? values : [];
    }

    private static Dashboards.Context Context() => new(
        new Vitals(new()
        {
            [GatewayMetrics.FailClosed] = new() { [""] = 0 },
            [GatewayMetrics.WorkingSet] = new() { [""] = 900L << 20 },
            [GatewayMetrics.MemoryLimit] = new() { [""] = 1024L << 20 },
            [GatewayMetrics.ConnectionsOpen] = new() { [""] = 12 },
            [GatewayMetrics.BackendHealthy] = new() { ["site/site-1"] = 1, ["site/site-2"] = 0, ["api/api-1"] = 0 },
        }),
        42,
        [new CertificateStatus("www.example.com", FASoft.Waf.Core.Configuration.CertificateSource.LetsEncrypt, CertificateState.ExpiresSoon, null, null, Now.UtcDateTime.AddDays(5), null)],
        null);

    private async Task FillAsync()
    {
        await _store.InitializeAsync(Ct);
        var minute = Now.AddMinutes(-10).ToUnixTimeSeconds();
        await _store.WriteAsync(
        [
            new TrafficCount(minute, TrafficKind.Forwarded, "", "site", 600),
            new TrafficCount(minute, TrafficKind.AttackBlocked, "SqlInjection", "site", 60),
            new TrafficCount(minute, TrafficKind.RuleBlocked, "no-admin", "site", 6),
            new TrafficCount(minute, TrafficKind.WouldBeBlocked, "CrossSiteScripting", "site", 3),
            new TrafficCount(Now.AddMinutes(-1).ToUnixTimeSeconds(), TrafficKind.Forwarded, "", "site", 270),
            new TrafficCount(Now.AddMinutes(-1).ToUnixTimeSeconds(), TrafficKind.NoBackend, "", "api", 30),
        ], [], Ct);
        await _store.WriteSamplesAsync(
        [
            new GatewaySample(minute, GatewayMetrics.WorkingSet, "", 4 * 500e6, 4, 450e6, 550e6),
            new GatewaySample(minute, GatewayMetrics.CpuTime, "", 6, 4, 1, 2),
            new GatewaySample(minute, GatewayMetrics.CpuCount, "", 16, 4, 4, 4),
            new GatewaySample(minute, GatewayMetrics.BackendHealthy, "site/site-2", 2, 4, 0, 1),
        ], Ct);
    }

    /// <summary>The point of the minute <see cref="FillAsync"/> writes to.</summary>
    private static int Index(BuiltInDashboard dashboard) =>
        dashboard.Times.ToList().IndexOf(MetricsBuckets.Start(dashboard.Tier, Now.AddMinutes(-10).ToUnixTimeSeconds()));

    private Task<BuiltInDashboard> BuildAsync(string query) =>
        Dashboards.BuildAsync(Parse(query).View, _store, new MetricsRetention(), Parse(query), Context(), Now, Ct);

    [Fact]
    public void The_dashboards_are_views_of_the_page_and_have_no_live_period()
    {
        var traffic = Parse("");
        Assert.Equal((Dashboards.Traffic, false, true), (traffic.View, traffic.IsDashboard, traffic.IsLive));

        var health = Parse("view=health");
        Assert.Equal((Dashboards.Health, true, "1h"), (health.View, health.IsDashboard, health.Period));
        Assert.Equal("performance?view=health&period=1h", health.Url());
        Assert.Equal(health.Url(), Parse(health.Url()[(health.Url().IndexOf('?', StringComparison.Ordinal) + 1)..]).Url());

        Assert.Equal("7d", Parse("view=attacks&period=7d").Period);
        Assert.Equal(Dashboards.Traffic, Parse("view=grafana").View);
    }

    [Theory]
    [InlineData("1h", MetricsTier.Minute)]
    [InlineData("24h", MetricsTier.Minute)]
    [InlineData("7d", MetricsTier.Hour)]
    [InlineData("30d", MetricsTier.Day)] // hours are kept for less than 30 days
    [InlineData("1y", MetricsTier.Week)] // days are kept for less than a year
    public void A_dashboard_has_at_most_a_point_per_minute(string period, MetricsTier tier)
    {
        var (from, to) = Parse("view=overview&period=" + period).Range(Now);
        Assert.Equal(tier, Dashboards.TierFor(from, to, Now, new MetricsRetention()));
    }

    [Fact]
    public async Task The_overview_shows_the_current_state_and_the_traffic_by_outcome()
    {
        await FillAsync();
        var overview = await BuildAsync("view=overview");

        var stats = overview.Stats.ToDictionary(s => s.Id);
        Assert.Equal(DashboardTone.Ok, stats["engine"].Tone);
        Assert.Equal("42", stats["version"].Value);
        Assert.Equal(DashboardTone.Danger, stats["certificates"].Tone); // 5 days left
        Assert.Equal(DashboardTone.Danger, stats["server-errors"].Tone); // 30 of 300 in the last 5 minutes
        Assert.Equal(1, double.Parse(stats["rate"].Value, System.Globalization.CultureInfo.CurrentCulture));

        var outcome = overview.Charts.Single(c => c.Id == "by-outcome");
        Assert.True(outcome.Stacked);
        Assert.Equal(61, overview.Times.Count); // 11:00 to 12:00, the running minute included
        var good = outcome.Lines.Single(l => l.Color == "ok");
        Assert.Equal(603 / 60.0, good.Values[Index(overview)]); // 600 forwarded and 3 that would be blocked, in a minute
        Assert.Equal(0, good.Values[0]); // no requests: 0, not a gap
        Assert.NotEmpty(Assert.Single(overview.Charts.Single(c => c.Id == "attack-categories").Lines).Label);
        Assert.Equal(["site", "api"], overview.Bars.Single(b => b.Id == "top-routes").Rows.Select(r => r.Label));
    }

    [Fact]
    public async Task The_overview_lists_app_certificates_and_client_secrets_soonest_first()
    {
        await FillAsync();
        var context = Context() with
        {
            Credentials =
            [
                new("E-mail (Microsoft 365): certificate", Now.UtcDateTime.AddDays(300), "email"),
                new("Identity provider entra: client secret", Now.UtcDateTime.Date.AddDays(-2), "identity-providers"),
                new("E-mail (Microsoft 365): client secret", Now.UtcDateTime.Date.AddDays(10), "email"),
            ],
        };
        var overview = await Dashboards.BuildAsync(Dashboards.Overview, _store, new MetricsRetention(), Parse("view=overview"), context, Now, Ct);

        var rows = overview.Bars.Single(b => b.Id == "app-credential-days").Rows;
        Assert.Equal(
            [("Identity provider entra: client secret", Text.T("Expired"), DashboardTone.Danger), ("E-mail (Microsoft 365): client secret", "10", DashboardTone.Warn), ("E-mail (Microsoft 365): certificate", "300", DashboardTone.Ok)],
            rows.Select(r => (r.Label, r.Text, r.Tone)));
        Assert.Empty((await BuildAsync("view=overview")).Bars.Single(b => b.Id == "app-credential-days").Rows);
    }

    [Fact]
    public async Task The_attack_dashboard_separates_blocks_from_detections()
    {
        await FillAsync();
        var attacks = await BuildAsync("view=attacks&period=24h");

        var blocked = attacks.Charts.Single(c => c.Id == "blocked-would-block");
        Assert.Equal(2, blocked.Lines.Count);
        Assert.Equal(66 / 60.0, blocked.Lines[0].Values.Max());
        Assert.Equal(3 / 60.0, blocked.Lines[1].Values.Max());
        Assert.Single(attacks.Charts.Single(c => c.Id == "rule-blocks").Lines);
    }

    [Fact]
    public async Task The_backend_dashboard_counts_clusters_down_and_on_failover()
    {
        await FillAsync();
        var backends = await BuildAsync("view=backends");

        var stats = backends.Stats.ToDictionary(s => s.Id);
        Assert.Equal(("1", DashboardTone.Danger), (stats["clusters-down"].Value, stats["clusters-down"].Tone)); // api
        Assert.Equal(("1", DashboardTone.Warn), (stats["clusters-failover"].Value, stats["clusters-failover"].Tone)); // site
        Assert.Equal(0, backends.Charts.Single(c => c.Id == "backend-health").Lines.Single().Values[Index(backends)]); // unhealthy at some moment
        Assert.Contains(backends.Charts.Single(c => c.Id == "server-errors").Lines, l => l.Label.StartsWith("api", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_health_dashboard_shows_memory_of_the_limit_cpu_and_uptime()
    {
        await FillAsync();
        var health = await BuildAsync("view=health");

        var stats = health.Stats.ToDictionary(s => s.Id);
        Assert.Equal(DashboardTone.Danger, stats["memory"].Tone); // 88%
        Assert.Equal("12", stats["connections"].Value);
        Assert.Equal(Text.T("{0} d {1} h", 1, 2), stats["uptime"].Value);
        var cpu = health.Charts.Single(c => c.Id == "cpu").Lines.Single();
        Assert.Equal(6 / (4.0 * GatewaySample.IntervalSeconds) / 4, cpu.Values[Index(health)]); // of 4 cores
        Assert.Equal(500e6, health.Charts.Single(c => c.Id == "memory").Lines[0].Values[Index(health)]);
    }

    [Fact]
    public async Task The_page_script_gets_every_panel_by_its_id()
    {
        await FillAsync();
        foreach (var view in new[] { Dashboards.Overview, Dashboards.Attacks, Dashboards.Backends, Dashboards.Health })
        {
            var dashboard = await BuildAsync("view=" + view);
            using var json = JsonDocument.Parse(dashboard.ToJson());
            var root = json.RootElement;

            Assert.Equal(view, root.GetProperty("view").GetString());
            Assert.Equal(dashboard.Times.Count, root.GetProperty("times").GetArrayLength());
            Assert.All(dashboard.Charts, c => Assert.Equal(c.Lines.Count, root.GetProperty("charts").GetProperty(c.Id).GetProperty("lines").GetArrayLength()));
            Assert.All(dashboard.Stats, s => Assert.Equal(s.Value, root.GetProperty("stats").GetProperty(s.Id).GetProperty("value").GetString()));
            Assert.All(dashboard.Bars, b => Assert.True(root.GetProperty("bars").TryGetProperty(b.Id, out _)));
            Assert.Equal(dashboard.Charts.Count(), dashboard.Charts.Select(c => c.Id).Distinct().Count());
        }
    }
}
