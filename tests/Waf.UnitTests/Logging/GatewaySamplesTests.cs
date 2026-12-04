using System.Diagnostics.Metrics;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Logging;

/// <summary>The gateway's own metrics over time (GatewaySamples in metrics.db) and the sampler that fills it.</summary>
public sealed class GatewaySamplesTests : IDisposable
{
    /// <summary>Wednesday 2026-01-28 10:00:00 UTC.</summary>
    private static readonly DateTimeOffset Start = new(2026, 1, 28, 10, 0, 0, TimeSpan.Zero);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));
    private readonly SqliteMetricsStore _store;

    public GatewaySamplesTests()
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

    private static GatewaySample Sample(DateTimeOffset at, string metric, double value, string series = "") =>
        new(at.ToUnixTimeSeconds(), metric, series, value, 1, value, value);

    [Fact]
    public async Task Samples_of_a_minute_add_up_and_keep_their_lowest_and_highest_value()
    {
        await _store.InitializeAsync(Ct);
        await _store.WriteSamplesAsync([Sample(Start.AddSeconds(5), GatewayMetrics.WorkingSet, 100), Sample(Start.AddSeconds(20), GatewayMetrics.WorkingSet, 300)], Ct);
        await _store.WriteSamplesAsync([Sample(Start.AddSeconds(35), GatewayMetrics.WorkingSet, 200)], Ct); // the same minute again
        await _store.WriteSamplesAsync([Sample(Start.AddMinutes(1), GatewayMetrics.WorkingSet, 50), Sample(Start, GatewayMetrics.Bans, 7)], Ct);

        var samples = await _store.ReadSamplesAsync(Start, Start.AddMinutes(2), MetricsTier.Minute, [GatewayMetrics.WorkingSet], Ct);

        Assert.Equal(2, samples.Count);
        var first = samples[0];
        Assert.Equal((Start.ToUnixTimeSeconds(), 600d, 3L, 100d, 300d, 200d), (first.BucketStart, first.Sum, first.Count, first.Min, first.Max, first.Average));
        Assert.Equal(50, samples[1].Average);
    }

    [Fact]
    public async Task Samples_are_rolled_up_per_hour_and_removed_with_their_tier()
    {
        await _store.InitializeAsync(Ct);
        var healthy = "site/site-1";
        await _store.WriteSamplesAsync(
        [
            Sample(Start, GatewayMetrics.BackendHealthy, 1, healthy),
            Sample(Start.AddMinutes(10), GatewayMetrics.BackendHealthy, 0, healthy),
            Sample(Start.AddMinutes(20), GatewayMetrics.ConnectionsRefused, 4),
            Sample(Start.AddMinutes(30), GatewayMetrics.ConnectionsRefused, 6),
        ], Ct);

        // Two hours later the hour is complete and rolled up.
        await _store.MaintainAsync(new MetricsRetention(), Start.AddHours(2), Ct);
        var hourly = await _store.ReadSamplesAsync(Start, Start.AddHours(1), MetricsTier.Hour, [GatewayMetrics.BackendHealthy, GatewayMetrics.ConnectionsRefused], Ct);

        var health = Assert.Single(hourly, s => s.Metric == GatewayMetrics.BackendHealthy);
        Assert.Equal((healthy, 0d, 1d, 2L), (health.Series, health.Min, health.Max, health.Count));
        var refused = Assert.Single(hourly, s => s.Metric == GatewayMetrics.ConnectionsRefused);
        Assert.Equal(10, refused.Sum);
        Assert.Equal(10 / (2.0 * GatewaySample.IntervalSeconds), refused.PerSecond);

        // Long after the minute tier's retention the minutes are gone; the hour is still there.
        var later = Start + new MetricsRetention().For(MetricsTier.Minute) + TimeSpan.FromDays(2);
        await _store.MaintainAsync(new MetricsRetention(), later, Ct);
        Assert.Empty(await _store.ReadSamplesAsync(Start, Start.AddHours(1), MetricsTier.Minute, [GatewayMetrics.ConnectionsRefused], Ct));
        Assert.Equal(10, Assert.Single(await _store.ReadSamplesAsync(Start, Start.AddHours(1), MetricsTier.Hour, [GatewayMetrics.ConnectionsRefused], Ct)).Sum);
    }

    [Fact]
    public async Task An_older_database_gets_the_samples_table()
    {
        Directory.CreateDirectory(_directory);
        await using (var connection = new SqliteConnection($"Data Source={Path.Combine(_directory, "metrics.db")}"))
        {
            await connection.OpenAsync(Ct);
            await using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA user_version=8;";
            await command.ExecuteNonQueryAsync(Ct);
        }

        await _store.InitializeAsync(Ct);
        await _store.WriteSamplesAsync([Sample(Start, GatewayMetrics.Bans, 3)], Ct);

        Assert.Equal(3, Assert.Single(await _store.ReadSamplesAsync(Start, Start.AddMinutes(1), MetricsTier.Minute, [GatewayMetrics.Bans], Ct)).Sum);
    }

    [Fact]
    public async Task Requests_are_split_by_kind_name_and_route_per_bucket()
    {
        await _store.InitializeAsync(Ct);
        static long At(int seconds) => Start.AddSeconds(seconds).ToUnixTimeSeconds();
        await _store.WriteAsync(
        [
            new TrafficCount(At(1), TrafficKind.Forwarded, "", "site", 5),
            new TrafficCount(At(2), TrafficKind.AttackBlocked, "SqlInjection", "site", 2),
            new TrafficCount(At(61), TrafficKind.AttackBlocked, "SqlInjection", "api", 3),
            new TrafficCount(At(62), TrafficKind.AttackBlocked, "CrossSiteScripting", "api", 1),
        ], [], Ct);

        var query = new TrafficQuery(Start, Start.AddMinutes(2), MetricsTier.Minute, Types: [new TrafficType(TrafficKind.AttackBlocked)]);
        var byName = await _store.ReadBreakdownAsync(query, TrafficGrouping.Kind | TrafficGrouping.Name, Ct);
        var byRoute = await _store.ReadBreakdownAsync(query with { Types = null }, TrafficGrouping.Route, Ct);
        var onlyApi = await _store.ReadBreakdownAsync(query with { Route = "api" }, TrafficGrouping.None, Ct);

        Assert.Equal(
            [(At(0), "SqlInjection", 2L), (At(60), "CrossSiteScripting", 1L), (At(60), "SqlInjection", 3L)],
            byName.Select(r => (r.Start, r.Name, r.Count)).OrderBy(r => r.Start).ThenBy(r => r.Name, StringComparer.Ordinal));
        Assert.All(byName, r => Assert.Equal((TrafficKind.AttackBlocked, ""), (r.Kind, r.Route)));
        Assert.Equal([(At(0), "site", 7L), (At(60), "api", 4L)], byRoute.Select(r => (r.Start, r.Route, r.Count)));
        Assert.Equal([(At(60), 4L)], onlyApi.Select(r => (r.Start, r.Count)));
    }

    [Fact]
    public async Task The_sampler_keeps_gauges_counter_increases_and_additions_and_writes_finished_minutes()
    {
        using var meter = new Meter("FASoft.Waf.Tests." + Guid.NewGuid().ToString("N"));
        var open = 3;
        long refused = 100;
        meter.CreateObservableGauge(GatewayMetrics.ConnectionsOpen, () => open);
        meter.CreateObservableCounter(GatewayMetrics.ConnectionsRefused, () => refused);
        meter.CreateObservableGauge(GatewayMetrics.BackendHealthy, () => new[]
        {
            new Measurement<int>(1, new("cluster", "site"), new("destination", "site-1")),
            new Measurement<int>(0, new("cluster", "site"), new("destination", "site-2")),
        });
        var failures = meter.CreateCounter<long>(GatewayMetrics.ConfigurationFailures);
        meter.CreateObservableGauge("waf.not.sampled", () => 42);

        var time = new ManualTimeProvider();
        using var sampler = new GatewaySampler(meter, _store, time, NullLogger<GatewaySampler>.Instance);
        await _store.InitializeAsync(Ct);

        await sampler.SampleAsync(Start, Ct);
        Assert.Equal(3, sampler.Latest(GatewayMetrics.ConnectionsOpen)[""]);
        Assert.Empty(sampler.Latest(GatewayMetrics.ConnectionsRefused)); // the first sample only sets the start
        Assert.Equal(new Dictionary<string, double> { ["site/site-1"] = 1, ["site/site-2"] = 0 }, sampler.Latest(GatewayMetrics.BackendHealthy));
        Assert.Empty(sampler.Latest("waf.not.sampled"));

        open = 5;
        refused = 130;
        failures.Add(1);
        failures.Add(1);
        await sampler.SampleAsync(Start.AddSeconds(15), Ct);
        Assert.Equal(2, sampler.Latest(GatewayMetrics.ConnectionsRefused)[""]); // 30 in 15 seconds
        Assert.Equal(2 / 15.0, sampler.Latest(GatewayMetrics.ConfigurationFailures)[""]);

        // Nothing is written while the minute runs; the next minute writes it.
        Assert.Empty(await _store.ReadSamplesAsync(Start, Start.AddMinutes(2), MetricsTier.Minute, [GatewayMetrics.ConnectionsOpen], Ct));
        await sampler.SampleAsync(Start.AddSeconds(60), Ct);

        var written = await _store.ReadSamplesAsync(Start, Start.AddMinutes(1), MetricsTier.Minute, [.. GatewayMetrics.All.Keys], Ct);
        var connections = Assert.Single(written, s => s.Metric == GatewayMetrics.ConnectionsOpen);
        Assert.Equal((4d, 3d, 5d), (connections.Average, connections.Min, connections.Max));
        Assert.Equal(30, Assert.Single(written, s => s.Metric == GatewayMetrics.ConnectionsRefused).Sum);
        var configuration = Assert.Single(written, s => s.Metric == GatewayMetrics.ConfigurationFailures);
        Assert.Equal((2d, 2L), (configuration.Sum, configuration.Count)); // a round without failures is a sample of 0
        Assert.Equal(2, written.Count(s => s.Metric == GatewayMetrics.BackendHealthy));
        Assert.Contains(written, s => s.Metric == GatewayMetrics.WorkingSet); // the runtime's own meter
    }

    [Fact]
    public async Task Without_a_metrics_database_the_sampler_still_has_the_newest_values()
    {
        using var meter = new Meter("FASoft.Waf.Tests." + Guid.NewGuid().ToString("N"));
        meter.CreateObservableGauge(GatewayMetrics.Bans, () => 2);
        using var sampler = new GatewaySampler(meter, null, new ManualTimeProvider(), NullLogger<GatewaySampler>.Instance);

        await sampler.SampleAsync(Start, Ct);
        await sampler.SampleAsync(Start.AddMinutes(1), Ct);

        Assert.Equal(2, sampler.Latest(GatewayMetrics.Bans)[""]);
        Assert.False(File.Exists(Path.Combine(_directory, "metrics.db")));
    }
}
