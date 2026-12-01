using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Hosting;

/// <summary>
/// Requests logged before their client's location was known: the addresses wait in a backlog that is looked up when
/// no new address waits, and their earlier requests get the country in the request log and the traffic counts.
/// </summary>
public sealed class LocationBacklogTests : IDisposable
{
    /// <summary>Two minutes before a full hour, so the hour is rolled up before the correction and again after it.</summary>
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 12, 58, 0, TimeSpan.Zero);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));
    private readonly StoragePaths _paths;
    private readonly ManualTimeProvider _time = new() { Now = T0 };

    public LocationBacklogTests()
    {
        _paths = new StoragePaths(_directory, _directory);
        _paths.EnsureDataDirectory();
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

    private sealed class ScramblingProtector : IApiKeyProtector
    {
        public byte[] Protect(byte[] plaintext) => [0xEE, .. plaintext.Select(b => (byte)(b ^ 0x5A))];

        public byte[] Unprotect(byte[] protectedData) => [.. protectedData.Skip(1).Select(b => (byte)(b ^ 0x5A))];
    }

    /// <summary>Stands in for ip2location.io: 8.8.8.8 is in the US, 31.13.64.1 in Germany, the rest unknown.</summary>
    private sealed class FakeService : HttpMessageHandler
    {
        public ConcurrentQueue<string> Lookups { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var ip = System.Web.HttpUtility.ParseQueryString(request.RequestUri!.Query)["ip"]!;
            Lookups.Enqueue(ip);
            var json = ip switch
            {
                "8.8.8.8" => """{"ip":"8.8.8.8","country_code":"US","country_name":"United States of America"}""",
                "31.13.64.1" => """{"ip":"31.13.64.1","country_code":"DE","country_name":"Germany"}""",
                _ => $$"""{"ip":"{{ip}}","country_code":null}""",
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") });
        }
    }

    private static RequestLogEntry Entry(DateTimeOffset at, string ip, RequestAction action = RequestAction.Forwarded) =>
        new(at, ip, "GET", "www.example.com", "/", "website", action, action == RequestAction.Blocked ? WafEventKind.RuleBlocked : null,
            action == RequestAction.Blocked ? "block-de" : null, null, null, action == RequestAction.Blocked ? 403 : 200, 1);

    [Fact]
    public async Task Earlier_requests_get_their_country_in_the_log_and_the_counts_once_the_backlog_is_looked_up()
    {
        // Requests of the past, logged and counted while their locations were not known.
        RequestLogEntry[] entries =
        [
            Entry(T0, "8.8.8.8"), Entry(T0.AddSeconds(1), "8.8.8.8"), Entry(T0.AddSeconds(2), "8.8.8.8"),
            Entry(T0.AddSeconds(10), "::ffff:31.13.64.1", RequestAction.Blocked), Entry(T0.AddSeconds(11), "::ffff:31.13.64.1", RequestAction.Blocked),
            Entry(T0.AddSeconds(20), "9.9.9.9"),
            Entry(T0.AddSeconds(30), "192.168.1.7"),
        ];
        var log = new SqliteRequestLogStore(_paths);
        await log.InitializeAsync(Ct);
        await log.WriteAsync(entries, Ct);

        var metrics = new SqliteMetricsStore(Path.Combine(_directory, SqliteMetricsStore.FileName));
        await metrics.InitializeAsync(Ct);
        var counter = new TrafficCounter();
        foreach (var entry in entries)
        {
            var (kind, name) = TrafficClassifier.Classify(entry, failed: false);
            counter.Add(entry.Timestamp, kind, name, entry.RouteName, entry.ClientIp, TrafficClassifier.Destination(entry),
                entry.ClientIp.StartsWith("192.168.", StringComparison.Ordinal) ? TrafficCounter.LocalCountry : TrafficCounter.UnknownCountry);
        }

        await metrics.WriteAsync(counter.TakeCompleted(T0.AddMinutes(5), TimeSpan.Zero, all: true), Ct);

        // The location service, switched on.
        await ConfigurationStore.Create(_paths, _time).InitializeAsync(Ct);
        var fake = new FakeService();
        var options = new LocationOptions { BacklogLookupsPerSecond = 100, LookupsPerSecond = 100 };
        using var service = new IpLocationService(
            LocationStore.Create(_paths), LocationSettingsStore.Create(_paths, new ScramblingProtector(), _time), AuditLogStore.Create(_paths, _time),
            ConfigurationStore.Create(_paths, _time), options, _time, NullLogger<IpLocationService>.Instance,
            handler: fake, logCountries: new RequestLogCountries(_paths), metrics: metrics);
        await service.StartAsync(Ct);
        await service.Ready;
        Assert.Empty(await service.SaveSettingsAsync(true, 1000, null, removeKey: false, new AuditActor("alice", "192.0.2.10", "admin UI"), Ct));

        // The search of the request log finds the public addresses without a location; local ones are never sent.
        _time.Advance(TimeSpan.FromMinutes(4));
        await metrics.MaintainAsync(new MetricsRetention(), _time.GetUtcNow(), Ct); // 12:00–13:00 is rolled up: unknown there too
        await service.RunCorrectionsAsync(Ct);
        // Looked up, and done with (an address leaves the backlog just after its answer is stored).
        await WaitUntilAsync(() => fake.Lookups.Count >= 3 && service.Status.Backlog == 0, "the backlog is looked up", () => _time.Advance(TimeSpan.FromSeconds(1)));
        Assert.Equal(["31.13.64.1", "8.8.8.8", "9.9.9.9"], fake.Lookups.Order(StringComparer.Ordinal));

        // A few minutes later (when everything of before the lookup is stored), the earlier requests get their country.
        _time.Advance(IpLocationService.CorrectionDelay + TimeSpan.FromSeconds(1));
        await service.RunCorrectionsAsync(Ct);
        Assert.Equal(5, service.Status.Corrected);

        var countries = new RequestLogCountries(_paths);
        Assert.Equal(["192.168.1.7", "9.9.9.9"], (await countries.FindUnlocatedAsync(_time.GetUtcNow(), 100, Ct)).Select(c => c.Ip).Order(StringComparer.Ordinal));
        Assert.Empty(await countries.AssignAsync("8.8.8.8", "US", _time.GetUtcNow(), Ct)); // nothing left to correct

        var minute = new TrafficQuery(T0, T0.AddMinutes(1), MetricsTier.Minute);
        var byCountry = (await metrics.ReadCountryTrafficAsync(minute, Ct)).ToDictionary(c => c.Country);
        Assert.Equal((3L, 0L), (byCountry["US"].Good, byCountry["US"].Bad));
        Assert.Equal((0L, 2L), (byCountry["DE"].Good, byCountry["DE"].Bad));
        Assert.Equal(1L, byCountry[TrafficCounter.UnknownCountry].Total); // 9.9.9.9: the service does not know it
        Assert.Equal(1L, byCountry[TrafficCounter.LocalCountry].Total);
        Assert.Equal([new LiveSourceCount("DE", 2)], await metrics.ReadTopCountriesAsync(minute, 10, Ct)); // a source country of bad traffic

        // The hour was rolled up before; the next run rolls it up again with the countries.
        await metrics.MaintainAsync(new MetricsRetention(), _time.GetUtcNow(), Ct);
        var hour = (await metrics.ReadCountryTrafficAsync(new TrafficQuery(T0.AddMinutes(-58), T0.AddMinutes(2), MetricsTier.Hour), Ct)).ToDictionary(c => c.Country);
        Assert.Equal((3L, 2L, 1L), (hour["US"].Total, hour["DE"].Total, hour[TrafficCounter.UnknownCountry].Total));

        await service.StopAsync(Ct);
    }

    [Fact]
    public async Task A_move_never_takes_more_than_was_counted_as_unknown()
    {
        var metrics = new SqliteMetricsStore(Path.Combine(_directory, SqliteMetricsStore.FileName));
        await metrics.InitializeAsync(Ct);
        var counter = new TrafficCounter();
        counter.Add(T0, TrafficKind.Forwarded, "", "website", "8.8.8.8", "www.example.com/", TrafficCounter.UnknownCountry);
        counter.Add(T0, TrafficKind.Forwarded, "", "website", "8.8.8.8", "www.example.com/", "US"); // counted with its country already
        await metrics.WriteAsync(counter.TakeCompleted(T0.AddMinutes(5), TimeSpan.Zero, all: true), Ct);

        var moved = await metrics.MoveFromUnknownCountryAsync([new CountryMove(T0.ToUnixTimeSeconds(), TrafficKind.Forwarded, "US", 5)], Ct);

        Assert.Equal(1, moved);
        var byCountry = (await metrics.ReadCountryTrafficAsync(new TrafficQuery(T0, T0.AddMinutes(1), MetricsTier.Minute), Ct)).ToDictionary(c => c.Country);
        Assert.Equal(2L, byCountry["US"].Good);
        Assert.False(byCountry.ContainsKey(TrafficCounter.UnknownCountry));
    }

    [Fact]
    public async Task Without_a_request_log_or_traffic_counts_there_is_nothing_to_correct()
    {
        var countries = new RequestLogCountries(_paths);
        Assert.Empty(await countries.FindUnlocatedAsync(T0, 10, Ct));
        Assert.Empty(await countries.AssignAsync("8.8.8.8", "US", T0, Ct));
        var metrics = new SqliteMetricsStore(Path.Combine(_directory, SqliteMetricsStore.FileName));
        Assert.Equal(0, await metrics.MoveFromUnknownCountryAsync([new CountryMove(T0.ToUnixTimeSeconds(), TrafficKind.Forwarded, "US", 1)], Ct));
    }

    [Fact]
    public void Invalid_backlog_settings_are_refused()
    {
        var errors = new LocationOptions { BacklogLookupsPerSecond = 0, BacklogBudgetPercent = 101, BacklogScanMinutes = 0 }.Validate();
        Assert.Equal(3, errors.Count);
    }

    /// <summary>Waits until <paramref name="condition"/> holds, doing <paramref name="step"/> (moving the clock) each round.</summary>
    private static async Task WaitUntilAsync(Func<bool> condition, string what, Action? step = null)
    {
        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, $"Timed out waiting until {what}.");
            step?.Invoke();
            await Task.Delay(20, Ct);
        }
    }
}
