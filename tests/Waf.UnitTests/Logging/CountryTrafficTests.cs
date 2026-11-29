using Microsoft.Data.Sqlite;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;

namespace FASoft.Waf.UnitTests.Logging;

public sealed class CountryTrafficTests : IDisposable
{
    private static readonly DateTimeOffset Start = new(2026, 11, 25, 10, 0, 0, TimeSpan.Zero);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));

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

    private static TrafficCounter Traffic()
    {
        var counter = new TrafficCounter();
        for (var i = 0; i < 6; i++)
        {
            counter.Add(Start, TrafficKind.Forwarded, "", "website", "8.8.8.8", null, "US");
        }

        counter.Add(Start, TrafficKind.RuleBlocked, "no-admin", "website", "2.2.2.2", "www.example.com/admin", "BE");
        counter.Add(Start, TrafficKind.RuleBlocked, "no-admin", "website", "2.2.2.3", "www.example.com/admin", "BE");
        counter.Add(Start, TrafficKind.Forwarded, "", "website", "2.2.2.2", null, "BE");
        counter.Add(Start, TrafficKind.BackendError, "", "website", "9.9.9.9", null, TrafficCounter.UnknownCountry);
        counter.Add(Start, TrafficKind.Forwarded, "", "website", "192.168.1.5", null, TrafficCounter.LocalCountry);
        counter.Add(Start, TrafficKind.Forwarded, "", "website", "1.1.1.1", null, null); // not counted by country
        return counter;
    }

    [Theory]
    [InlineData("BE", true)]
    [InlineData("US", true)]
    [InlineData("be", false)]
    [InlineData("unknown", false)]
    [InlineData("local", false)]
    [InlineData("other", false)]
    [InlineData(null, false)]
    public void Only_two_capital_letters_are_a_country(string? country, bool code)
    {
        Assert.Equal(code, TrafficCounter.IsCountryCode(country));
    }

    [Fact]
    public void Every_request_is_counted_by_country_bad_ones_also_as_a_source_country()
    {
        var take = Traffic().TakeCompleted(Start.AddMinutes(5), TimeSpan.Zero);

        var byCountry = take.CountryTraffic.GroupBy(c => c.Source).ToDictionary(g => g.Key, g => g.Sum(c => c.Count));
        Assert.Equal(new Dictionary<string, long> { ["US"] = 6, ["BE"] = 3, [TrafficCounter.UnknownCountry] = 1, [TrafficCounter.LocalCountry] = 1 }, byCountry);

        // The source countries of bad traffic stay as they were: only codes, only bad requests.
        Assert.Equal([("BE", 2L)], take.Countries.Select(c => (c.Source, c.Count)));
    }

    [Fact]
    public async Task The_counts_by_country_are_stored_by_outcome_and_rolled_up()
    {
        var store = new SqliteMetricsStore(Path.Combine(_directory, "metrics.db"));
        await store.InitializeAsync(Ct);
        await store.WriteAsync(Traffic().TakeCompleted(Start.AddHours(1), TimeSpan.Zero, all: true), Ct);
        var period = new TrafficQuery(Start, Start.AddHours(1), MetricsTier.Second);

        var countries = await store.ReadCountryTrafficAsync(period, Ct);

        Assert.Equal(
            [
                new CountryTraffic("US", 6, 0, 0),
                new CountryTraffic("BE", 1, 2, 0),
                new CountryTraffic(TrafficCounter.LocalCountry, 1, 0, 0),
                new CountryTraffic(TrafficCounter.UnknownCountry, 0, 0, 1),
            ],
            countries);

        // The kind filter applies: only the requests blocked by a rule.
        Assert.Equal([new CountryTraffic("BE", 0, 2, 0)], await store.ReadCountryTrafficAsync(period with { Types = [new TrafficType(TrafficKind.RuleBlocked, null)] }, Ct));

        // Rolled up into hours, the totals stay.
        await store.MaintainAsync(new MetricsRetention(), Start.AddDays(10), Ct);
        var hours = await store.ReadCountryTrafficAsync(new TrafficQuery(Start.AddHours(-1), Start.AddHours(2), MetricsTier.Hour), Ct);
        Assert.Equal(11, hours.Sum(c => c.Total));
        Assert.Equal((1L, 2L), (hours.Single(c => c.Country == "BE").Good, hours.Single(c => c.Country == "BE").Bad));
    }
}
