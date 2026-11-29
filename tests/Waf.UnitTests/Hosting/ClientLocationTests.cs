using System.Net;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;

namespace FASoft.Waf.UnitTests.Hosting;

public class ClientLocationTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("10.1.2.3")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.0.137")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.10.1")]
    [InlineData("100.64.1.1")]
    [InlineData("0.0.0.0")]
    [InlineData("192.0.2.5")]
    [InlineData("198.51.100.7")]
    [InlineData("203.0.113.7")]
    [InlineData("224.0.0.251")]
    [InlineData("255.255.255.255")]
    [InlineData("::1")]
    [InlineData("::")]
    [InlineData("fe80::91d6:3886:ac79:7cc6")] // the example of the issue: link-local
    [InlineData("fd12:3456::1")]
    [InlineData("ff02::1")]
    [InlineData("2001:db8::5")]
    [InlineData("::ffff:192.168.1.1")]
    public void Local_and_special_addresses_are_never_sent(string address)
    {
        Assert.True(LocalAddress.IsLocal(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("141.135.46.250")]
    [InlineData("172.32.0.1")]
    [InlineData("100.128.0.1")]
    [InlineData("2a02:1810::1")]
    [InlineData("::ffff:8.8.4.4")]
    public void Public_addresses_are_looked_up(string address)
    {
        Assert.False(LocalAddress.IsLocal(IPAddress.Parse(address)));
    }

    [Fact]
    public void A_full_answer_gives_the_location()
    {
        var result = Ip2LocationClient.Parse("""
            {"ip":"8.8.8.8","country_code":"US","country_name":"United States of America","region_name":"California",
             "city_name":"Mountain View","latitude":37.38605,"longitude":-122.08385,"zip_code":"94035","time_zone":"-07:00",
             "asn":"15169","as":"Google LLC","is_proxy":false}
            """, Now);

        Assert.Equal(LocationStatus.Found, result.Status);
        var location = result.Location!;
        Assert.Equal(("US", "United States of America", "California", "Mountain View"), (location.CountryCode, location.CountryName, location.Region, location.City));
        Assert.Equal((37.38605, -122.08385), (location.Latitude!.Value, location.Longitude!.Value));
        Assert.Equal((15169L, "Google LLC", "94035", "-07:00"), (location.Asn!.Value, location.AsName, location.ZipCode, location.TimeZone));
        Assert.False(location.IsProxy);
        Assert.Equal(Now, location.LookedUpAt);
    }

    [Fact]
    public void The_answer_of_the_issue_is_an_address_without_location_not_an_error()
    {
        // Without a key: every field null, and a message about the daily limit, which is information, not a refusal.
        var result = Ip2LocationClient.Parse("""
            {"ip":"fe80::91d6:3886:ac79:7cc6","country_code":null,"country_name":null,"region_name":null,"city_name":null,
             "latitude":null,"longitude":null,"zip_code":null,"time_zone":null,"asn":null,"as":null,"is_proxy":false,
             "message":"Limit to 1,000 queries per day. Sign up for a Free plan at https://www.ip2location.io to get 50K queries per month."}
            """, Now);

        Assert.Equal(LocationStatus.NotFound, result.Status);
        Assert.False(result.LimitReached);
        Assert.Null(result.Error);
        Assert.Null(result.Location!.CountryCode);
    }

    [Fact]
    public void A_proxy_and_placeholders_are_read()
    {
        var result = Ip2LocationClient.Parse("""{"ip":"1.2.3.4","country_code":"-","country_name":"-","asn":64500,"is_proxy":true}""", Now);

        Assert.Equal(LocationStatus.NotFound, result.Status);
        Assert.Null(result.Location!.CountryCode);
        Assert.Null(result.Location.CountryName);
        Assert.Equal(64500L, result.Location.Asn);
        Assert.True(result.Location.IsProxy);
    }

    [Theory]
    [InlineData("""{"error":{"error_code":10001,"error_message":"Invalid API key or insufficient query."}}""", false)]
    [InlineData("""{"error":{"error_code":10002,"error_message":"Daily query limit exceeded."}}""", true)]
    [InlineData("""{"error":"Monthly quota reached"}""", true)]
    public void An_error_answer_is_a_failed_lookup(string json, bool limitReached)
    {
        var result = Ip2LocationClient.Parse(json, Now);

        Assert.Equal(LocationStatus.Failed, result.Status);
        Assert.Null(result.Location);
        Assert.Equal(limitReached, result.LimitReached);
        Assert.StartsWith("The location service answered: ", result.Error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[1,2]")]
    [InlineData("")]
    public void An_unreadable_answer_is_a_failed_lookup(string body)
    {
        Assert.Equal(LocationStatus.Failed, Ip2LocationClient.Parse(body, Now).Status);
    }

    [Theory]
    [InlineData(LocationStatus.Found, 29, false)]
    [InlineData(LocationStatus.Found, 30, true)]
    [InlineData(LocationStatus.NotFound, 29, false)]
    [InlineData(LocationStatus.NotFound, 31, true)]
    public void An_answer_is_looked_up_again_after_a_month(LocationStatus status, int daysAgo, bool due)
    {
        Assert.Equal(due, IpLocationService.IsDue(status, Now.AddDays(-daysAgo), Now, TimeSpan.FromDays(30), TimeSpan.FromHours(1)));
    }

    [Theory]
    [InlineData(59, false)]
    [InlineData(60, true)]
    public void A_failed_lookup_is_tried_again_after_an_hour(int minutesAgo, bool due)
    {
        Assert.Equal(due, IpLocationService.IsDue(LocationStatus.Failed, Now.AddMinutes(-minutesAgo), Now, TimeSpan.FromDays(30), TimeSpan.FromHours(1)));
    }

    [Fact]
    public void Invalid_host_settings_are_refused()
    {
        var errors = new LocationOptions { BaseUrl = "ftp://x", LookupsPerSecond = 0, MaxCached = 1, QueueLength = 1, RefreshAfterDays = 0, RetryFailedAfterMinutes = 0 }.Validate();

        Assert.Equal(6, errors.Count);
        Assert.Empty(new LocationOptions().Validate());
    }

    [Fact]
    public async Task Locations_are_stored_with_when_they_were_looked_up_and_last_seen()
    {
        var folder = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"));
        var store = new LocationStore(Path.Combine(folder, LocationStore.FileName));
        await store.InitializeAsync(TestContext.Current.CancellationToken);
        var location = new FASoft.Waf.Engine.ClientLocation("BE", "Belgium", "Flanders", "Antwerp", 51.2, 4.4, "2000", "+01:00", 5432, "Proximus", LookedUpAt: Now);

        await store.SaveAsync(new StoredLocation("141.135.46.250", location, LocationStatus.Found, Now, Now), TestContext.Current.CancellationToken);
        await store.TouchAsync([("141.135.46.250", Now.AddDays(3))], TestContext.Current.CancellationToken);
        await store.AddLookupAsync(Now, TestContext.Current.CancellationToken);
        await store.AddLookupAsync(Now, TestContext.Current.CancellationToken);

        var stored = await store.GetAsync("141.135.46.250", TestContext.Current.CancellationToken);
        Assert.Equal(location, stored!.Location);
        Assert.Equal((LocationStatus.Found, Now, Now.AddDays(3)), (stored.Status, stored.LookedUpAt, stored.LastSeenAt));
        Assert.Equal(2, await store.GetLookupsAsync(Now, TestContext.Current.CancellationToken));
        Assert.Equal(0, await store.GetLookupsAsync(Now.AddDays(1), TestContext.Current.CancellationToken));

        // Not seen for longer than the request log keeps entries: deleted.
        await store.DeleteNotSeenSinceAsync(Now.AddDays(4), TestContext.Current.CancellationToken);
        Assert.Null(await store.GetAsync("141.135.46.250", TestContext.Current.CancellationToken));
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(folder, recursive: true);
    }
}
