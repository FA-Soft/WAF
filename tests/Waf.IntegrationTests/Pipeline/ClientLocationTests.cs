using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// A stand-in for ip2location.io on a local port: answers <c>GET /?ip=…</c> with a fixed location per address and
/// counts the lookups. The real service is never called by the tests.
/// </summary>
public sealed class FakeIp2Location : IAsyncDisposable
{
    private readonly WebApplication _app;

    private FakeIp2Location(WebApplication app, int port)
    {
        _app = app;
        Port = port;
    }

    public int Port { get; }

    /// <summary>The addresses looked up, in order.</summary>
    public ConcurrentQueue<string> Lookups { get; } = new();

    /// <summary>The API keys that came with the lookups ("" without one).</summary>
    public ConcurrentQueue<string> Keys { get; } = new();

    public static async Task<FakeIp2Location> StartAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        var app = builder.Build();
        FakeIp2Location? fake = null;
        app.MapGet("/", (string ip, string? key) =>
        {
            fake!.Lookups.Enqueue(ip);
            fake.Keys.Enqueue(key ?? string.Empty);
            return ip switch
            {
                "8.8.8.8" => Results.Text("""
                    {"ip":"8.8.8.8","country_code":"US","country_name":"United States of America","region_name":"California",
                     "city_name":"Mountain View","latitude":37.38605,"longitude":-122.08385,"zip_code":"94035","time_zone":"-07:00",
                     "asn":"15169","as":"Google LLC","is_proxy":false}
                    """, "application/json"),
                "4.4.4.4" => Results.Text("""{"error":{"error_code":10002,"error_message":"Daily query limit exceeded."}}""", "application/json"),
                _ => Results.Text($$"""{"ip":"{{ip}}","country_code":"BE","country_name":"Belgium","region_name":"Flanders","city_name":"Antwerp","asn":"5432","as":"Proximus","is_proxy":true}""", "application/json"),
            };
        });
        await app.StartAsync();
        var address = new Uri(app.Urls.First());
        fake = new FakeIp2Location(app, address.Port);
        return fake;
    }

    public async ValueTask DisposeAsync() => await _app.DisposeAsync();
}

/// <summary>A gateway behind a trusted proxy (127.0.0.1), so tests can send requests from any client address.</summary>
public sealed class ClientLocationGateway : AdminGateway
{
    public FakeIp2Location Service { get; private set; } = null!;

    protected override async ValueTask BeforeStartAsync()
    {
        await base.BeforeStartAsync();
        Service = await FakeIp2Location.StartAsync();
    }

    protected override IEnumerable<string> ExtraArgs =>
    [
        "--Gateway:Settings:TrustedProxies:0=127.0.0.1",
        $"--Gateway:Locations:BaseUrl=http://127.0.0.1:{Service.Port}/",
        "--Gateway:Locations:LookupsPerSecond=100",
        .. new RouteArgs().Add("website", [("http", A.Port)], hosts: ["www.example.com"]).ToArray(),
    ];

    protected override async ValueTask AfterStopAsync()
    {
        await base.AfterStopAsync();
        if (Service is not null)
        {
            await Service.DisposeAsync();
        }
    }
}

public sealed class ClientLocationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task SendFromAsync(ClientLocationGateway gateway, string clientIp)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{gateway.HttpPort}/"));
        request.Headers.Host = "www.example.com";
        request.Headers.Add("X-Forwarded-For", clientIp);
        using var response = await gateway.Public.SendAsync(request, Ct);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, $"Timed out waiting until {what}.");
            await Task.Delay(50, Ct);
        }
    }

    private static Task<string> SaveSettingsAsync(ClientLocationGateway gateway, bool enabled, int budget = 1000, string? key = null) =>
        gateway.PostAsync("/locations", "client-locations", new Dictionary<string, string>
        {
            ["Model.Enabled"] = enabled ? "true" : "false",
            ["Model.DailyBudget"] = budget.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Model.ApiKey"] = key ?? string.Empty,
        });

    [Fact]
    public async Task New_addresses_are_looked_up_once_and_their_location_is_shown()
    {
        await using var gateway = new ClientLocationGateway();
        await gateway.InitializeAsync();
        var locations = gateway.App.Services.GetRequiredService<IClientLocations>();

        // Off by default: nothing is sent.
        await SendFromAsync(gateway, "1.1.1.1");
        await Task.Delay(500, Ct);
        Assert.Empty(gateway.Service.Lookups);
        Assert.Contains("No client address is sent anywhere.", await gateway.GetPageAsync("/locations"), StringComparison.Ordinal);

        // Switched on (with an API key): a new public address is looked up in the background; the request is not held up.
        var page = await SaveSettingsAsync(gateway, enabled: true, key: "TESTKEY-1234567890");
        Assert.Contains("The client location settings are saved.", page, StringComparison.Ordinal);
        await SendFromAsync(gateway, "8.8.8.8");
        await WaitUntilAsync(() => locations.Find(IPAddress.Parse("8.8.8.8"))?.CountryCode == "US", "8.8.8.8 is located");
        var google = locations.Find(IPAddress.Parse("8.8.8.8"))!;
        Assert.Equal(("California", "Mountain View", 15169L, "Google LLC"), (google.Region, google.City, google.Asn!.Value, google.AsName));
        Assert.Equal("TESTKEY-1234567890", gateway.Service.Keys.Single());

        // Known: no second lookup.
        for (var i = 0; i < 3; i++)
        {
            await SendFromAsync(gateway, "8.8.8.8");
        }

        await Task.Delay(300, Ct);
        Assert.Single(gateway.Service.Lookups, ip => ip == "8.8.8.8");

        // Local and special addresses are never sent; they are "Local network".
        foreach (var local in new[] { "192.168.0.137", "10.0.0.5", "fe80::91d6:3886:ac79:7cc6", "127.0.0.1" })
        {
            await SendFromAsync(gateway, local);
            Assert.True(locations.Find(IPAddress.Parse(local))!.IsLocal);
        }

        await SendFromAsync(gateway, "2.2.2.2");
        await WaitUntilAsync(() => locations.Find(IPAddress.Parse("2.2.2.2"))?.CountryCode == "BE", "2.2.2.2 is located");
        Assert.DoesNotContain(gateway.Service.Lookups, ip => ip is "192.168.0.137" or "10.0.0.5" or "fe80::91d6:3886:ac79:7cc6" or "127.0.0.1");

        // Stored in locations.db, so a restart keeps them.
        var stored = await gateway.App.Services.GetRequiredService<LocationStore>().GetAsync("8.8.8.8", Ct);
        Assert.Equal((LocationStatus.Found, "US"), (stored!.Status, stored.Location!.CountryCode));

        // The request log shows the country next to the client, and the request its location.
        var log = WebUtility.HtmlDecode(await gateway.GetPageAsync("/logs?range=all"));
        Assert.Contains(">US</a>", log, StringComparison.Ordinal);
        var entry = System.Text.RegularExpressions.Regex.Match(log, "href=\"logs/(?<id>[0-9]+)\"[^>]*>[^<]*</a></td>\\s*<td>\\s*<a [^>]*>2\\.2\\.2\\.2</a>");
        Assert.True(entry.Success, "the request from 2.2.2.2 is in the log");
        var detail = WebUtility.HtmlDecode(await gateway.GetPageAsync("/logs/" + entry.Groups["id"].Value));
        Assert.Contains("Flanders · Antwerp", detail, StringComparison.Ordinal);
        Assert.Contains("AS5432 Proximus", detail, StringComparison.Ordinal);
        Assert.Contains(">Proxy</span>", detail, StringComparison.Ordinal);

        // The settings change is audited; the key itself is never shown again.
        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter { Category = AuditCategory.Security }, null, null, 50, Ct);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.LocationSettingsChanged && e.Summary.Contains("lookups switched on", StringComparison.Ordinal));
        Assert.DoesNotContain("TESTKEY-1234567890", await gateway.GetPageAsync("/locations"), StringComparison.Ordinal);
        Assert.Contains("ending in …7890", WebUtility.HtmlDecode(await gateway.GetPageAsync("/locations")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task When_the_service_reports_its_limit_lookups_pause_until_tomorrow()
    {
        await using var gateway = new ClientLocationGateway();
        await gateway.InitializeAsync();
        var admin = gateway.App.Services.GetRequiredService<IClientLocationAdmin>();
        await SaveSettingsAsync(gateway, enabled: true);

        await SendFromAsync(gateway, "4.4.4.4");
        await WaitUntilAsync(() => admin.Status.PausedUntil is not null, "lookups pause");
        Assert.Contains("limit", admin.Status.LastError, StringComparison.OrdinalIgnoreCase);

        await SendFromAsync(gateway, "5.5.5.5");
        await Task.Delay(500, Ct);
        Assert.DoesNotContain("5.5.5.5", gateway.Service.Lookups);
        Assert.Contains("Lookups pause until", await gateway.GetPageAsync("/locations"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_daily_budget_is_kept()
    {
        await using var gateway = new ClientLocationGateway();
        await gateway.InitializeAsync();
        var admin = gateway.App.Services.GetRequiredService<IClientLocationAdmin>();
        await SaveSettingsAsync(gateway, enabled: true, budget: 2);

        foreach (var ip in new[] { "11.0.0.1", "11.0.0.2", "11.0.0.3", "11.0.0.4" })
        {
            await SendFromAsync(gateway, ip);
        }

        await WaitUntilAsync(() => admin.Status.PausedUntil is not null, "the budget is used");
        Assert.Equal(2, gateway.Service.Lookups.Count);
        Assert.Equal(2, admin.Status.LookupsToday);
    }

    private static async Task<HttpStatusCode> StatusFromAsync(ClientLocationGateway gateway, string clientIp)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{gateway.HttpPort}/"));
        request.Headers.Host = "www.example.com";
        request.Headers.Add("X-Forwarded-For", clientIp);
        using var response = await gateway.Public.SendAsync(request, Ct);
        return response.StatusCode;
    }

    private static async Task AddRuleAsync(ClientLocationGateway gateway, string name, RuleCondition condition)
    {
        var configuration = (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration;
        configuration.Rules.Add(new WafRule { Name = name, Priority = 10, Action = RuleAction.Block, Conditions = { condition } });
        var result = await gateway.App.Services.GetRequiredService<IGatewayConfigurationService>().ActivateAsync(configuration, AuditActor.System("test"), null, Ct);
        Assert.True(result.Succeeded, string.Join("; ", result.Errors));
    }

    [Fact]
    public async Task A_country_rule_blocks_once_the_location_is_known_and_strict_rules_also_before()
    {
        await using var gateway = new ClientLocationGateway();
        await gateway.InitializeAsync();
        var locations = gateway.App.Services.GetRequiredService<IClientLocations>();
        await SaveSettingsAsync(gateway, enabled: true);
        await AddRuleAsync(gateway, "block-us", new RuleCondition { Field = ConditionField.Country, Operator = ConditionOperator.Equals, Values = { "US" } });

        // The first request of a new address passes (its location is not known yet); once it is, the rule blocks.
        Assert.Equal(HttpStatusCode.OK, await StatusFromAsync(gateway, "8.8.8.8"));
        await WaitUntilAsync(() => locations.Find(IPAddress.Parse("8.8.8.8"))?.CountryCode == "US", "8.8.8.8 is located");
        Assert.Equal(HttpStatusCode.Forbidden, await StatusFromAsync(gateway, "8.8.8.8"));
        Assert.Equal(HttpStatusCode.OK, await StatusFromAsync(gateway, "192.168.1.20")); // local network: never by location

        // "Only Belgium", strict: an unknown address is refused at once, a Belgian one passes once it is known.
        await AddRuleAsync(gateway, "only-be", new RuleCondition
        {
            Field = ConditionField.Country,
            Operator = ConditionOperator.Equals,
            Negate = true,
            MatchUnknownLocation = true,
            Values = { "BE" },
        });
        Assert.Equal(HttpStatusCode.Forbidden, await StatusFromAsync(gateway, "3.3.3.3"));
        await WaitUntilAsync(() => locations.Find(IPAddress.Parse("3.3.3.3"))?.CountryCode == "BE", "3.3.3.3 is located");
        Assert.Equal(HttpStatusCode.OK, await StatusFromAsync(gateway, "3.3.3.3"));
        Assert.Equal(HttpStatusCode.OK, await StatusFromAsync(gateway, "192.168.1.20"));

        // The request log knows the country of the requests made after the lookup, and filters on it.
        var deadline = DateTime.UtcNow.AddSeconds(15);
        string log;
        do
        {
            await Task.Delay(200, Ct);
            log = WebUtility.HtmlDecode(await gateway.GetPageAsync("/logs?range=all&country=BE"));
        }
        while (!log.Contains(">3.3.3.3</a>", StringComparison.Ordinal) && DateTime.UtcNow < deadline);
        Assert.Contains(">3.3.3.3</a>", log, StringComparison.Ordinal);
        Assert.DoesNotContain(">8.8.8.8</a>", log, StringComparison.Ordinal);

        // "Block this country" on a request opens a pre-filled rule.
        var editor = WebUtility.HtmlDecode(await gateway.GetPageAsync("/rules/new?action=Block&country=CN"));
        Assert.Contains("block-country-cn", editor, StringComparison.Ordinal);
    }
}
