using System.Net;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 82: API discovery through a running gateway: templates, privacy, the draft contract, the limits and the pages.</summary>
public sealed class ApiDiscoveryTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Actor = new("admin", "127.0.0.1", "admin UI");

    private readonly Gateway _gateway = new();

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
            [.. new RouteArgs().Add("api", [("http", A.Port)]).ToArray(), "--Gateway:Discovery:MaxEndpointsPerRoute=60", "--Gateway:Discovery:ShapeSamplesPerSecond=1000"];

        public IGatewayConfigurationService Configurations => App.Services.GetRequiredService<IGatewayConfigurationService>();

        public IApiInventory Inventory => App.Services.GetRequiredService<IApiInventory>();

        public string DatabasePath => App.Services.GetRequiredService<DiscoveryStore>().DatabasePath;

        public async Task ConfigureAsync(Action<ProxyRouteOptions> change)
        {
            var configuration = ConfigurationEditing.Clone((await Configurations.GetActiveAsync(Ct))!.Configuration);
            change(configuration.Routes.Single(r => r.Name == "api"));
            var result = await Configurations.ActivateAsync(configuration, Actor, "API discovery test", Ct);
            Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        }

        public async Task<HttpStatusCode> SendAsync(HttpMethod method, string pathAndQuery, string? json = null, Action<HttpRequestMessage>? change = null)
        {
            using var request = new HttpRequestMessage(method, new Uri($"http://127.0.0.1:{HttpPort}{pathAndQuery}"));
            if (json is not null)
            {
                request.Content = new StringContent(json, Encoding.UTF8, "application/json");
            }

            change?.Invoke(request);
            using var response = await Public.SendAsync(request, Ct);
            await response.Content.ReadAsByteArrayAsync(Ct);
            return response.StatusCode;
        }

        /// <summary>The request log's entries once <paramref name="until"/> holds (at most 20 seconds).</summary>
        public async Task<IReadOnlyList<RequestEvent>> LogAsync(Func<IReadOnlyList<RequestEvent>, bool> until)
        {
            var monitor = App.Services.GetRequiredService<IRequestLogMonitor>();
            var reader = App.Services.GetRequiredService<RequestLogReader>();
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (true)
            {
                while (monitor.Statistics!.Queued > 0 && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(50, Ct);
                }

                await Task.Delay(100, Ct);
                var entries = new List<RequestEvent>();
                for (var id = await reader.GetLatestIdAsync(Ct); id > 0; id--)
                {
                    if (await reader.GetAsync(id, Ct) is { } entry)
                    {
                        entries.Add(entry);
                    }
                }

                if (until(entries) || DateTime.UtcNow >= deadline)
                {
                    return entries;
                }

                await Task.Delay(200, Ct);
            }
        }
    }

    [Fact]
    public async Task Five_hundred_orders_and_their_lines_are_two_endpoints_on_the_inventory_page()
    {
        await _gateway.ConfigureAsync(r => r.Discovery = new RouteDiscoveryOptions());
        for (var i = 1; i <= 500; i++)
        {
            Assert.Equal(HttpStatusCode.OK, await _gateway.SendAsync(HttpMethod.Get, $"/api/orders/{i}"));
        }

        for (var i = 0; i < 20; i++)
        {
            Assert.Equal(HttpStatusCode.OK, await _gateway.SendAsync(HttpMethod.Get, $"/api/orders/{Guid.NewGuid()}/lines"));
        }

        await _gateway.Inventory.FlushAsync(Ct);
        Assert.Equal(["GET /api/orders/{id}", "GET /api/orders/{id}/lines"], _gateway.Inventory.Endpoints("api").Select(e => $"{e.Method} {e.Template}"));

        var page = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/api-inventory?route=api"));
        Assert.Contains("GET /api/orders/{id}/lines", page, StringComparison.Ordinal);
        var detail = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/api-inventory/endpoint?route=api&method=GET&template=%2Fapi%2Forders%2F%7Bid%7D"));
        Assert.Contains("500 in total", detail, StringComparison.Ordinal);

        // Block this endpoint: the rule editor is filled in.
        var rule = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/rules/new?endpointRoute=api&endpointMethod=GET&endpointTemplate=%2Fapi%2Forders%2F%7Bid%7D%2Flines"));
        Assert.Contains("^/api/orders/[^/]+/lines/?$", rule, StringComparison.Ordinal);
        Assert.Contains("block-get-api-orders-id-lines", rule, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_database_holds_no_parameter_values_bodies_or_tokens()
    {
        await _gateway.ConfigureAsync(r => r.Discovery = new RouteDiscoveryOptions { LearnShapes = true });
        const string Token = "eyJhbGciOiJSUzI1NiJ9.c2VjcmV0LXBheWxvYWQ.c2lnbmF0dXJlLXZhbHVl";
        for (var i = 0; i < 5; i++)
        {
            await _gateway.SendAsync(HttpMethod.Post, $"/api/customers/987654{i}?search=frederique.secret%40example.com&page=2",
                """{"email":"frederique.secret@example.com","card":"4111 1111 1111 1111","password":"Hunter2-unique-value"}""",
                request =>
                {
                    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", Token);
                    request.Headers.Add("Cookie", "session=cookie-value-unique-42");
                });
        }

        await _gateway.Inventory.FlushAsync(Ct);
        var endpoint = Assert.Single(_gateway.Inventory.Endpoints("api"));
        Assert.Equal("/api/customers/{id}", endpoint.Template);
        Assert.Equal("email", endpoint.RequestShape!.Properties["email"].Sensitive);
        Assert.Equal("card", endpoint.RequestShape.Properties["card"].Sensitive);
        Assert.Equal(5, endpoint.WithCredentials);

        // Every file of the database, the write-ahead log included.
        var stored = string.Concat(Directory.GetFiles(Path.GetDirectoryName(_gateway.DatabasePath)!, Path.GetFileName(_gateway.DatabasePath) + "*")
            .Select(f => { using var file = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); using var reader = new StreamReader(file, Encoding.Latin1); return reader.ReadToEnd(); }));
        Assert.Contains("/api/customers/{id}", stored, StringComparison.Ordinal);
        foreach (var secret in new[] { "frederique", "4111", "Hunter2", Token, "c2VjcmV0", "cookie-value-unique", "9876540" })
        {
            Assert.DoesNotContain(secret, stored, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task The_draft_contract_reports_no_violations_for_the_traffic_it_was_learned_from()
    {
        await _gateway.ConfigureAsync(r => r.Discovery = new RouteDiscoveryOptions { LearnShapes = true });
        async Task TrafficAsync()
        {
            for (var i = 1; i <= 10; i++)
            {
                Assert.Equal(HttpStatusCode.OK, await _gateway.SendAsync(HttpMethod.Get, $"/api/orders/{i}?expand=lines&page={i}"));
                Assert.Equal(HttpStatusCode.OK, await _gateway.SendAsync(HttpMethod.Post, $"/api/orders/{Guid.NewGuid()}/lines", $$"""{"sku":"A-{{i}}","quantity":{{i}}}"""));
                Assert.Equal(HttpStatusCode.OK, await _gateway.SendAsync(HttpMethod.Delete, $"/api/sessions/{i}"));
            }
        }

        await TrafficAsync();
        await _gateway.Inventory.FlushAsync(Ct);

        // The download is a valid OpenAPI 3.1 document.
        using (var download = await _gateway.PostPlainFormAsync(ApiInventoryEndpoints.OpenApiPath, "/api-inventory?route=api", new() { ["route"] = "api" }))
        {
            Assert.Equal(HttpStatusCode.OK, download.StatusCode);
            using var document = System.Text.Json.JsonDocument.Parse(await download.Content.ReadAsStringAsync(Ct));
            Assert.Equal("3.1.0", document.RootElement.GetProperty("openapi").GetString());
            Assert.Equal(3, document.RootElement.GetProperty("paths").EnumerateObject().Count());
        }

        var saved = await _gateway.PostAsync("/api-inventory?route=api", "use-contract", []);
        Assert.Contains("The API contract is saved.", saved, StringComparison.Ordinal);
        var api = (await _gateway.Configurations.GetActiveAsync(Ct))!.Configuration.Routes.Single(r => r.Name == "api").Api!;
        Assert.Equal(ApiContractMode.LogOnly, api.Mode);

        var before = (await _gateway.LogAsync(_ => true)).Count;
        await TrafficAsync();
        var log = await _gateway.LogAsync(log => log.Count >= before + 30);
        Assert.True(log.Count >= before + 30);
        Assert.DoesNotContain(log, e => e.Event is nameof(WafEventKind.ContractDetected) or nameof(WafEventKind.ContractResponse) or nameof(WafEventKind.ContractRefused));

        // And a request the API never got is not in the contract.
        Assert.Equal(HttpStatusCode.OK, await _gateway.SendAsync(HttpMethod.Get, "/api/debug/env"));
        Assert.Contains(await _gateway.LogAsync(log => log.Any(e => e.Event == nameof(WafEventKind.ContractDetected))), e => e.Event == nameof(WafEventKind.ContractDetected));
        await _gateway.Inventory.FlushAsync(Ct);
        Assert.False(_gateway.Inventory.Endpoint("api", "GET", "/api/debug/env")!.InContract);
    }

    [Fact]
    public async Task A_scan_of_random_paths_stays_within_the_limit_and_requests_keep_being_answered()
    {
        await _gateway.ConfigureAsync(r => r.Discovery = new RouteDiscoveryOptions());
        var random = new Random(7);
        var paths = Enumerable.Range(0, 2_000).Select(_ => "/" + new string([.. Enumerable.Range(0, 10).Select(_ => (char)('a' + random.Next(26)))])
            + "/" + new string([.. Enumerable.Range(0, 6).Select(_ => (char)('a' + random.Next(26)))])).ToList();
        var statuses = await Task.WhenAll(paths.Chunk(100).Select(async chunk =>
        {
            var result = new List<HttpStatusCode>();
            foreach (var path in chunk)
            {
                result.Add(await _gateway.SendAsync(HttpMethod.Get, path));
            }

            return result;
        }));
        Assert.All(statuses.SelectMany(s => s), status => Assert.Equal(HttpStatusCode.OK, status));

        await _gateway.Inventory.FlushAsync(Ct);
        var route = Assert.Single(_gateway.Inventory.Routes());
        Assert.True(route.Endpoints <= 60, $"{route.Endpoints} endpoints");
        Assert.True(route.Dropped > 0);
        Assert.Contains("requests not learned", WebUtility.HtmlDecode(await _gateway.GetPageAsync("/api-inventory")), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_endpoint_on_a_stable_route_is_on_the_dashboard_until_it_is_reviewed()
    {
        var settings = await _gateway.PostAsync("/api-inventory?route=api", "discovery-settings", new() { ["learn"] = "true", ["stable"] = "true" });
        Assert.Contains("The API discovery settings are saved.", settings, StringComparison.Ordinal);
        Assert.True((await _gateway.Configurations.GetActiveAsync(Ct))!.Configuration.Routes.Single(r => r.Name == "api").Discovery!.Stable);

        await _gateway.SendAsync(HttpMethod.Get, "/api/orders/1");
        await _gateway.SendAsync(HttpMethod.Get, "/actuator/env"); // new on a stable API
        await _gateway.Inventory.FlushAsync(Ct);

        var dashboard = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/"));
        Assert.Contains("1 API endpoint to review.", dashboard, StringComparison.Ordinal);

        var reviewed = await _gateway.PostAsync("/api-inventory/endpoint?route=api&method=GET&template=%2Factuator%2Fenv", "reviewed", []);
        Assert.Contains("Marked as reviewed.", reviewed, StringComparison.Ordinal);
        Assert.DoesNotContain("API endpoint to review", WebUtility.HtmlDecode(await _gateway.GetPageAsync("/")), StringComparison.Ordinal);

        // Saving the route in the route editor keeps API discovery (it is managed on the inventory page).
        Assert.Contains("Show the API inventory", WebUtility.HtmlDecode(await _gateway.GetPageAsync("/routes/api/edit")), StringComparison.Ordinal);
    }
}
