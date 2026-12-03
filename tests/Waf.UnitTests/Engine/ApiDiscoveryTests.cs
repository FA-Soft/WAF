using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine.Contracts;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Engine.Discovery;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Step 82: learning endpoints from traffic, path templates, shapes, the limits, and the draft OpenAPI document.</summary>
public sealed class ApiDiscoveryTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);

    private static ApiObservation Get(string path, int status = 200, string query = "", bool credentials = true, DateTimeOffset? time = null) =>
        new("api", "GET", path, time ?? Now, status, null, "application/json", credentials, "198.51.100.20", PathTemplates.QueryParameters(query));

    private static List<string> Templates(EndpointInventory inventory) => [.. inventory.Endpoints("api").Select(e => $"{e.Method} {e.Template}")];

    [Fact]
    public void Five_hundred_orders_and_their_lines_become_two_templates()
    {
        var inventory = new EndpointInventory(5_000, 90);
        for (var i = 1; i <= 500; i++)
        {
            inventory.Add(Get($"/api/orders/{i}"));
            inventory.Add(Get($"/api/orders/{Guid.NewGuid()}/lines"));
        }

        Assert.Equal(["GET /api/orders/{id}", "GET /api/orders/{id}/lines"], Templates(inventory));
        var orders = inventory.Endpoint("api", "GET", "/api/orders/{id}")!;
        Assert.Equal(500, orders.Calls);
        Assert.Equal(SegmentKind.Integer, orders.PathParameters["id"]);
    }

    [Theory]
    [InlineData("/api/v2/customers/42/invoices/2024-03-01", "/api/v2/customers/{id}/invoices/{date}")] // ASP.NET
    [InlineData("/wp-json/wp/v2/posts/1234", "/wp-json/wp/v2/posts/{id}")] // WordPress REST
    [InlineData("/actuator/env", "/actuator/env")] // Spring Boot
    [InlineData("/api/users/5f2b8c1e9d3a4b7c8e1f2a3b/sessions", "/api/users/{id}/sessions")] // Express with a MongoDB id
    [InlineData("/api/products/ORD-123456", "/api/products/{id}")] // a code with a number
    [InlineData("/api/subscribers/anna%40example.com", "/api/subscribers/{email}")]
    [InlineData("/password/reset/0123456789abcdef0123456789abcdef01234567", "/password/reset/{id}")] // Laravel reset token
    [InlineData("/api/orders/17/lines/3", "/api/orders/{id}/lines/{id2}")] // two parameters get two names
    public void Paths_of_common_frameworks_get_the_expected_template(string path, string template)
    {
        var inventory = new EndpointInventory(5_000, 90);
        inventory.Add(Get(path));
        Assert.Equal($"GET {template}", Assert.Single(Templates(inventory)));
    }

    [Fact]
    public void Many_different_words_at_one_place_become_a_parameter_and_their_endpoints_merge()
    {
        var inventory = new EndpointInventory(5_000, 90);
        var names = new[] { "anna", "bob", "carla", "dirk", "emma", "frank", "greta", "hans", "ines", "jan", "kim", "lars", "mia", "nina", "otto", "pia",
            "quinn", "rik", "sara", "tom", "ulla", "vera", "wim", "xena", "yara", "zeno", "alex", "bram" };
        foreach (var name in names)
        {
            inventory.Add(Get($"/api/users/{name}"));
            inventory.Add(Get($"/api/users/{name}/avatar"));
        }

        inventory.Add(Get("/api/users/search")); // a known word stays a word
        Assert.Equal(["GET /api/users/search", "GET /api/users/{name}", "GET /api/users/{name}/avatar"], Templates(inventory));
        Assert.Equal(names.Length, inventory.Endpoint("api", "GET", "/api/users/{name}")!.Calls);

        // The stored rows of the words that were merged are removed at the next write.
        var (changed, removed) = inventory.TakeChanges();
        Assert.Equal(3, changed.Count);
        Assert.Empty(removed); // never stored, so nothing to remove
    }

    [Fact]
    public void A_scan_of_100000_random_paths_stays_within_the_limit_and_is_fast()
    {
        var inventory = new EndpointInventory(100, 90);
        inventory.Add(Get("/api/orders/1"));
        var random = new Random(42);
        var started = Stopwatch.GetTimestamp();
        for (var i = 0; i < 100_000; i++)
        {
            var path = "/" + string.Join('/', Enumerable.Range(0, random.Next(1, 4)).Select(_ => new string([.. Enumerable.Range(0, random.Next(3, 9)).Select(_ => (char)('a' + random.Next(26)))])));
            inventory.Add(Get(path));
        }

        var elapsed = Stopwatch.GetElapsedTime(started);
        var route = Assert.Single(inventory.Routes());
        Assert.True(route.Endpoints <= 100, $"{route.Endpoints} endpoints");
        Assert.True(route.Dropped > 0);
        Assert.Contains("GET /api/orders/{id}", Templates(inventory));
        Assert.True(elapsed < TestTiming.Limit(TimeSpan.FromSeconds(10)), $"{elapsed.TotalMilliseconds} ms for 100,000 paths");
    }

    [Fact]
    public void Not_found_answers_and_static_files_are_not_learned()
    {
        var inventory = new EndpointInventory(5_000, 90);
        inventory.Add(Get("/api/does-not-exist", status: 404));
        inventory.Add(Get("/api/orders", status: 405));
        inventory.Add(Get("/assets/app.js"));
        inventory.Add(Get("/api/orders"));
        Assert.Equal(["GET /api/orders"], Templates(inventory));
    }

    [Fact]
    public void Credentials_errors_parameters_and_sources_are_counted_without_values()
    {
        var inventory = new EndpointInventory(5_000, 90);
        inventory.Add(Get("/api/orders/1", query: "page=2&q=alice%40secret.example&token=abc123", credentials: true));
        inventory.Add(Get("/api/orders/2", status: 500, credentials: false));
        inventory.Add(Get("/api/orders/3", status: 403, credentials: false));

        var orders = inventory.Endpoint("api", "GET", "/api/orders/{id}")!;
        Assert.Equal((3, 1, 1, 1, 2), (orders.Calls, orders.ServerErrors, orders.ClientErrors, orders.WithCredentials, orders.WithoutCredentials));
        Assert.True(orders.MixedCredentials);
        Assert.Equal(ValueTypes.Integer, orders.Query["page"].Types);
        Assert.Equal("token", orders.Query["token"].Sensitive);
        Assert.Equal(3, orders.Sources["198.51.100.20"]);

        var stored = JsonSerializer.Serialize(orders);
        Assert.DoesNotContain("alice", stored, StringComparison.Ordinal);
        Assert.DoesNotContain("abc123", stored, StringComparison.Ordinal);
        Assert.DoesNotContain("/api/orders/1", stored, StringComparison.Ordinal);
    }

    [Fact]
    public void Shapes_are_learned_with_their_types_and_sensitive_fields_without_values()
    {
        var inventory = new EndpointInventory(5_000, 90);
        var request = """{"customer":{"email":"anna@example.com","iban":"BE68539007547034"},"lines":[{"sku":"A-1","quantity":2}],"note":null,"ref":"4111 1111 1111 1111"}"""u8.ToArray();
        var response = """{"id":17,"total":12.5,"paid":true}"""u8.ToArray();
        inventory.Add(new ApiObservation("api", "POST", "/api/orders", Now, 201, "application/json", "application/json", true, null, [], RequestJson: request, ResponseJson: response));

        var orders = inventory.Endpoint("api", "POST", "/api/orders")!;
        var properties = orders.RequestShape!.Properties;
        Assert.Equal(ValueTypes.Object, properties["customer"].Types);
        Assert.Equal("email", properties["customer.email"].Sensitive);
        Assert.Equal("iban", properties["customer.iban"].Sensitive);
        Assert.Equal(ValueTypes.Array, properties["lines"].Types);
        Assert.Equal(ValueTypes.Integer, properties["lines[].quantity"].Types);
        Assert.Equal(ValueTypes.Null, properties["note"].Types);
        Assert.Equal("card", properties["ref"].Sensitive); // by its value: a card number that passes the Luhn check
        Assert.Equal(ValueTypes.Number, orders.ResponseShape!.Properties["total"].Types);
        Assert.True(orders.HasSensitiveData);

        var stored = JsonSerializer.Serialize(orders);
        Assert.DoesNotContain("anna@example.com", stored, StringComparison.Ordinal);
        Assert.DoesNotContain("BE68", stored, StringComparison.Ordinal);
        Assert.DoesNotContain("4111", stored, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("anna@example.com", "email")]
    [InlineData("4111-1111-1111-1111", "card")]
    [InlineData("4111111111111112", null)] // fails the Luhn check
    [InlineData("NL91ABNA0417164300", "iban")]
    [InlineData("NL91ABNA0417164301", null)]
    [InlineData("hello world", null)]
    public void Values_are_classified_by_what_they_look_like(string value, string? expected) => Assert.Equal(expected, JsonShapes.Value(value));

    [Fact]
    public void A_new_endpoint_on_a_stable_route_and_an_unexpected_anonymous_call_are_reported_once()
    {
        var inventory = new EndpointInventory(5_000, 90);
        inventory.Add(Get("/api/orders/1") with { Stable = true }); // the first endpoint of a new inventory is not news
        var events = inventory.Add(Get("/api/admin/debug") with { Stable = true });
        Assert.Equal(DiscoveryEventKind.NewEndpoint, Assert.Single(events).Kind);
        Assert.Equal("/api/admin/debug", events[0].Template);

        for (var i = 0; i < EndpointInventory.AuthenticatedThreshold; i++)
        {
            inventory.Add(Get("/api/orders/1"));
        }

        Assert.Empty(inventory.Add(Get("/api/orders/2", status: 401, credentials: false))); // refused: as it should be
        inventory.MarkReviewed("api", "GET", "/api/orders/{id}");
        var other = new EndpointInventory(5_000, 90);
        for (var i = 0; i < EndpointInventory.AuthenticatedThreshold; i++)
        {
            other.Add(Get("/api/invoices/1"));
        }

        Assert.Equal(DiscoveryEventKind.UnexpectedAnonymous, Assert.Single(other.Add(Get("/api/invoices/2", credentials: false))).Kind);
        Assert.Empty(other.Add(Get("/api/invoices/3", credentials: false))); // once
    }

    [Fact]
    public void Stored_endpoints_are_loaded_merged_and_pruned_after_the_retention_period()
    {
        var inventory = new EndpointInventory(5_000, 90);
        inventory.Add(Get("/api/orders/1", time: Now.AddDays(-100)));
        inventory.Add(Get("/api/products/1"));
        var (changed, _) = inventory.TakeChanges();

        var restarted = new EndpointInventory(5_000, 90);
        foreach (var (route, data) in changed)
        {
            restarted.Load(route, data);
        }

        restarted.Add(Get("/api/products/2"));
        Assert.Equal(2, restarted.Endpoint("api", "GET", "/api/products/{id}")!.Calls);
        Assert.Equal(1, restarted.Prune(Now));
        Assert.Equal(["GET /api/products/{id}"], Templates(restarted));
        Assert.Contains(new EndpointKey("api", "GET", "/api/orders/{id}"), restarted.TakeChanges().Removed);
    }

    [Fact]
    public void The_draft_openapi_document_is_a_valid_contract_that_the_learned_traffic_passes()
    {
        var inventory = new EndpointInventory(5_000, 90);
        var traffic = new List<(FakeRequest Request, byte[]? Body, int Status, byte[] Response)>();
        for (var i = 1; i <= 30; i++)
        {
            var body = Encoding.UTF8.GetBytes($$"""{"sku":"A-{{i}}","quantity":{{i}},"gift":{{(i % 2 == 0 ? "true" : "false")}},"note":{{(i % 3 == 0 ? "null" : "\"x\"")}}}""");
            var response = Encoding.UTF8.GetBytes($$$"""{"id":{{{i}}},"lines":[{"sku":"A-{{{i}}}","price":{{{i}}}.5}],"customer":{"email":"c{{{i}}}@example.com"}}""");
            traffic.Add((new FakeRequest { Method = "GET", Path = $"/api/orders/{i}", QueryString = $"?expand=lines&page={i}" }, null, 200, response));
            traffic.Add((new FakeRequest { Method = "POST", Path = $"/api/orders/{Guid.NewGuid()}/lines", Headers = { ["Content-Type"] = "application/json" } }, body, 201, response));
        }

        traffic.Add((new FakeRequest { Method = "GET", Path = "/api/orders/999", QueryString = "?expand=lines" }, null, 500, "{\"error\":\"boom\"}"u8.ToArray()));
        foreach (var (request, body, status, response) in traffic)
        {
            inventory.Add(new ApiObservation("api", request.Method, request.Path, Now, status, body is null ? null : "application/json", "application/json", true, null,
                PathTemplates.QueryParameters(request.QueryString), RequestJson: body, ResponseJson: response));
        }

        var document = OpenApiDraft.Generate("api", inventory.Endpoints("api"), Now);
        using (var parsed = JsonDocument.Parse(document))
        {
            Assert.Equal("3.1.0", parsed.RootElement.GetProperty("openapi").GetString());
        }

        var compiled = ApiContractCompiler.Compile("api", new RouteApiOptions { Document = document, Mode = ApiContractMode.Enforce });
        Assert.Empty(compiled.Errors);
        var contract = compiled.Contract!;
        Assert.Equal(2, contract.Operations.Count);
        foreach (var (request, body, status, response) in traffic)
        {
            var requestBody = body is null ? null : new RequestBody("application/json", body);
            Assert.Null(contract.Check(request, requestBody));
            var (operation, _, _) = contract.Match(request);
            Assert.Null(ApiContract.CheckResponse(operation!, status, "application/json", response, false, null));
        }
    }
}
