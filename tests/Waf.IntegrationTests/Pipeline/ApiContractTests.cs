using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 79 (part 1): a route's OpenAPI contract, checked on every request before it reaches the API.</summary>
public sealed class ApiContractTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Actor = new("admin", "127.0.0.1", "admin UI");

    private static readonly System.Text.Json.JsonSerializerOptions Web = new(System.Text.Json.JsonSerializerDefaults.Web);

    /// <summary>The Petstore of the issue: GET /pets/{petId} takes an integer, POST /pets a closed Pet.</summary>
    private const string Petstore = """
        openapi: 3.0.3
        info: { title: Petstore, version: 1.0.0 }
        servers: [ { url: /v1 } ]
        components:
          schemas:
            Pet:
              type: object
              additionalProperties: false
              required: [id, name]
              properties:
                id: { type: integer, format: int64 }
                name: { type: string }
                tag: { type: string }
        paths:
          /pets:
            get:
              responses: { '200': { description: ok } }
            post:
              requestBody:
                required: true
                content: { application/json: { schema: { $ref: '#/components/schemas/Pet' } } }
              responses: { '201': { description: created } }
          /pets/{petId}:
            get:
              parameters: [ { name: petId, in: path, required: true, schema: { type: integer } } ]
              responses: { '200': { description: ok } }
        """;

    private readonly Gateway _gateway = new();

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs => new RouteArgs().Add("api", [("http", A.Port)]).ToArray();

        public IGatewayConfigurationService Configurations => App.Services.GetRequiredService<IGatewayConfigurationService>();

        public async Task<ActivationResult> SetContractAsync(ApiContractMode mode, string document = Petstore)
        {
            var configuration = ConfigurationEditing.Clone((await Configurations.GetActiveAsync(Ct))!.Configuration);
            configuration.Routes.Single(r => r.Name == "api").Api = new RouteApiOptions { Document = document, Mode = mode, FileName = "petstore.yaml" };
            return await Configurations.ActivateAsync(configuration, Actor, "API contract", Ct);
        }

        public async Task<(HttpStatusCode Status, string Body)> SendAsync(HttpMethod method, string path, string? json = null)
        {
            using var request = new HttpRequestMessage(method, new Uri($"http://127.0.0.1:{HttpPort}{path}"));
            if (json is not null)
            {
                request.Content = new StringContent(json, Encoding.UTF8, "application/json");
            }

            using var response = await Public.SendAsync(request, Ct);
            return (response.StatusCode, await response.Content.ReadAsStringAsync(Ct));
        }

        /// <summary>
        /// The request log's entries, newest first, once <paramref name="until"/> holds for them (read again until then, at
        /// most 20 seconds): a request's entry is queued when its response is complete, which can be just after the client
        /// has its answer, so an empty queue alone does not mean every entry is there.
        /// </summary>
        public async Task<IReadOnlyList<RequestEvent>> LogAsync(Func<IReadOnlyList<RequestEvent>, bool> until)
        {
            var monitor = App.Services.GetRequiredService<IRequestLogMonitor>();
            var reader = App.Services.GetRequiredService<RequestLogReader>();
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (true)
            {
                while (monitor.Statistics!.Queued > 0)
                {
                    Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the request log.");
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
                    return entries; // past the deadline the test's own assertions say what is missing
                }

                await Task.Delay(200, Ct);
            }
        }
    }

    [Fact]
    public async Task In_Enforce_the_requests_of_the_issue_are_refused_and_a_valid_one_passes_unchanged()
    {
        Assert.True((await _gateway.SetContractAsync(ApiContractMode.Enforce)).Succeeded);

        var notInteger = await _gateway.SendAsync(HttpMethod.Get, "/v1/pets/abc");
        Assert.Equal(HttpStatusCode.BadRequest, notInteger.Status);
        Assert.Equal("Bad request. The request does not match what this API accepts.", notInteger.Body);
        Assert.Equal(HttpStatusCode.NotFound, (await _gateway.SendAsync(HttpMethod.Delete, "/v1/pets")).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await _gateway.SendAsync(HttpMethod.Post, "/v1/pets", """{"id": 1, "name": "Rex", "isAdmin": true}""")).Status);

        const string Valid = """{"id": 1, "name": "Rex", "tag": "dog"}""";
        var passed = await _gateway.SendAsync(HttpMethod.Post, "/v1/pets", Valid);
        Assert.Equal(HttpStatusCode.OK, passed.Status);
        var echo = System.Text.Json.JsonSerializer.Deserialize<BackendEcho>(passed.Body, Web)!;
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Valid))), echo.BodySha256);
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Get, "/v1/pets/42")).Status);

        var refused = (await _gateway.LogAsync(log => log.Count(e => e.Event == nameof(WafEventKind.ContractRefused)) >= 3))
            .Where(e => e.Event == nameof(WafEventKind.ContractRefused)).ToList();
        Assert.Contains(refused, e => e.RuleName == "GET /pets/{petId}" && e.Detail == "Path `petId`: must be a whole number" && e.StatusCode == 400);
        Assert.Contains(refused, e => e.RuleName == "unknown endpoint" && e.StatusCode == 404);
        Assert.Contains(refused, e => e.RuleName == "POST /pets" && e.Detail == "Body: property `isAdmin` is not allowed");
        Assert.All(refused, e => Assert.Equal("Blocked", e.Action));
    }

    [Fact]
    public async Task In_Log_only_everything_is_forwarded_and_logged_with_its_reason()
    {
        Assert.True((await _gateway.SetContractAsync(ApiContractMode.LogOnly)).Succeeded);

        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Get, "/v1/pets/abc")).Status);
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Delete, "/v1/pets")).Status);
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Post, "/v1/pets", """{"id": 1, "name": "Rex", "isAdmin": true}""")).Status);

        var logged = (await _gateway.LogAsync(log => log.Count(e => e.Event == nameof(WafEventKind.ContractDetected)) >= 3))
            .Where(e => e.Event == nameof(WafEventKind.ContractDetected)).Select(e => e.Detail).ToList();
        Assert.Contains("Path `petId`: must be a whole number", logged);
        Assert.Contains("Body: property `isAdmin` is not allowed", logged);
        Assert.Contains(logged, d => d!.StartsWith("No operation of the API contract matches DELETE /v1/pets", StringComparison.Ordinal));
    }

    /// <summary>
    /// Step 79.2: the test backend answers every request with JSON about it (backend, method, path, host, …); this
    /// contract describes only three of those fields for GET /pets/{petId}, so the others look like a leak.
    /// </summary>
    private const string Responses = """
        openapi: 3.0.3
        info: { title: Petstore, version: 1.0.0 }
        servers: [ { url: /v1 } ]
        paths:
          /pets/{petId}:
            get:
              parameters: [ { name: petId, in: path, required: true, schema: { type: integer } } ]
              responses:
                '200':
                  description: ok
                  content:
                    application/json:
                      schema:
                        type: object
                        properties:
                          backend: { type: string }
                          method: { type: string }
                          path: { type: string }
        """;

    [Fact]
    public async Task Responses_that_leak_fields_are_logged_and_violations_are_grouped_by_operation_and_reason()
    {
        Assert.True((await _gateway.SetContractAsync(ApiContractMode.LogOnly, Responses)).Succeeded);

        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Get, "/v1/pets/abc")).Status);
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Get, "/v1/pets/xyz")).Status);
        var leaked = await _gateway.SendAsync(HttpMethod.Get, "/v1/pets/5");
        Assert.Equal(HttpStatusCode.OK, leaked.Status);
        Assert.Contains("\"host\"", leaked.Body, StringComparison.Ordinal); // the response itself is not changed

        var log = await _gateway.LogAsync(log => log.Any(e => e.Event == nameof(WafEventKind.ContractResponse)));
        Assert.Contains(log, e => e.Event == nameof(WafEventKind.ContractResponse) && e.StatusCode == 200
            && e.Detail == "Response 200: property `host` is not in the response schema");

        var reader = _gateway.App.Services.GetRequiredService<RequestLogReader>();
        var groups = await reader.ContractViolationsAsync("api", DateTimeOffset.UtcNow.AddHours(-1), 50, Ct);
        Assert.Contains(groups, g => (g.Event, g.Operation, g.Reason, g.Count) == ("ContractDetected", "GET /pets/{petId}", "Path `petId`: must be a whole number", 2));
        Assert.Contains(groups, g => g.Event == "ContractResponse" && g.Count == 1);

        var page = await _gateway.GetPageAsync("/routes/api/api");
        Assert.Contains("Path `petId`: must be a whole number", page, StringComparison.Ordinal);
        Assert.Contains("Response breaks the API contract", page, StringComparison.Ordinal);
        var view = await _gateway.GetPageAsync("/logs?route=api&show=Contract");
        Assert.Contains("Response breaks the API contract", view, StringComparison.Ordinal);
        Assert.Contains("Would be refused by the API contract", view, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Attack_detection_still_inspects_what_the_contract_accepts()
    {
        Assert.True((await _gateway.SetContractAsync(ApiContractMode.Enforce)).Succeeded);

        var attack = await _gateway.SendAsync(HttpMethod.Post, "/v1/pets", """{"id": 1, "name": "<script>alert(document.cookie)</script>"}""");

        Assert.Equal(HttpStatusCode.Forbidden, attack.Status);
        Assert.Contains(await _gateway.LogAsync(log => log.Any(e => e.Event == nameof(WafEventKind.AttackBlocked))), e => e.Event == nameof(WafEventKind.AttackBlocked));
    }

    [Fact]
    public async Task A_document_that_cannot_be_used_is_refused_and_the_contract_is_versioned_and_restorable()
    {
        var refused = await _gateway.SetContractAsync(ApiContractMode.Enforce, "swagger: '2.0'\ninfo: { title: x, version: '1' }\npaths: {}\n");
        Assert.False(refused.Succeeded);
        Assert.Contains(refused.Errors, e => e.Contains("Only OpenAPI 3.0, 3.1 and 3.2 are supported", StringComparison.Ordinal));

        var before = (await _gateway.Configurations.GetActiveAsync(Ct))!.Version;
        var saved = await _gateway.SetContractAsync(ApiContractMode.Enforce);
        Assert.True(saved.Succeeded);
        Assert.Equal(Petstore, (await _gateway.Store.GetLatestAsync(Ct))!.Configuration.Routes.Single(r => r.Name == "api").Api!.Document);
        Assert.Equal(HttpStatusCode.NotFound, (await _gateway.SendAsync(HttpMethod.Delete, "/v1/pets")).Status);

        // Rolling back to the version before the contract switches it off again.
        var rollback = await _gateway.Configurations.RollbackAsync(before, saved.Version!.Version, Actor, Ct);
        Assert.True(rollback.Succeeded, string.Join(" ", rollback.Errors));
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Delete, "/v1/pets")).Status);
    }

    [Fact]
    public async Task The_page_uploads_a_contract_shows_its_summary_and_the_route_editor_keeps_it()
    {
        var empty = await _gateway.GetPageAsync("/routes/api/api");
        Assert.Contains("This route has no API contract", empty, StringComparison.Ordinal);

        var saved = await _gateway.PostMultipartAsync("/routes/api/api", "api-upload", [], "document", "petstore.yaml", Encoding.UTF8.GetBytes(Petstore));
        Assert.Contains("The API contract is saved.", saved, StringComparison.Ordinal);
        Assert.Contains("GET /pets/{petId}", saved, StringComparison.Ordinal);
        Assert.Contains("petstore.yaml", saved, StringComparison.Ordinal);
        var api = (await _gateway.Configurations.GetActiveAsync(Ct))!.Configuration.Routes.Single(r => r.Name == "api").Api!;
        Assert.Equal((ApiContractMode.LogOnly, "/v1"), (api.Mode, FASoft.Waf.Engine.Contracts.ApiContractCompiler.Compile("api", api).BasePath));

        var bad = await _gateway.PostMultipartAsync("/routes/api/api", "api-upload", [], "document", "bad.yaml", Encoding.UTF8.GetBytes("openapi: 3.0.3\ninfo: {}\n"));
        Assert.Contains("The API contract was not saved.", bad, StringComparison.Ordinal);

        var enforced = await _gateway.PostAsync("/routes/api/api", "api-settings", new()
        {
            ["mode"] = nameof(ApiContractMode.Enforce), ["basePath"] = string.Empty, ["unknownEndpoint"] = nameof(UnknownEndpointAnswer.Forbidden),
            ["unknownQuery"] = nameof(UnknownQueryParameters.Allow), ["allowedPaths"] = "/health",
        });
        Assert.Contains("The settings of the API contract are saved.", enforced, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, (await _gateway.SendAsync(HttpMethod.Delete, "/v1/pets")).Status);
        Assert.Equal(HttpStatusCode.OK, (await _gateway.SendAsync(HttpMethod.Get, "/health")).Status);

        // Saving the route in the route editor keeps its contract (it is managed on its own page).
        var editor = await _gateway.GetPageAsync("/routes/api/edit");
        Assert.Contains("Manage the API contract", editor, StringComparison.Ordinal);
        var version = (await _gateway.Configurations.GetActiveAsync(Ct))!.Version;
        await _gateway.PostAsync("/routes/api/edit", "route-edit", new()
        {
            ["Model.BaseVersion"] = version.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Model.IsNew"] = "false",
            ["Model.Name"] = "api",
            ["Model.Hosts"] = string.Empty,
            ["Model.PathPrefix"] = "/",
            ["Model.Destinations"] = $"http://127.0.0.1:{_gateway.A.Port}",
            ["Model.HealthCheckIntervalSeconds"] = "10",
            ["Model.HealthCheckTimeoutSeconds"] = "5",
            ["Model.PreserveHost"] = "True",
            ["Model.Enabled"] = "True",
        });
        var after = (await _gateway.Configurations.GetActiveAsync(Ct))!;
        Assert.True(after.Version > version, "The route editor did not save.");
        Assert.Equal(ApiContractMode.Enforce, after.Configuration.Routes.Single(r => r.Name == "api").Api?.Mode);
    }
}
