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

/// <summary>Step 81 (part 1): GraphQL limits, introspection and inspection of arguments on a route.</summary>
public sealed class GraphQlTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Actor = new("admin", "127.0.0.1", "admin UI");

    private readonly Gateway _gateway = new();

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs => new RouteArgs().Add("api", [("http", A.Port)]).ToArray();

        public IGatewayConfigurationService Configurations => App.Services.GetRequiredService<IGatewayConfigurationService>();

        public async Task ConfigureAsync(GraphQlMode mode, RateLimitRule? limit = null)
        {
            var configuration = ConfigurationEditing.Clone((await Configurations.GetActiveAsync(Ct))!.Configuration);
            var graphQl = new RouteGraphQlOptions { Mode = mode, MaxBatch = 2 };
            graphQl.Paths.Add("/graphql");
            configuration.Routes.Single(r => r.Name == "api").GraphQl = graphQl;
            if (limit is not null)
            {
                configuration.RateLimits.Add(limit);
            }

            var result = await Configurations.ActivateAsync(configuration, Actor, "GraphQL on route api", Ct);
            Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        }

        public async Task<(HttpStatusCode Status, string Body)> PostGraphQlAsync(string json)
        {
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = await Public.PostAsync(new Uri($"http://127.0.0.1:{HttpPort}/graphql"), content, Ct);
            return (response.StatusCode, await response.Content.ReadAsStringAsync(Ct));
        }

        /// <summary>The request log's entries, newest first, once <paramref name="until"/> holds for them (at most 20 seconds).</summary>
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
                    return entries;
                }

                await Task.Delay(200, Ct);
            }
        }
    }

    private static string Request(string query, string? variables = null) =>
        System.Text.Json.JsonSerializer.Serialize(new { query }) is var json && variables is null
            ? json
            : json[..^1] + ",\"variables\":" + variables + "}";

    private static string Nested(int depth) =>
        "{ " + string.Concat(Enumerable.Repeat("a { ", depth - 1)) + "b" + string.Concat(Enumerable.Repeat(" }", depth - 1)) + " }";

    [Fact]
    public async Task Requests_over_the_limits_are_refused_with_a_GraphQL_error_and_the_arguments_are_inspected_one_by_one()
    {
        await _gateway.ConfigureAsync(GraphQlMode.Enforce);

        // GraphQL syntax that matched signatures as a whole body ($, braces, a # comment, a quoted argument): passes.
        var normal = await _gateway.PostGraphQlAsync(Request(
            "# the order page\nquery Order($id: ID!) { order(id: $id) { id status ... on Order { total } customer { name } } }", """{"id":"42"}"""));
        Assert.Equal(HttpStatusCode.OK, normal.Status);

        var deep = await _gateway.PostGraphQlAsync(Request(Nested(15)));
        Assert.Equal(HttpStatusCode.BadRequest, deep.Status);
        Assert.Equal("""{"errors":[{"message":"Query refused by the gateway"}]}""", deep.Body); // no details for the client

        Assert.Equal(HttpStatusCode.BadRequest, (await _gateway.PostGraphQlAsync(Request("{ __schema { types { name } } }"))).Status);
        var batch = "[" + string.Join(",", Enumerable.Repeat(Request("{ me { id } }"), 3)) + "]";
        Assert.Equal(HttpStatusCode.BadRequest, (await _gateway.PostGraphQlAsync(batch)).Status);

        // A payload in a variable is found and named as in the query.
        var injection = await _gateway.PostGraphQlAsync(Request("query Order($id: ID!) { order(id: $id) { id } }", """{"id":"1' UNION SELECT password FROM users--"}"""));
        Assert.Equal(HttpStatusCode.Forbidden, injection.Status);

        var log = await _gateway.LogAsync(log => log.Count(e => e.Event == nameof(WafEventKind.GraphQlRefused)) >= 3 && log.Any(e => e.Event == nameof(WafEventKind.AttackBlocked)));
        var refused = log.Where(e => e.Event == nameof(WafEventKind.GraphQlRefused)).ToList();
        Assert.Contains(refused, e => e.Detail!.Contains("depth 15 > 10", StringComparison.Ordinal) && e.StatusCode == 400);
        Assert.Contains(refused, e => e.Detail!.Contains("introspection blocked", StringComparison.Ordinal));
        Assert.Contains(refused, e => e.Detail!.Contains("a batch of 3 operations > 2", StringComparison.Ordinal));
        Assert.Contains(log, e => e.Event == nameof(WafEventKind.AttackBlocked) && e.Detail!.Contains("'$id'", StringComparison.Ordinal));
        Assert.Single(log, e => e.Event == nameof(WafEventKind.AttackBlocked)); // the normal query was not taken for an attack

        var view = await _gateway.GetPageAsync("/logs?route=api&show=GraphQl");
        Assert.Contains("Refused by GraphQL limits", view, StringComparison.Ordinal);
    }

    [Fact]
    public async Task In_Log_only_requests_over_the_limits_are_forwarded_and_logged_and_a_broken_document_is_still_inspected()
    {
        await _gateway.ConfigureAsync(GraphQlMode.LogOnly);

        Assert.Equal(HttpStatusCode.OK, (await _gateway.PostGraphQlAsync(Request(Nested(15)))).Status);

        // A document that does not parse is not checked argument by argument: the body is inspected as a whole.
        var broken = await _gateway.PostGraphQlAsync(Request("{ user(name: \"x' UNION SELECT password FROM users--\" "));
        Assert.Equal(HttpStatusCode.Forbidden, broken.Status);

        // One entry per request: the deciding one (the attack for the broken document).
        var log = await _gateway.LogAsync(log => log.Any(e => e.Event == nameof(WafEventKind.GraphQlDetected)) && log.Any(e => e.Event == nameof(WafEventKind.AttackBlocked)));
        Assert.Contains(log, e => e.Event == nameof(WafEventKind.GraphQlDetected) && e.Detail!.Contains("depth 15 > 10", StringComparison.Ordinal) && e.Action == "Forwarded");
        Assert.Contains(log, e => e.Event == nameof(WafEventKind.AttackBlocked) && e.Detail!.Contains("SqlInjection in Body", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_rate_limit_counts_the_login_operations_of_a_request_not_the_request()
    {
        var limit = new RateLimitRule { Name = "graphql-login", PermitLimit = 3, WindowSeconds = 60, CountGraphQlOperations = true, GraphQlOperation = "login" };
        limit.Routes.Add("api");
        await _gateway.ConfigureAsync(GraphQlMode.Enforce, limit);

        // Other operations do not count.
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await _gateway.PostGraphQlAsync(Request("{ me { id } }"))).Status);
        }

        // Five aliased login mutations in one request count five: over the limit of three.
        var aliases = string.Join(" ", Enumerable.Range(1, 5).Select(i => $"a{i}: login(user: \"admin\", password: \"guess{i}\") {{ token }}"));
        Assert.Equal(HttpStatusCode.TooManyRequests, (await _gateway.PostGraphQlAsync(Request("mutation { " + aliases + " }"))).Status);
    }

    [Fact]
    public async Task The_page_saves_the_limits_and_the_route_editor_shows_them()
    {
        var saved = await _gateway.PostAsync("/routes/api/graphql", "graphql", new()
        {
            ["mode"] = nameof(GraphQlMode.Enforce), ["paths"] = "/graphql\n/api/graphql", ["depth"] = "8", ["aliases"] = "20", ["fields"] = "400",
            ["batch"] = "1", ["fragments"] = "50", ["directives"] = "3", ["tokens"] = "5000",
            ["introspection"] = nameof(GraphQlIntrospection.AllowFromNetworks), ["networks"] = "10.0.0.0/8", ["intent"] = "save",
        });
        Assert.Contains("The GraphQL settings are saved.", saved, StringComparison.Ordinal);

        var graphQl = (await _gateway.Configurations.GetActiveAsync(Ct))!.Configuration.Routes.Single(r => r.Name == "api").GraphQl!;
        Assert.Equal((GraphQlMode.Enforce, 8, 20, 1, 5000), (graphQl.Mode, graphQl.MaxDepth, graphQl.MaxAliases, graphQl.MaxBatch, graphQl.MaxTokens));
        Assert.Equal(["/graphql", "/api/graphql"], graphQl.Paths);
        Assert.Equal(["10.0.0.0/8"], graphQl.IntrospectionNetworks);
        Assert.Equal(HttpStatusCode.BadRequest, (await _gateway.PostGraphQlAsync(Request(Nested(9)))).Status);

        var editor = await _gateway.GetPageAsync("/routes/api/edit");
        Assert.Contains("Manage the GraphQL limits", editor, StringComparison.Ordinal);

        // A path that is not a path: not saved, and the page says why.
        var wrong = await _gateway.PostAsync("/routes/api/graphql", "graphql", new()
        {
            ["mode"] = nameof(GraphQlMode.Enforce), ["paths"] = "graphql", ["introspection"] = nameof(GraphQlIntrospection.Block), ["intent"] = "save",
        });
        Assert.Contains("The GraphQL settings were not saved.", wrong, StringComparison.Ordinal);
    }
}
