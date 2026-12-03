using System.Diagnostics;
using System.Net;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Engine.GraphQl;
using FASoft.Waf.Engine.RateLimiting;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Step 81.1: GraphQL requests of a route, their limits, introspection, and their values for attack detection.</summary>
public sealed class GraphQlTests
{
    private static readonly string[] LoginAndUpdate = ["login", "update"];

    private static RouteGraphQlOptions Options(Action<RouteGraphQlOptions>? change = null)
    {
        var options = new RouteGraphQlOptions { Mode = GraphQlMode.Enforce };
        options.Paths.Add("/graphql");
        change?.Invoke(options);
        return options;
    }

    private static FakeRequest Post(string path = "/graphql", string ip = "198.51.100.20") =>
        new() { Method = "POST", Path = path, ClientIp = IPAddress.Parse(ip) };

    private static RequestBody Json(string json) => new("application/json", Encoding.UTF8.GetBytes(json));

    private static string Query(string query, string? variables = null) =>
        System.Text.Json.JsonSerializer.Serialize(variables is null ? new { query } : (object)new { query, variables = System.Text.Json.JsonElement.Parse(variables) });

    private static GraphQlCheck Check(string query, Action<RouteGraphQlOptions>? change = null, string? variables = null, FakeRequest? request = null) =>
        new GraphQlPolicy(Options(change)).Check(request ?? Post(), Json(Query(query, variables)))!;

    private static string Nested(int levels) => "{ " + string.Concat(Enumerable.Repeat("friends { ", levels - 1)) + "name" + new string('}', levels - 1).Replace("}", " }") + " }";

    [Fact]
    public void A_query_nested_15_levels_deep_is_refused_with_a_limit_of_10_and_10_levels_pass()
    {
        Assert.Equal("depth 15 > 10", Check(Nested(15)).Problem);
        Assert.Null(Check(Nested(10)).Problem);
    }

    [Fact]
    public void Depth_counts_fragments_where_they_are_spread()
    {
        const string Query = """
            query { a { ...F } }
            fragment F on T { b { ...G } }
            fragment G on T { c { d { e { f { g { h { i { j { k } } } } } } } } }
            """;

        Assert.Equal("depth 11 > 10", Check(Query).Problem);
    }

    [Fact]
    public void A_hundred_aliased_login_mutations_are_refused_with_a_limit_of_30()
    {
        var mutation = "mutation { " + string.Concat(Enumerable.Range(1, 100).Select(i => $"a{i}: login(user: \"admin\", password: \"guess{i}\") {{ token }} ")) + "}";

        var check = Check(mutation);

        Assert.Equal("100 aliases > 30", check.Problem);
    }

    [Fact]
    public void A_batch_of_50_operations_is_refused_with_a_limit_of_5()
    {
        var batch = "[" + string.Join(",", Enumerable.Repeat(Query("{ me { name } }"), 50)) + "]";

        var check = new GraphQlPolicy(Options()).Check(Post(), Json(batch))!;

        Assert.Equal("a batch of 50 operations > 5", check.Problem);
        Assert.Null(new GraphQlPolicy(Options()).Check(Post(), Json("[" + string.Join(",", Enumerable.Repeat(Query("{ me { name } }"), 5)) + "]"))!.Problem);
    }

    [Fact]
    public void A_fragment_cycle_is_always_refused()
    {
        const string Cycle = """
            { ...A }
            fragment A on Query { me { ...B } }
            fragment B on User { friends { ...A } }
            """;

        Assert.Equal("fragment cycle (A → B → A)", Check(Cycle, o => { o.MaxDepth = 100; o.MaxFields = 100_000; }).Problem);
    }

    [Fact]
    public void Fragments_that_each_spread_the_next_twice_are_counted_without_blowing_up()
    {
        // 2^30 fields if expanded: counted with saturation, in no time.
        var fragments = new StringBuilder("{ ...F0 }\n");
        for (var i = 0; i < 30; i++)
        {
            fragments.Append(System.Globalization.CultureInfo.InvariantCulture, $"fragment F{i} on Query {{ a: me {{ ...F{i + 1} }} b: me {{ ...F{i + 1} }} }}\n");
        }

        fragments.Append("fragment F30 on Query { name }\n");
        var started = Stopwatch.GetTimestamp();

        var check = Check(fragments.ToString(), o => { o.MaxDepth = 100; o.MaxAliases = int.MaxValue; });

        Assert.Equal("more than 999,999 fields > 500", check.Problem);
        Assert.True(Stopwatch.GetElapsedTime(started) < TestTiming.Limit(TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public void Fields_directives_fragments_and_tokens_have_their_limits()
    {
        Assert.Equal("6 fields > 5", Check("{ a b c d e f }", o => o.MaxFields = 5).Problem);
        Assert.Equal("3 directives on a field > 2", Check("{ a @x @y @z }", o => o.MaxDirectivesPerField = 2).Problem);
        Assert.Equal("3 fragments > 2", Check("{ ...A } fragment A on Q { a } fragment B on Q { b } fragment C on Q { c }", o => o.MaxFragments = 2).Problem);
        Assert.Equal("more than 10 tokens", Check("{ a b c d e f g h i j k }", o => o.MaxTokens = 10).Problem);
    }

    [Fact]
    public void Introspection_is_refused_when_blocked_and_allowed_from_an_allowed_network()
    {
        const string Introspection = "{ __schema { types { name } } }";

        Assert.Equal("introspection blocked", Check(Introspection).Problem);
        Assert.Null(Check("{ me { __typename } }").Problem); // __typename is not introspection

        static void FromOffice(RouteGraphQlOptions o)
        {
            o.Introspection = GraphQlIntrospection.AllowFromNetworks;
            o.IntrospectionNetworks.Add("10.0.0.0/8");
        }

        Assert.Null(Check(Introspection, FromOffice, request: Post(ip: "10.1.2.3")).Problem);
        Assert.Equal("introspection blocked", Check(Introspection, FromOffice, request: Post(ip: "198.51.100.20")).Problem);
        Assert.Null(Check("{ __type(name: \"User\") { name } }", o => o.Introspection = GraphQlIntrospection.Allow).Problem);
    }

    [Fact]
    public void A_document_that_does_not_parse_or_is_too_large_to_read_is_refused()
    {
        Assert.StartsWith("not a GraphQL document: ", Check("{ me { name }").Problem, StringComparison.Ordinal);
        Assert.StartsWith("not a GraphQL request: ", new GraphQlPolicy(Options()).Check(Post(), Json("{not json"))!.Problem, StringComparison.Ordinal);
        Assert.Equal("the GraphQL request has no query", new GraphQlPolicy(Options()).Check(Post(), Json("[]"))!.Problem);
        Assert.Equal("the GraphQL request is larger than the inspection limit",
            new GraphQlPolicy(Options()).Check(Post(), new RequestBody("application/json", Encoding.UTF8.GetBytes(Query("{ a }")), IsTruncated: true))!.Problem);
    }

    [Fact]
    public void Get_and_application_graphql_requests_are_read_and_other_paths_and_uploads_are_not()
    {
        var policy = new GraphQlPolicy(Options());
        var get = new FakeRequest { Method = "GET", Path = "/graphql", QueryString = "query=" + Uri.EscapeDataString(Nested(15)) };
        Assert.Equal("depth 15 > 10", policy.Check(get, null)!.Problem);
        Assert.True(policy.Check(get, null)!.FromQueryString);

        Assert.Equal("depth 15 > 10", policy.Check(Post(), new RequestBody("application/graphql", Encoding.UTF8.GetBytes(Nested(15))))!.Problem);
        Assert.Null(policy.Check(Post("/other"), Json(Query(Nested(15)))));
        Assert.Null(policy.Check(new FakeRequest { Method = "GET", Path = "/graphql" }, null)); // the GraphiQL page
        Assert.Null(policy.Check(Post(), new RequestBody("multipart/form-data; boundary=x", "--x--"u8.ToArray())));
        Assert.True(policy.IsEndpoint("/GraphQL/"));
    }

    [Fact]
    public void Arguments_and_variables_are_named_for_attack_detection()
    {
        const string Mutation = """
            mutation Login($password: String!, $input: Profile) {
              login(user: "admin", options: { remember: true, note: "hi" }) { token }
              update(input: $input) { id }
            }
            """;

        var check = Check(Mutation, variables: """{"password": "x' OR '1'='1", "input": {"email": "a@b.c", "tags": ["t1"]}}""");

        Assert.Null(check.Problem);
        Assert.Equal("Login", check.OperationName);
        Assert.Contains(new KeyValuePair<string, string>("login.user", "admin"), check.Values);
        Assert.Contains(new KeyValuePair<string, string>("login.options.note", "hi"), check.Values);
        Assert.Contains(new KeyValuePair<string, string>("$password", "x' OR '1'='1"), check.Values);
        Assert.Contains(new KeyValuePair<string, string>("$input.email", "a@b.c"), check.Values);
        Assert.Contains(new KeyValuePair<string, string>("$input.tags", "t1"), check.Values);
        Assert.Equal(LoginAndUpdate, check.Operations.Single().RootFields);
    }

    [Fact]
    public void Sql_injection_in_a_variable_is_found_by_its_name_and_graphql_syntax_is_not_an_attack()
    {
        var detector = new AttackDetector(new AttackDetectionSettings { InspectBody = true });
        var policy = BodyInspectionPolicy.Default;
        const string Query = "query User($id: ID!) { user(id: $id) { name friends(first: 10) { name } } }";

        var attack = Check(Query, variables: """{"id": "' OR '1'='1"}""");
        var result = detector.Analyze(Post(), Json(Query), policy, complete: true, graphQl: attack);
        var finding = Assert.Single(result.Findings, f => f.Category == AttackCategory.SqlInjection);
        Assert.Equal(("$id", RequestLocation.Body), (finding.Name, finding.Location));

        var ordinary = Check(Query, variables: """{"id": "42"}""");
        Assert.Empty(detector.Analyze(Post(), Json(Query), policy, complete: true, graphQl: ordinary).Findings);
    }

    [Fact]
    public void A_rate_limit_can_count_operations_and_be_narrowed_to_one_operation()
    {
        var configuration = new GatewayConfiguration();
        configuration.RateLimits.Add(new RateLimitRule { Name = "logins", PermitLimit = 10, GraphQlOperation = "login" });
        configuration.RateLimits.Add(new RateLimitRule { Name = "operations", PermitLimit = 100, CountGraphQlOperations = true });
        var limiter = new RateLimiter(configuration, new ManualTimeProvider());
        var fiveLogins = new FakeRequest { GraphQlOperations = [new GraphQlOperation(null, ["login", "login", "login", "login", "login"])] };
        var other = new FakeRequest { GraphQlOperations = [new GraphQlOperation("Me", ["me"])] };

        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(fiveLogins).Outcome);
        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(fiveLogins).Outcome);
        Assert.Equal((RateLimitOutcome.Limited, "logins"), (limiter.Check(fiveLogins).Outcome, limiter.Check(fiveLogins).RuleName)); // 15 > 10
        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(other).Outcome); // not a login
        Assert.Equal(RateLimitOutcome.Allowed, limiter.Check(new FakeRequest()).Outcome); // not GraphQL
    }

    [Fact]
    public void Checking_is_fast_and_a_large_document_stops_at_the_token_limit()
    {
        var policy = new GraphQlPolicy(Options());
        var typical = Json(Query("query Order($id: ID!) { order(id: $id) { id status total customer { name email } lines(first: 20) { product { name price } quantity } } }"));
        Assert.Null(policy.Check(Post(), typical)!.Problem);
        Assert.True(Fastest(() => policy.Check(Post(), typical)) < TestTiming.Limit(TimeSpan.FromMilliseconds(1)));

        // 64 KB of aliased fields, about 17,000 tokens: refused once 10,000 are counted (the default), before parsing.
        var fields = new StringBuilder("query Big { ");
        for (var i = 0; fields.Length < 64 * 1024; i++)
        {
            fields.Append(System.Globalization.CultureInfo.InvariantCulture, $"f{i}: user(id: \"{i}\") {{ name email }} ");
        }

        var large = Json(Query(fields.Append('}').ToString()));
        Assert.Equal("more than 10000 tokens", policy.Check(Post(), large)!.Problem);
        Assert.True(Fastest(() => policy.Check(Post(), large)) < TestTiming.Limit(TimeSpan.FromMilliseconds(20)));
    }

    private static TimeSpan Fastest(Action action)
    {
        action();
        var fastest = TimeSpan.MaxValue;
        for (var run = 0; run < 5; run++)
        {
            var started = Stopwatch.GetTimestamp();
            action();
            var elapsed = Stopwatch.GetElapsedTime(started);
            fastest = elapsed < fastest ? elapsed : fastest;
        }

        return fastest;
    }

    [Fact]
    public void Hostile_and_random_documents_never_throw()
    {
        var policy = new GraphQlPolicy(Options());
        var random = new Random(81);
        string[] pieces = ["{", "}", "(", ")", "[", "]", "...", "fragment", "on", "query", "mutation", "$x", ":", "@d", "\"", "\"\"\"", "#", "a", "__schema", "1.5e", "\\u00", ",", "=", "!", "|"];
        for (var i = 0; i < 3_000; i++)
        {
            var text = string.Concat(Enumerable.Range(0, random.Next(1, 60)).Select(_ => pieces[random.Next(pieces.Length)] + " "));
            var exception = Record.Exception(() =>
            {
                policy.Check(Post(), Json(Query(text)));
                policy.Check(Post(), new RequestBody("application/graphql", Encoding.UTF8.GetBytes(text)));
                policy.Check(new FakeRequest { Method = "GET", Path = "/graphql", QueryString = "query=" + Uri.EscapeDataString(text) + "&variables=" + Uri.EscapeDataString(text) }, null);
            });
            Assert.True(exception is null, $"{text}: {exception}");
        }

        // Nesting deeper than the parser reads: refused for depth, not a crash.
        var deep = "{ " + string.Concat(Enumerable.Repeat("a { ", 1_000)) + "b" + string.Concat(Enumerable.Repeat(" }", 1_000)) + " }";
        Assert.Equal("depth > 10", Check(deep, o => o.MaxTokens = 1_000_000).Problem);
    }

    [Fact]
    public void The_options_are_validated()
    {
        Assert.Empty(Options().Validate("Route 'api'"));
        Assert.Contains(new RouteGraphQlOptions().Validate("Route 'api'"), e => e.Contains("1 to 10 endpoint paths", StringComparison.Ordinal));
        Assert.Contains(Options(o => o.MaxDepth = 0).Validate("Route 'api'"), e => e.Contains("limit of depth", StringComparison.Ordinal));
        Assert.Contains(Options(o => o.Introspection = GraphQlIntrospection.AllowFromNetworks).Validate("Route 'api'"), e => e.Contains("name the networks", StringComparison.Ordinal));
        Assert.Contains(Options(o => o.Paths.Add("graphql")).Validate("Route 'api'"), e => e.Contains("must start with '/'", StringComparison.Ordinal));
    }
}
