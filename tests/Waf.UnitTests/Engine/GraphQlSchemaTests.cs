using System.Net;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Engine.GraphQl;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Step 81.2: cost, the schema allowlist, persisted queries and field suggestions.</summary>
public sealed class GraphQlSchemaTests
{
    private const string Sdl = """
        "The shop"
        type Query {
          users(first: Int, after: String): [User!]!
          user(id: ID!): User
          search(text: String!): [SearchResult!]! @cost(weight: 10)
          node(id: ID!): Node
        }
        type Mutation { login(user: String!, password: String!): Session }
        interface Node { id: ID! }
        type User implements Node { id: ID! name: String! password: String friends(first: Int): [User!]! }
        type Product implements Node { id: ID! title: String! }
        type Session { token: String! }
        union SearchResult = User | Product
        extend type User { email: String }
        """;

    private static RouteGraphQlOptions Options(Action<RouteGraphQlOptions>? change = null)
    {
        var options = new RouteGraphQlOptions { Mode = GraphQlMode.Enforce, MaxDepth = 20 };
        options.Paths.Add("/graphql");
        change?.Invoke(options);
        return options;
    }

    private static FakeRequest Post() => new() { Method = "POST", Path = "/graphql", ClientIp = IPAddress.Parse("198.51.100.20") };

    private static RequestBody Json(string json) => new("application/json", Encoding.UTF8.GetBytes(json));

    private static string Query(string query, string? variables = null) =>
        System.Text.Json.JsonSerializer.Serialize(variables is null ? new { query } : (object)new { query, variables = System.Text.Json.JsonElement.Parse(variables) });

    private static GraphQlCheck Check(string query, Action<RouteGraphQlOptions>? change = null, string? variables = null) =>
        new GraphQlPolicy(Options(change)).Check(Post(), Json(Query(query, variables)))!;

    private static string Persisted(string hash, string? query = null) =>
        System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["query"] = query,
            ["operationName"] = "Me",
            ["extensions"] = new { persistedQuery = new { version = 1, sha256Hash = hash } },
        });

    [Fact]
    public void With_a_cost_limit_of_1000_lists_inside_lists_are_refused_and_a_small_query_passes()
    {
        static void Limit(RouteGraphQlOptions o) => o.MaxCost = 1_000;

        // users: 1 + 100 × (friends: 1 + 100 × name 1) = 10,101.
        Assert.Equal("cost 10,101 > 1,000", Check("{ users(first: 100) { friends(first: 100) { name } } }", Limit).Problem);
        Assert.Null(Check("{ users(first: 10) { name friends(first: 5) { name } } }", Limit).Problem);

        // The list size from a variable, as sent or by default; a fragment costs the same where it is spread.
        Assert.Equal("cost 10,101 > 1,000", Check("query($n: Int) { users(first: $n) { ...F } } fragment F on User { friends(first: 100) { name } }", Limit, """{"n":100}""").Problem);
        Assert.Equal("cost 10,101 > 1,000", Check("query($n: Int = 100) { users(first: $n) { friends(first: $n) { name } } }", Limit).Problem);
    }

    [Fact]
    public void Field_costs_come_from_the_schema_and_the_settings_which_take_precedence()
    {
        Assert.Equal("cost 11 > 10", Check("{ search(text: \"a\") { __typename } }", o => { o.MaxCost = 10; o.Schema = Sdl; }).Problem);
        Assert.Null(Check("{ search(text: \"a\") { __typename } }", o => { o.MaxCost = 10; o.Schema = Sdl; o.FieldCosts.Add(new GraphQlFieldCost { Field = "Query.search", Cost = 2 }); }).Problem);
        Assert.Equal("cost 51 > 10", Check("{ user(id: 1) { name } }", o => { o.MaxCost = 10; o.FieldCosts.Add(new GraphQlFieldCost { Field = "name", Cost = 50 }); }).Problem);

        // Doubling fragments cannot make the walk slow: the cost saturates and is refused.
        var fragments = new StringBuilder("query { users(first: 1000) { ...F0 } }\n");
        for (var i = 0; i < 40; i++)
        {
            fragments.Append(System.Globalization.CultureInfo.InvariantCulture, $"fragment F{i} on User {{ friends(first: 1000) {{ ...F{i + 1} }} }}\n");
        }

        fragments.Append("fragment F40 on User { name }");
        Assert.StartsWith("cost more than", Check(fragments.ToString(), o => { o.MaxCost = 1_000; o.MaxDepth = 100; }).Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void With_the_schema_unknown_fields_arguments_and_types_are_refused_with_their_name()
    {
        static void WithSchema(RouteGraphQlOptions o) => o.Schema = Sdl;

        Assert.Null(Check("query { user(id: 1) { id name email friends(first: 2) { name } } node(id: 1) { id ... on Product { title } } }", WithSchema).Problem);
        Assert.Null(Check("mutation { login(user: \"a\", password: \"b\") { token } }", WithSchema).Problem);
        Assert.Null(Check("{ search(text: \"x\") { __typename ... on User { name } } }", WithSchema).Problem);

        Assert.Equal("unknown field 'User.pasword'", Check("{ user(id: 1) { pasword } }", WithSchema).Problem);
        Assert.Equal("unknown argument 'Query.user(admin)'", Check("{ user(id: 1, admin: true) { name } }", WithSchema).Problem);
        Assert.Equal("unknown type 'Admin'", Check("{ node(id: 1) { ... on Admin { secret } } }", WithSchema).Problem);
        Assert.Equal("unknown field 'User.secret'", Check("{ user(id: 1) { ...F } } fragment F on User { secret }", WithSchema).Problem);
        Assert.Equal("unknown field 'SearchResult.name'", Check("{ search(text: \"x\") { name } }", WithSchema).Problem);
        Assert.Equal("the schema has no subscription type", Check("subscription { users { name } }", WithSchema).Problem);
    }

    [Fact]
    public void A_schema_that_cannot_be_used_is_explained_and_refuses_the_configuration()
    {
        Assert.Equal(12, GraphQlSchema.Parse(Sdl).Schema!.TypeCount); // 7 types and the 5 built-in scalars
        Assert.StartsWith("The schema is not GraphQL SDL", GraphQlSchema.Parse("type Query {").Error, StringComparison.Ordinal);
        Assert.Equal("The schema has no query type (type Query, or schema { query: … }).", GraphQlSchema.Parse("type User { id: ID }").Error);
        Assert.Equal("The schema contains a query or fragment: upload the type definitions (SDL) only.", GraphQlSchema.Parse("type Query { a: Int } query { a }").Error);
        Assert.Equal("Root", GraphQlSchema.Parse("schema { query: Root } type Root { a: Int }").Schema!.QueryType);

        var exception = Assert.Throws<ArgumentException>(() => new GraphQlPolicy(Options(o => o.Schema = "type Query {")));
        Assert.Contains("the GraphQL schema cannot be used", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void With_persisted_queries_only_a_query_on_the_list_passes_by_its_text_or_normalized_hash()
    {
        const string Listed = "query Me { me { id name } }";
        var exact = GraphQlPolicy.Sha256("query Me {me{id name}}"); // the same query, but this text's hash is not listed
        var policy = new GraphQlPolicy(Options(o => { o.PersistedQueriesOnly = true; o.PersistedQueries.Add(GraphQlPolicy.NormalizedHash(Listed)!); }));

        Assert.Null(policy.Check(Post(), Json(Query(Listed)))!.Problem);
        Assert.Null(policy.Check(Post(), Json(Query("# my query\nquery Me {\n  me {\n    id\n    name\n  }\n}")))!.Problem); // other white space and comments

        var other = policy.Check(Post(), Json(Query("query Me { me { id name email } }")))!;
        Assert.Equal($"not a persisted query (SHA-256 {GraphQlPolicy.NormalizedHash("query Me { me { id name email } }")})", other.Problem);

        // Only the hash (Apollo): on the list passes, another is refused.
        Assert.Null(policy.Check(Post(), Json(Persisted(GraphQlPolicy.NormalizedHash(Listed)!)))!.Problem);
        Assert.Equal($"persisted query {exact} is not on the list", policy.Check(Post(), Json(Persisted(exact)))!.Problem);

        var byText = new GraphQlPolicy(Options(o => { o.PersistedQueriesOnly = true; o.PersistedQueries.Add(exact); }));
        Assert.Null(byText.Check(Post(), Json(Query("query Me {me{id name}}")))!.Problem);
    }

    [Fact]
    public void Automatic_persisted_queries_are_asked_for_once_then_checked_and_remembered()
    {
        const string Me = "query Me { me { id } }";
        var hash = GraphQlPolicy.Sha256(Me);
        var policy = new GraphQlPolicy(Options());

        var unknown = policy.Check(Post(), Json(Persisted(hash)))!;
        Assert.True(unknown.AskForQuery);
        Assert.Null(unknown.Problem);

        Assert.False(policy.Check(Post(), Json(Persisted(hash, Me)))!.AskForQuery); // checked, and remembered
        var known = policy.Check(Post(), Json(Persisted(hash)))!;
        Assert.False(known.AskForQuery);
        Assert.Equal(["me"], known.Operations.Single().RootFields);

        // A hash that does not belong to the query sent is not remembered.
        var wrong = GraphQlPolicy.Sha256("query Me { other }");
        Assert.Null(policy.Check(Post(), Json(Persisted(wrong, Me)))!.Problem);
        Assert.True(policy.Check(Post(), Json(Persisted(wrong)))!.AskForQuery);

        // The variables of a request with only a hash are inspected all the same.
        var withVariables = policy.Check(Post(), Json(Persisted(hash)[..^1] + ""","variables":{"id":"1' OR '1'='1"}}"""))!;
        Assert.Contains(withVariables.Values, v => v.Key == "$id");
    }

    [Theory]
    [InlineData("Cannot query field \"pasword\" on type \"User\". Did you mean \"password\"?", "Cannot query field \"pasword\" on type \"User\".")]
    [InlineData("Unknown argument \"nme\" on field \"Query.user\". Did you mean \"name\", \"id\", or \"email\"?", "Unknown argument \"nme\" on field \"Query.user\".")]
    [InlineData("Field \"x\" is not defined.", "Field \"x\" is not defined.")]
    public void Field_suggestions_are_removed_from_error_messages(string message, string expected) =>
        Assert.Equal(expected, FieldSuggestions.Strip(message));

    [Fact]
    public void A_response_is_rewritten_only_when_it_has_a_suggestion()
    {
        var response = """{"errors":[{"message":"Cannot query field 'pasword' on type 'User'. Did you mean 'password'?","locations":[{"line":1,"column":9}]}],"data":null}""";
        var rewritten = System.Text.Json.Nodes.JsonNode.Parse(FieldSuggestions.Remove(Encoding.UTF8.GetBytes(response))!)!;
        Assert.Equal("Cannot query field 'pasword' on type 'User'.", (string?)rewritten["errors"]![0]!["message"]);
        Assert.Equal(9, (int)rewritten["errors"]![0]!["locations"]![0]!["column"]!); // the rest is kept

        Assert.Null(FieldSuggestions.Remove("""{"data":{"me":{"name":"Did you mean?"}}}"""u8));
        Assert.Null(FieldSuggestions.Remove("not json"u8));
        Assert.NotNull(FieldSuggestions.Remove("""[{"data":null},{"errors":[{"message":"Unknown type 'Usr'. Did you mean 'User'?"}]}]"""u8));
    }

    [Fact]
    public void A_long_chain_of_fragments_is_refused_without_running_out_of_stack()
    {
        var chain = new StringBuilder("query { user(id: 1) { ...F0 } }\n");
        for (var i = 0; i < 9_000; i++)
        {
            chain.Append(System.Globalization.CultureInfo.InvariantCulture, $"fragment F{i} on User {{ ...F{i + 1} }}\n");
        }

        chain.Append("fragment F9000 on User { name }");
        var check = Check(chain.ToString(), o => { o.MaxFragments = 10_000; o.MaxTokens = 1_000_000; o.MaxCost = 1_000; o.Schema = Sdl; });
        Assert.NotNull(check.Problem);
    }

    [Fact]
    public void The_new_options_are_validated()
    {
        static IEnumerable<string> Problems(Action<RouteGraphQlOptions> change) => Options(change).Validate("Route 'api'");

        Assert.Empty(Problems(o => { o.MaxCost = 1000; o.FieldCosts.Add(new GraphQlFieldCost { Field = "Query.search", Cost = 10 }); o.PersistedQueriesOnly = true; o.PersistedQueries.Add(new string('a', 64)); }));
        Assert.Contains(Problems(o => o.MaxCost = 0), p => p.Contains("cost limit", StringComparison.Ordinal));
        Assert.Contains(Problems(o => o.FieldCosts.Add(new GraphQlFieldCost { Field = "a.b.c", Cost = 1 })), p => p.Contains("not a GraphQL field cost", StringComparison.Ordinal));
        Assert.Contains(Problems(o => o.PersistedQueries.Add("ABC")), p => p.Contains("not the SHA-256", StringComparison.Ordinal));
        Assert.Contains(Problems(o => o.PersistedQueriesOnly = true), p => p.Contains("the list of them is empty", StringComparison.Ordinal));
        Assert.Contains(Problems(o => o.Schema = " "), p => p.Contains("schema is empty", StringComparison.Ordinal));

        // The settings survive the configuration's JSON.
        var route = new ProxyRouteOptions { Name = "api", GraphQl = Options(o => { o.MaxCost = 500; o.Schema = Sdl; o.HideFieldSuggestions = true; o.PersistedQueries.Add(new string('b', 64)); o.FieldCosts.Add(new GraphQlFieldCost { Field = "search", Cost = 5 }); }) };
        var copy = ConfigurationEditing.Clone(new GatewayConfiguration { Routes = { route } }).Routes[0].GraphQl!;
        Assert.Equal((500, Sdl, true, new string('b', 64), "search", 5), (copy.MaxCost!.Value, copy.Schema, copy.HideFieldSuggestions, copy.PersistedQueries[0], copy.FieldCosts[0].Field, copy.FieldCosts[0].Cost));
    }
}
