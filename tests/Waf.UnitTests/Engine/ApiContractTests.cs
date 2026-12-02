using System.Text;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine.Contracts;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>Step 79: an OpenAPI contract compiled and checked against requests.</summary>
public sealed class ApiContractTests
{
    /// <summary>The Petstore of the issue (OpenAPI 3.0, YAML), with a closed Pet schema, an API key and a pattern the non-backtracking engine cannot run.</summary>
    internal const string Petstore = """
        openapi: 3.0.3
        info:
          title: Petstore
          version: 1.0.0
        servers:
          - url: https://petstore.example.com/v1
        components:
          securitySchemes:
            apiKey:
              type: apiKey
              in: header
              name: X-API-Key
          schemas:
            Pet:
              type: object
              additionalProperties: false
              required: [id, name]
              properties:
                id: { type: integer, format: int64, minimum: 1 }
                name: { type: string, minLength: 1, maxLength: 50 }
                tag: { type: string, nullable: true }
                code: { type: string, pattern: '^(a+)\1$' }
                born: { type: string, format: date }
        paths:
          /pets:
            get:
              parameters:
                - name: limit
                  in: query
                  schema: { type: integer, format: int32, maximum: 100 }
                - name: status
                  in: query
                  schema: { type: string, enum: [available, sold] }
              responses: { '200': { description: ok } }
            post:
              security: [ { apiKey: [] } ]
              requestBody:
                required: true
                content:
                  application/json:
                    schema: { $ref: '#/components/schemas/Pet' }
              responses: { '201': { description: created } }
          /pets/{petId}:
            parameters:
              - name: petId
                in: path
                required: true
                schema: { type: integer, format: int64 }
            get:
              responses: { '200': { description: ok } }
          /pets/mine:
            get:
              responses: { '200': { description: ok } }
        """;

    private static ApiContract Contract(string document = Petstore, UnknownQueryParameters unknownQuery = UnknownQueryParameters.Allow, params string[] allowedPaths)
    {
        var options = new RouteApiOptions { Document = document, Mode = ApiContractMode.Enforce, UnknownQuery = unknownQuery };
        foreach (var path in allowedPaths)
        {
            options.AllowedPaths.Add(path);
        }

        return ApiContractCompiler.CompileOrThrow("api", options);
    }

    private static FakeRequest Get(string path, string query = "") => new() { Method = "GET", Path = path, QueryString = query, RouteName = "api" };

    private static (FakeRequest Request, RequestBody Body) Post(string json, string contentType = "application/json", string? apiKey = "k-123")
    {
        var request = new FakeRequest { Method = "POST", Path = "/v1/pets", RouteName = "api" };
        request.Headers["Content-Type"] = contentType;
        if (apiKey is not null)
        {
            request.Headers["X-API-Key"] = apiKey;
        }

        return (request, new RequestBody(contentType, Encoding.UTF8.GetBytes(json)));
    }

    [Fact]
    public void The_summary_has_the_operations_the_base_path_and_the_warnings()
    {
        var compiled = ApiContractCompiler.Compile("api", new RouteApiOptions { Document = Petstore });

        Assert.Empty(compiled.Errors);
        Assert.Equal("Petstore", compiled.Title);
        Assert.Equal("3.0", compiled.Version);
        Assert.Equal("/v1", compiled.BasePath);
        Assert.Equal(["GET /pets", "POST /pets", "GET /pets/{petId}", "GET /pets/mine"], compiled.Operations);
        Assert.Contains(compiled.Warnings, w => w.Contains("`^(a+)\\1$` cannot run on the non-backtracking engine", StringComparison.Ordinal));
    }

    [Fact]
    public void The_acceptance_requests_of_the_issue()
    {
        var contract = Contract();

        // GET /pets/abc: the id must be an integer.
        var notInteger = contract.Check(Get("/v1/pets/abc"), null);
        Assert.Equal((400, "GET /pets/{petId}", "Path `petId`: must be a whole number"), (notInteger!.StatusCode, notInteger.Operation, notInteger.Reason));

        // DELETE /pets: not in the spec.
        var unknown = contract.Check(new FakeRequest { Method = "DELETE", Path = "/v1/pets", RouteName = "api" }, null);
        Assert.Equal((404, "unknown endpoint"), (unknown!.StatusCode, unknown.Operation));

        // POST /pets with an extra isAdmin field.
        var (request, body) = Post("""{"id": 7, "name": "Rex", "isAdmin": true}""");
        Assert.Equal("Body: property `isAdmin` is not allowed", contract.Check(request, body)!.Reason);

        // A valid request passes.
        (request, body) = Post("""{"id": 7, "name": "Rex", "tag": null, "born": "2024-02-29"}""");
        Assert.Null(contract.Check(request, body));
        Assert.Null(contract.Check(Get("/v1/pets/42"), null));
        Assert.Null(contract.Check(Get("/v1/pets", "?limit=10&status=sold"), null));
    }

    [Theory]
    [InlineData("?limit=5000", "Query `limit`: 5000 is above the maximum 100")]
    [InlineData("?limit=1.5", "Query `limit`: must be a whole number")]
    [InlineData("?status=lost", "Query `status`: is not one of the allowed values")]
    [InlineData("?limit=1&limit=2", "Query `limit`: given 2 times, but takes one value")]
    public void Query_parameters_are_checked(string query, string reason) =>
        Assert.Equal(reason, Contract().Check(Get("/v1/pets", query), null)!.Reason);

    [Theory]
    [InlineData("""{"name": "Rex"}""", "Body: property `id` is required")]
    [InlineData("""{"id": "7", "name": "Rex"}""", "Body.id: must be a whole number, not a string")]
    [InlineData("""{"id": 0, "name": "Rex"}""", "Body.id: is below the minimum 1")]
    [InlineData("""{"id": 7, "name": ""}""", "Body.name: is shorter than the minimum length 1")]
    [InlineData("""{"id": 7, "name": "Rex", "born": "29-02-2024"}""", "Body.born: is not a valid date")]
    [InlineData("""[1, 2]""", "Body: must be an object, not an array")]
    [InlineData("""{"id": 7,""", "Body: not valid JSON.")]
    public void The_body_is_checked_against_its_schema(string json, string reason)
    {
        var (request, body) = Post(json);
        Assert.Equal(reason, Contract().Check(request, body)!.Reason);
    }

    [Fact]
    public void The_content_type_the_credentials_and_a_missing_body()
    {
        var contract = Contract();

        var (request, body) = Post("""{"id": 7, "name": "Rex"}""", contentType: "text/plain");
        var wrongType = contract.Check(request, body)!;
        Assert.Equal((415, "Content type `text/plain` is not accepted (accepted: application/json)."), (wrongType.StatusCode, wrongType.Reason));

        (request, body) = Post("""{"id": 7, "name": "Rex"}""", apiKey: null);
        Assert.Equal("Security: no credentials (header `X-API-Key`).", contract.Check(request, body)!.Reason);

        Assert.Equal("Body: required, but the request has none.", contract.Check(request with { Headers = new(StringComparer.OrdinalIgnoreCase) { ["X-API-Key"] = "k" } }, null)!.Reason);
    }

    [Fact]
    public void Literal_paths_win_and_HEAD_and_preflights_and_allowed_paths_pass()
    {
        var contract = Contract(allowedPaths: ["/health"]);

        Assert.Equal("GET /pets/mine", contract.Match(Get("/v1/pets/mine")).Operation!.Display);
        Assert.Null(contract.Check(new FakeRequest { Method = "HEAD", Path = "/v1/pets/3", RouteName = "api" }, null));
        var preflight = new FakeRequest { Method = "OPTIONS", Path = "/v1/pets", RouteName = "api" };
        preflight.Headers["Access-Control-Request-Method"] = "POST";
        Assert.Null(contract.Check(preflight, null));
        Assert.Null(contract.Check(Get("/health/live"), null));
        Assert.NotNull(contract.Check(Get("/healthz"), null));
        Assert.NotNull(contract.Check(Get("/pets"), null)); // outside the base path /v1
    }

    [Fact]
    public void Unknown_query_parameters_are_allowed_logged_or_refused()
    {
        Assert.Null(Contract().Check(Get("/v1/pets", "?debug=1"), null));

        var logged = Contract(unknownQuery: UnknownQueryParameters.Log).Check(Get("/v1/pets", "?debug=1"), null)!;
        Assert.False(logged.Refuse);
        Assert.Equal("Query `debug`: not a parameter of GET /pets", logged.Reason);

        Assert.True(Contract(unknownQuery: UnknownQueryParameters.Refuse).Check(Get("/v1/pets", "?debug=1"), null)!.Refuse);
    }

    [Fact]
    public void OpenApi_3_1_types_and_a_recursive_schema()
    {
        const string Tree = """
            {
              "openapi": "3.1.0",
              "info": { "title": "Tree", "version": "1" },
              "paths": {
                "/nodes": {
                  "post": {
                    "requestBody": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Node" } } } },
                    "responses": { "200": { "description": "ok" } }
                  }
                }
              },
              "components": { "schemas": { "Node": {
                "type": "object", "additionalProperties": false, "required": ["name"],
                "properties": {
                  "name": { "type": ["string", "null"] },
                  "children": { "type": "array", "maxItems": 2, "items": { "$ref": "#/components/schemas/Node" } }
                }
              } } }
            }
            """;
        var contract = Contract(Tree);
        static RequestBody Body(string json) => new("application/json", Encoding.UTF8.GetBytes(json));
        var request = new FakeRequest { Method = "POST", Path = "/nodes", RouteName = "api" };

        Assert.Null(contract.Check(request, Body("""{"name": null, "children": [{"name": "a"}, {"name": "b", "children": []}]}""")));
        Assert.Equal("Body.children[1]: property `x` is not allowed", contract.Check(request, Body("""{"name": "r", "children": [{"name": "a"}, {"name": "b", "x": 1}]}"""))!.Reason);
        Assert.Equal("Body.children: has more than 2 items", contract.Check(request, Body("""{"name": "r", "children": [{"name": "a"}, {"name": "b"}, {"name": "c"}]}"""))!.Reason);
    }

    /// <summary>Step 79.2: a user API whose responses describe a User (open schema) and a password that is write-only.</summary>
    private const string Users = """
        openapi: 3.0.3
        info: { title: Users, version: 1.0.0 }
        components:
          schemas:
            Named:
              type: object
              properties:
                name: { type: string }
            User:
              allOf:
                - $ref: '#/components/schemas/Named'
                - type: object
                  properties:
                    id: { type: integer }
                    password: { type: string, writeOnly: true }
                    settings: { type: object, additionalProperties: { type: string } }
        paths:
          /users/{id}:
            get:
              parameters: [ { name: id, in: path, required: true, schema: { type: integer } } ]
              responses:
                '200':
                  description: ok
                  content: { application/json: { schema: { $ref: '#/components/schemas/User' } } }
                '4XX':
                  description: client error
                  content: { application/problem+json: { schema: { type: object } } }
        """;

    private static string? Response(int status, string json, string contentType = "application/json", bool truncated = false, string? encoding = null)
    {
        var contract = Contract(Users);
        var operation = contract.Match(Get("/users/1")).Operation!;
        return ApiContract.CheckResponse(operation, status, contentType, Encoding.UTF8.GetBytes(json), truncated, encoding);
    }

    [Fact]
    public void A_response_with_a_field_that_is_not_in_its_schema_is_reported_by_name()
    {
        Assert.Null(Response(200, """{"id": 1, "name": "Ann", "settings": {"theme": "dark"}}"""));
        Assert.Equal("Response 200: property `passwordHash` is not in the response schema",
            Response(200, """{"id": 1, "name": "Ann", "passwordHash": "$2b$12$abc"}"""));
        Assert.Equal("Response 200: property `password` is write-only and must not be in a response",
            Response(200, """{"id": 1, "password": "secret"}"""));
        Assert.Equal("Response 200.settings.theme: must be a string, not a number", Response(200, """{"id": 1, "settings": {"theme": 3}}"""));
    }

    [Fact]
    public void A_response_status_or_content_type_the_contract_does_not_describe_is_reported()
    {
        Assert.Equal("Response status 500 is not in the contract of GET /users/{id}.", Response(500, "{}"));
        Assert.Null(Response(404, """{"title": "Not found", "anything": 1}""", "application/problem+json")); // 4XX, a free-form object
        Assert.StartsWith("Response 200: content type `text/html` is not in the contract", Response(200, "<html/>", "text/html"), StringComparison.Ordinal);

        // A cut-off or compressed body cannot be checked.
        Assert.Null(Response(200, """{"id": 1, "passwordHash": "x""", truncated: true));
        Assert.Null(Response(200, "\u001f\u008b", encoding: "gzip"));
    }

    [Theory]
    [InlineData("swagger: '2.0'\ninfo: { title: x, version: '1' }\npaths: {}\n", "Only OpenAPI 3.0")]
    [InlineData("not an api", "")]
    [InlineData("openapi: 3.0.3\ninfo: { title: x, version: '1' }\npaths:\n  /a:\n    get:\n      parameters:\n        - { $ref: 'other.yaml#/components/parameters/p' }\n      responses: { '200': { description: ok } }\n", "")]
    public void A_document_that_cannot_be_used_is_refused_with_the_reason(string document, string reason)
    {
        var problem = Assert.Throws<ArgumentException>(() => ApiContractCompiler.CompileOrThrow("api", new RouteApiOptions { Document = document }));
        Assert.StartsWith("Route 'api': the API contract cannot be used:", problem.Message, StringComparison.Ordinal);
        Assert.Contains(reason, problem.Message, StringComparison.Ordinal);
    }
}
