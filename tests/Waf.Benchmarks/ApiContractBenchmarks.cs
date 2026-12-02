using System.Net;
using System.Text;
using BenchmarkDotNet.Attributes;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Contracts;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.Benchmarks;

/// <summary>
/// Cost of checking a request against a route's API contract (step 79): a 2 KB JSON POST against a closed order schema
/// (nested objects, an array of items, formats and ranges), and a GET with a path and two query parameters. The issue's
/// budget: at most 0.2 ms for the 2 KB POST.
/// Run: <c>dotnet run -c Release --project tests/Waf.Benchmarks -- --filter *ApiContract* --inProcess</c>
/// </summary>
[MemoryDiagnoser]
public class ApiContractBenchmarks
{
    private const string Document = """
        openapi: 3.1.0
        info: { title: Shop, version: 1.0.0 }
        components:
          schemas:
            Address:
              type: object
              additionalProperties: false
              required: [street, city, country]
              properties:
                street: { type: string, maxLength: 100 }
                city: { type: string, maxLength: 60 }
                postcode: { type: string, pattern: '^[0-9A-Z -]{3,10}$' }
                country: { type: string, enum: [BE, NL, FR, DE, LU] }
            Item:
              type: object
              additionalProperties: false
              required: [sku, quantity, price]
              properties:
                sku: { type: string, pattern: '^[A-Z]{3}-[0-9]{5}$' }
                quantity: { type: integer, minimum: 1, maximum: 99 }
                price: { type: number, minimum: 0 }
                note: { type: string, maxLength: 200 }
            Order:
              type: object
              additionalProperties: false
              required: [customer, email, items, shipping]
              properties:
                customer: { type: string, maxLength: 100 }
                email: { type: string, format: email }
                placed: { type: string, format: date-time }
                items: { type: array, minItems: 1, maxItems: 50, items: { $ref: '#/components/schemas/Item' } }
                shipping: { $ref: '#/components/schemas/Address' }
                billing: { $ref: '#/components/schemas/Address' }
        paths:
          /orders:
            post:
              requestBody:
                required: true
                content: { application/json: { schema: { $ref: '#/components/schemas/Order' } } }
              responses: { '201': { description: created } }
          /orders/{orderId}:
            get:
              parameters:
                - { name: orderId, in: path, required: true, schema: { type: integer, format: int64 } }
                - { name: expand, in: query, schema: { type: string, enum: [items, shipping] } }
                - { name: limit, in: query, schema: { type: integer, maximum: 100 } }
              responses: { '200': { description: ok } }
        """;

    private readonly ApiContract _contract = ApiContractCompiler.CompileOrThrow("shop", new RouteApiOptions { Document = Document, Mode = ApiContractMode.Enforce });

    private readonly BenchmarkRequest _post = new() { Method = "POST", Path = "/orders", ContentType = "application/json" };

    private readonly BenchmarkRequest _get = new() { Method = "GET", Path = "/orders/12345", QueryString = "?expand=items&limit=20" };

    private readonly RequestBody _body;

    public ApiContractBenchmarks()
    {
        var items = string.Join(",", Enumerable.Range(1, 16).Select(i =>
            $$"""{"sku": "ABC-{{10000 + i}}", "quantity": {{i % 5 + 1}}, "price": {{i * 3}}.95, "note": "Gift wrap, please. Deliver after 17:00."}"""));
        var json = $$$"""
            {"customer": "Jan Janssens", "email": "jan.janssens@example.com", "placed": "2026-12-02T10:15:30Z",
             "items": [{{{items}}}],
             "shipping": {"street": "Kerkstraat 12", "city": "Gent", "postcode": "9000", "country": "BE"},
             "billing": {"street": "Kerkstraat 12", "city": "Gent", "postcode": "9000", "country": "BE"}}
            """;
        _body = new RequestBody("application/json", Encoding.UTF8.GetBytes(json));
        if (_body.Content.Length is < 1800 or > 2600)
        {
            throw new InvalidOperationException($"The body is {_body.Content.Length} bytes, not about 2 KB.");
        }

        if (_contract.Check(_post, _body) is { } problem || _contract.Check(_get, null) is { } other)
        {
            throw new InvalidOperationException("The benchmark requests must keep to the contract.");
        }
    }

    [Benchmark]
    public ContractViolation? Post2KbJson() => _contract.Check(_post, _body);

    [Benchmark]
    public ContractViolation? GetWithParameters() => _contract.Check(_get, null);

    private sealed class BenchmarkRequest : IWafRequest
    {
        public IPAddress ClientIp { get; init; } = IPAddress.Parse("198.51.100.20");
        public string Host { get; init; } = "shop.example.com";
        public string Path { get; init; } = "/";
        public string QueryString { get; init; } = string.Empty;
        public string Method { get; init; } = "GET";
        public string? RouteName { get; init; } = "shop";
        public string? ContentType { get; init; }

        public string? GetHeader(string name) =>
            string.Equals(name, "Content-Type", StringComparison.OrdinalIgnoreCase) ? ContentType : null;

        public IEnumerable<KeyValuePair<string, string>> Headers => ContentType is null ? [] : [new("Content-Type", ContentType)];
    }
}
