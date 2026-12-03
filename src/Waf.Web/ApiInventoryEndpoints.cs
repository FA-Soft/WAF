using System.Text;
using FASoft.Waf.Engine.Discovery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace FASoft.Waf.Web;

/// <summary>The download of a route's draft OpenAPI document, made from its API inventory (step 82).</summary>
public static class ApiInventoryEndpoints
{
    public const string OpenApiPath = "/api-inventory/openapi";

    public static IEndpointRouteBuilder MapApiInventory(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // A [FromForm] parameter makes the endpoint require a valid antiforgery token.
        endpoints.MapPost(OpenApiPath, OpenApi);
        return endpoints;
    }

    private static IResult OpenApi([FromForm(Name = "route")] string? route, IApiInventory inventory, TimeProvider time)
    {
        if (string.IsNullOrWhiteSpace(route) || inventory.Endpoints(route) is not { Count: > 0 } endpoints)
        {
            return Results.NotFound("Nothing was learned for that route.");
        }

        var now = time.GetUtcNow();
        var document = OpenApiDraft.Generate(route, endpoints, now);
        var safe = new string([.. route.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '-')]);
        return Results.File(Encoding.UTF8.GetBytes(document), "application/json", $"openapi-{safe}-{now:yyyyMMdd}.json");
    }
}
