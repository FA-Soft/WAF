using System.Globalization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace FASoft.Waf.Web;

/// <summary>The Performance page's CSV exports: the shown series, and the requests by country, with the same period and filters.</summary>
public static class PerformanceEndpoints
{
    public const string ExportPath = "/performance/export.csv";

    public const string CountriesExportPath = "/performance/countries.csv";

    /// <summary>A built-in dashboard as JSON (same parameters as the page), polled by the page to update it.</summary>
    public const string DashboardPath = "/performance/dashboard.json";

    public static IEndpointRouteBuilder MapPerformanceEndpoints(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // Read-only GET: nothing changes, and the response cannot be read by other sites (same-origin policy).
        endpoints.MapGet(ExportPath, ExportAsync);
        endpoints.MapGet(CountriesExportPath, ExportCountriesAsync);
        endpoints.MapGet(DashboardPath, DashboardAsync);
        return endpoints;
    }

    /// <summary>
    /// All requests of the period by the country of their client: <c>country,good,blocked,failed,total</c>, most first;
    /// "unknown", "local" and "other" as such.
    /// </summary>
    private static async Task<IResult> ExportCountriesAsync(HttpContext context, IMetricsHistory history, TimeProvider time, CancellationToken cancellationToken)
    {
        if (history.Store is not { } store)
        {
            return Results.NotFound();
        }

        var query = PerformanceQuery.Parse(context.Request.Query);
        if (query.IsLive)
        {
            query = query with { Period = "1h" };
        }

        var report = await PerformanceReport.BuildAsync(store, history.Retention, query, time.GetUtcNow(), cancellationToken).ConfigureAwait(false);
        var csv = new System.Text.StringBuilder("country,good,blocked,failed,total\r\n");
        foreach (var row in report.CountryTraffic)
        {
            csv.Append(CultureInfo.InvariantCulture, $"{row.Country},{row.Good},{row.Bad},{row.Failed},{row.Total}\r\n");
        }

        var name = string.Create(CultureInfo.InvariantCulture, $"countries-{report.From.UtcDateTime:yyyyMMdd-HHmm}-{report.To.UtcDateTime:yyyyMMdd-HHmm}.csv");
        return Results.File(System.Text.Encoding.UTF8.GetBytes(csv.ToString()), "text/csv; charset=utf-8", name);
    }

    private static async Task<IResult> DashboardAsync(HttpContext context, IMetricsHistory history, TimeProvider time, CancellationToken cancellationToken)
    {
        var query = PerformanceQuery.Parse(context.Request.Query);
        if (history.Store is not { } store || !query.IsDashboard)
        {
            return Results.NotFound();
        }

        var dashboard = await Dashboards.BuildAsync(
            query.View, store, history.Retention, query, await Dashboards.ContextAsync(context.RequestServices, cancellationToken).ConfigureAwait(false),
            time.GetUtcNow(), cancellationToken).ConfigureAwait(false);
        context.Response.Headers.CacheControl = "no-store";
        return Results.Text(dashboard.ToJson(), "application/json; charset=utf-8");
    }

    private static async Task<IResult> ExportAsync(HttpContext context, IMetricsHistory history, TimeProvider time, CancellationToken cancellationToken)
    {
        if (history.Store is not { } store)
        {
            return Results.NotFound();
        }

        var query = PerformanceQuery.Parse(context.Request.Query);
        var now = time.GetUtcNow();
        var report = await PerformanceReport.BuildAsync(store, history.Retention, query, now, cancellationToken).ConfigureAwait(false);
        var name = string.Create(CultureInfo.InvariantCulture, $"traffic-{report.From.UtcDateTime:yyyyMMdd-HHmm}-{report.To.UtcDateTime:yyyyMMdd-HHmm}.csv");
        return Results.File(System.Text.Encoding.UTF8.GetBytes(report.ToCsv()), "text/csv; charset=utf-8", name);
    }
}
