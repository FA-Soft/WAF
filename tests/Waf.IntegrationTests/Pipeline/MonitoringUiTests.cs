using System.IO.Compression;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;
using FASoft.Waf.Web;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 83: the Grafana section of the Monitoring page, the dashboards zip and the link on the Performance page.</summary>
public sealed class MonitoringUiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Gateway : AdminGateway
    {
        public IMonitoring Monitoring => App.Services.GetRequiredService<IMonitoring>();
    }

    [Fact]
    public async Task The_grafana_address_gives_dashboard_links_here_and_on_the_performance_page()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();

        var page = await gateway.GetPageAsync("/monitoring");
        Assert.Contains("Download dashboards and alert rules (zip)", page, StringComparison.Ordinal);
        Assert.DoesNotContain("/d/waf-overview/", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Open the dashboards in Grafana", await gateway.GetPageAsync("/performance"), StringComparison.Ordinal);

        var form = AdminGateway.ScrapeForm(page, "monitoring");
        form["grafana"] = "https://grafana.example.com/";
        page = await gateway.PostAsync("/monitoring", "monitoring", form);

        Assert.Contains("href=\"https://grafana.example.com/d/waf-overview/waf-overview\"", page, StringComparison.Ordinal);
        Assert.Contains("href=\"https://grafana.example.com/d/waf-health/waf-health\"", page, StringComparison.Ordinal);
        Assert.Contains("https://grafana.example.com/d/waf-overview/waf-overview", await gateway.GetPageAsync("/performance"), StringComparison.Ordinal);

        form["grafana"] = "ftp://grafana.example.com";
        page = await gateway.PostAsync("/monitoring", "monitoring", form);
        Assert.Contains("Enter the Grafana address as an http:// or https:// address", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_zip_has_the_address_and_only_the_current_token()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        var token = await gateway.Monitoring.NewTokenAsync(new AuditActor("admin", "127.0.0.1", "test"), Ct);

        using (var plain = await gateway.PostPlainFormAsync(MonitoringKit.Path, "/monitoring", new() { ["kitTarget"] = "127.0.0.1:8900", ["kitToken"] = string.Empty }))
        {
            Assert.Equal(HttpStatusCode.OK, plain.StatusCode);
            Assert.Equal("application/zip", plain.Content.Headers.ContentType?.MediaType);
            using var zip = new ZipArchive(await plain.Content.ReadAsStreamAsync(Ct), ZipArchiveMode.Read);
            Assert.NotNull(zip.GetEntry("waf-monitoring/grafana/dashboards/waf-overview.json"));
            Assert.NotNull(zip.GetEntry("waf-monitoring/prometheus/alerts.yml"));
        }

        using (var remote = await gateway.PostPlainFormAsync(MonitoringKit.Path, "/monitoring", new() { ["kitTarget"] = "gw1.example.com:9464", ["kitToken"] = token }))
        {
            Assert.Equal(HttpStatusCode.OK, remote.StatusCode);
            using var zip = new ZipArchive(await remote.Content.ReadAsStreamAsync(Ct), ZipArchiveMode.Read);
            using var reader = new StreamReader(zip.GetEntry("waf-monitoring/.env")!.Open());
            var env = await reader.ReadToEndAsync(Ct);
            Assert.Contains($"WAF_SCRAPE_TOKEN={token}", env, StringComparison.Ordinal);
            Assert.Contains("WAF_TARGETS=gw1.example.com:9464", env, StringComparison.Ordinal);
        }

        // A wrong token or address: back to the page with the reason, no zip.
        using (var wrong = await gateway.PostPlainFormAsync(MonitoringKit.Path, "/monitoring", new() { ["kitTarget"] = "gw1.example.com:9464", ["kitToken"] = "not-the-token" }))
        {
            Assert.Equal("text/html", wrong.Content.Headers.ContentType?.MediaType);
            Assert.Contains("That is not the current token of the metrics port.", await wrong.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }

        using (var bad = await gateway.PostPlainFormAsync(MonitoringKit.Path, "/monitoring", new() { ["kitTarget"] = "gw1\n- evil", ["kitToken"] = string.Empty }))
        {
            Assert.Contains("Enter the address Prometheus reads as host:port", await bad.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }

        // Without the antiforgery token: refused.
        using (var forged = await gateway.PostPlainFormAsync(MonitoringKit.Path, "/monitoring", new() { ["kitTarget"] = "127.0.0.1:8900" }, withToken: false))
        {
            Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        }

        var audit = await gateway.AuditLog.ReadAfterAsync(0, 1000, Ct);
        Assert.Equal(2, audit.Count(e => e.Action == "monitoring.kit"));
    }
}
