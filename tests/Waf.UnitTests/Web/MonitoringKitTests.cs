using System.IO.Compression;
using System.Text;
using System.Text.Json;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Web;

/// <summary>Step 83: the zip of the Monitoring page with the Grafana dashboards, the alert rules and the compose stack.</summary>
public sealed class MonitoringKitTests
{
    [Fact]
    public void The_kit_holds_the_dashboards_rules_and_stack_of_deploy_monitoring()
    {
        var names = MonitoringKit.FileNames;

        Assert.Contains("compose.yaml", names);
        Assert.Contains("install-monitoring.sh", names);
        Assert.Contains("prometheus/alerts.yml", names);
        Assert.Contains("prometheus/alerts.test.yml", names);
        Assert.Contains("prometheus/start.sh", names);
        Assert.Contains("alertmanager/alertmanager.yml", names);
        Assert.Contains("grafana/provisioning/datasources/prometheus.yml", names);
        Assert.Contains("grafana/provisioning/dashboards/waf-gateway.yml", names);
        foreach (var (uid, _) in MonitoringKit.Dashboards)
        {
            Assert.Contains($"grafana/dashboards/{uid}.json", names);
        }

        Assert.DoesNotContain(names, n => n.EndsWith(".py", StringComparison.Ordinal) || n.StartsWith(".env", StringComparison.Ordinal));
    }

    [Fact]
    public void The_zip_has_the_target_and_token_filled_in_and_scripts_executable()
    {
        using var zip = new ZipArchive(new MemoryStream(MonitoringKit.Build("gw1.example.com:9464", "the-token")), ZipArchiveMode.Read);

        var env = Read(zip, ".env");
        Assert.Contains("WAF_TARGETS=gw1.example.com:9464\n", env, StringComparison.Ordinal);
        Assert.Contains("WAF_SCRAPE_TOKEN=the-token\n", env, StringComparison.Ordinal);
        Assert.Contains("GRAFANA_ADMIN_PASSWORD=\n", env, StringComparison.Ordinal);

        var scrape = Read(zip, "prometheus/waf-gateway-scrape.yml");
        Assert.Contains("job_name: waf-gateway-remote", scrape, StringComparison.Ordinal);
        Assert.Contains("credentials: the-token", scrape, StringComparison.Ordinal);
        Assert.Contains("targets: ['gw1.example.com:9464']", scrape, StringComparison.Ordinal);

        Assert.Contains("--target gw1.example.com:9464 --token", Read(zip, "README.txt"), StringComparison.Ordinal);

        var installer = zip.GetEntry($"{MonitoringKit.Folder}/install-monitoring.sh")!;
        Assert.Equal(0x1ED, (installer.ExternalAttributes >> 16) & 0x1FF); // 0755
        Assert.DoesNotContain('\r', Read(zip, "install-monitoring.sh"));
        Assert.DoesNotContain('\r', Read(zip, "prometheus/start.sh"));

        foreach (var (uid, _) in MonitoringKit.Dashboards)
        {
            using var dashboard = JsonDocument.Parse(Read(zip, $"grafana/dashboards/{uid}.json"));
            Assert.Equal(uid, dashboard.RootElement.GetProperty("uid").GetString());
        }
    }

    [Fact]
    public void Without_a_token_the_zip_reads_the_admin_port_on_the_same_machine()
    {
        using var zip = new ZipArchive(new MemoryStream(MonitoringKit.Build("127.0.0.1:8900", null)), ZipArchiveMode.Read);

        var scrape = Read(zip, "prometheus/waf-gateway-scrape.yml");
        Assert.Contains("job_name: waf-gateway\n", scrape, StringComparison.Ordinal);
        Assert.DoesNotContain("authorization", scrape, StringComparison.Ordinal);
        Assert.Contains("WAF_SCRAPE_TOKEN=\n", Read(zip, ".env"), StringComparison.Ordinal);
        Assert.DoesNotContain("--token", Read(zip, "README.txt"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("gw1.example.com:9464", true)]
    [InlineData("127.0.0.1:8900", true)]
    [InlineData("[2001:db8::1]:9464", true)]
    [InlineData("gw1", false)]
    [InlineData("gw1:port", false)]
    [InlineData("gw1:9464\n- evil: yes", false)]
    [InlineData("gw1:9464' ]", false)]
    [InlineData("", false)]
    public void Only_a_host_and_port_is_a_target(string target, bool valid)
    {
        Assert.Equal(valid, MonitoringKit.IsTarget(target));
        if (!valid)
        {
            Assert.Throws<ArgumentException>(() => MonitoringKit.Build(target, null));
        }
    }

    [Fact]
    public void Dashboard_links_use_the_grafana_address()
    {
        Assert.Equal("https://grafana.example.com/d/waf-overview/waf-overview", MonitoringKit.DashboardUrl("https://grafana.example.com/", "waf-overview"));
    }

    private static string Read(ZipArchive zip, string name)
    {
        var entry = zip.GetEntry($"{MonitoringKit.Folder}/{name}") ?? throw new Xunit.Sdk.XunitException($"{name} is not in the zip");
        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
