using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using FASoft.Waf.Core;
using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>
/// The monitoring kit of the Monitoring page (step 83): the Grafana dashboards, the Prometheus alert rules and the
/// Docker Compose stack of <c>deploy/monitoring</c> (embedded in this assembly), as a zip with the gateway's metrics
/// address and, when given, its scrape token filled in.
/// </summary>
public static partial class MonitoringKit
{
    public const string Path = "/export/monitoring";

    /// <summary>The folder in the zip.</summary>
    public const string Folder = "waf-monitoring";

    private const string ResourcePrefix = "monitoring/";

    /// <summary>The kit's files (path in deploy/monitoring → content), read once.</summary>
    private static readonly Lazy<IReadOnlyDictionary<string, byte[]>> Files = new(ReadFiles);

    /// <summary>The dashboards in the kit: uid and title, for the links of the Monitoring page.</summary>
    public static IReadOnlyList<(string Uid, string Title)> Dashboards { get; } =
    [
        ("waf-overview", "WAF Gateway: overview"),
        ("waf-attacks", "WAF Gateway: attacks"),
        ("waf-backends", "WAF Gateway: backends"),
        ("waf-health", "WAF Gateway: gateway health"),
    ];

    /// <summary>The paths of the kit's files, as in deploy/monitoring (for tests).</summary>
    public static IReadOnlyCollection<string> FileNames => [.. Files.Value.Keys];

    public static IEndpointRouteBuilder MapMonitoringKit(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // [FromForm] makes the endpoint require a valid antiforgery token (the zip can hold the scrape token).
        endpoints.MapPost(Path, DownloadAsync);
        return endpoints;
    }

    /// <summary>A host name or address and a port, e.g. <c>gw1.example.com:9464</c> or <c>[2001:db8::1]:9464</c>.</summary>
    public static bool IsTarget(string? target) => target is { Length: > 0 and <= 300 } && TargetPattern().IsMatch(target);

    /// <summary>The Grafana address of a dashboard, e.g. <c>https://grafana.example.com/d/waf-overview/waf-overview</c>.</summary>
    public static string DashboardUrl(string grafanaUrl, string uid) =>
        string.Create(CultureInfo.InvariantCulture, $"{grafanaUrl.TrimEnd('/')}/d/{uid}/{uid}");

    /// <summary>The zip: every file of the kit, a <c>.env</c> for compose.yaml, and a scrape configuration for an existing Prometheus.</summary>
    public static byte[] Build(string target, string? token)
    {
        if (!IsTarget(target))
        {
            throw new ArgumentException("The target must be host:port.", nameof(target));
        }

        var remote = !string.IsNullOrEmpty(token);
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in Files.Value.OrderBy(f => f.Key, StringComparer.Ordinal))
            {
                Add(zip, name, content, executable: name.EndsWith(".sh", StringComparison.Ordinal));
            }

            Add(zip, ".env", Encoding.UTF8.GetBytes(EnvFile(target, token)));
            Add(zip, "prometheus/waf-gateway-scrape.yml", Encoding.UTF8.GetBytes(ScrapeConfig(target, token)));
            Add(zip, "README.txt", Encoding.UTF8.GetBytes(Readme(target, remote)));
        }

        return buffer.ToArray();
    }

    /// <summary>A Prometheus <c>scrape_configs</c> block for this gateway (the token inline: keep the file private).</summary>
    public static string ScrapeConfig(string target, string? token)
    {
        var builder = new StringBuilder();
        builder.Append("# WAF Gateway: add this to scrape_configs in your prometheus.yml, and alerts.yml to rule_files.\n");
        builder.Append("scrape_configs:\n");
        if (string.IsNullOrEmpty(token))
        {
            builder.Append("  - job_name: waf-gateway\n");
        }
        else
        {
            builder.Append("  - job_name: waf-gateway-remote\n    authorization:\n      credentials: ").Append(token).Append('\n');
        }

        builder.Append("    static_configs:\n      - targets: ['").Append(target).Append("']\n");
        return builder.ToString();
    }

    private static string EnvFile(string target, string? token) =>
        "# For compose.yaml (docs/monitoring.md). Set the Grafana password, then: docker compose up -d\n"
        + "GRAFANA_ADMIN_PASSWORD=\n"
        + $"WAF_TARGETS={target}\n"
        + $"WAF_SCRAPE_TOKEN={token}\n"
        + "# GRAFANA_ADDR=0.0.0.0\n"
        + "# ALERTMANAGER=127.0.0.1:9093\n";

    private static string Readme(string target, bool remote) =>
        $"""
        {ProductInfo.Name} {ProductInfo.Version}: Grafana dashboards and Prometheus alert rules
        Gateway metrics: {target}{(remote ? " (metrics port, with the token in .env and prometheus/waf-gateway-scrape.yml)" : " (admin port, on the gateway's own machine)")}

        The token is in .env and prometheus/waf-gateway-scrape.yml: keep these files private.

        1. With Docker (Linux): set GRAFANA_ADMIN_PASSWORD in .env, then
               docker compose up -d
           Grafana: http://127.0.0.1:3000 (user admin), folder "WAF Gateway".

        2. Without Docker (Ubuntu, Debian, Raspberry Pi):
               sudo ./install-monitoring.sh --grafana-password '<password>' --target {target}{(remote ? " --token \"$(grep ^WAF_SCRAPE_TOKEN= .env | cut -d= -f2-)\"" : string.Empty)}

        3. An existing Prometheus and Grafana (or Grafana Cloud): add prometheus/waf-gateway-scrape.yml to scrape_configs
           and prometheus/alerts.yml to rule_files; in Grafana, Dashboards > New > Import each file of grafana/dashboards.

        Everything is explained in docs/monitoring.md of the gateway (https://github.com/FA-Soft/WAF/blob/main/docs/monitoring.md).
        """.Replace("\r\n", "\n", StringComparison.Ordinal);

    private static void Add(ZipArchive zip, string name, byte[] content, bool executable = false)
    {
        var entry = zip.CreateEntry($"{Folder}/{name}", CompressionLevel.Optimal);
        entry.ExternalAttributes = (executable ? 0x81ED : 0x81A4) << 16; // regular file, 0755 or 0644 (unzip on Linux keeps it)
        using var stream = entry.Open();
        stream.Write(content);
    }

    private static Dictionary<string, byte[]> ReadFiles()
    {
        var assembly = typeof(MonitoringKit).Assembly;
        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var resource in assembly.GetManifestResourceNames().Where(n => n.StartsWith(ResourcePrefix, StringComparison.Ordinal)))
        {
            using var stream = assembly.GetManifestResourceStream(resource)!;
            using var copy = new MemoryStream();
            stream.CopyTo(copy);
            files[resource[ResourcePrefix.Length..].Replace('\\', '/')] = copy.ToArray();
        }

        return files;
    }

    private static async Task<IResult> DownloadAsync(
        [FromForm(Name = "kitTarget")] string? target,
        [FromForm(Name = "kitToken")] string? token,
        IMonitoring monitoring,
        AuditLogStore audit,
        HttpContext context,
        CancellationToken cancellationToken)
    {
        target = target?.Trim() ?? string.Empty;
        token = token?.Trim();
        if (!IsTarget(target))
        {
            return Results.LocalRedirect("~/monitoring?kit=target");
        }

        if (!string.IsNullOrEmpty(token) && !await monitoring.IsTokenAsync(token, cancellationToken).ConfigureAwait(false))
        {
            return Results.LocalRedirect("~/monitoring?kit=token");
        }

        await audit.RecordAsync(
            AuditCategory.Security,
            "monitoring.kit",
            AdminActor.From(context),
            $"Grafana dashboards and alert rules downloaded for {target}{(string.IsNullOrEmpty(token) ? string.Empty : ", with the scrape token")}.",
            null,
            cancellationToken).ConfigureAwait(false);
        return Results.File(Build(target, token), "application/zip", "waf-monitoring.zip");
    }

    [GeneratedRegex(@"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.\-_]*[A-Za-z0-9])?):[0-9]{1,5}$", RegexOptions.CultureInvariant)]
    private static partial Regex TargetPattern();
}
