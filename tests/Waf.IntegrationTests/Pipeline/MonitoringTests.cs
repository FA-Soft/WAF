using System.Net;
using System.Net.Http.Headers;
using FASoft.Waf.Data;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 75: the Prometheus endpoint on the admin listener and on its own port; never on the public ports.</summary>
public sealed class MonitoringTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Admin = new("admin", "127.0.0.1", "admin UI");

    private readonly Gateway _gateway = new();

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class Gateway : GatewayFixture
    {
        public BackendServer A { get; private set; } = null!;

        public HttpClient Http { get; } = new() { Timeout = TimeSpan.FromSeconds(10) };

        public IMonitoring Monitoring => App.Services.GetRequiredService<IMonitoring>();

        protected override async ValueTask BeforeStartAsync() => A = await BackendServer.StartAsync("A");

        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs().Add("website", [("http", A.Port)]).ToArray(),
            "--Gateway:Settings:TrustedProxies:0=127.0.0.1",
        ];

        protected override async ValueTask AfterStopAsync()
        {
            Http.Dispose();
            await A.DisposeAsync();
        }

        public async Task<HttpResponseMessage> PublicAsync(string path, string? from = null)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{HttpPort}{path}"));
            if (from is not null)
            {
                request.Headers.Add("X-Forwarded-For", from);
            }

            return await Http.SendAsync(request, Ct);
        }

        /// <summary>The metrics of the admin listener once they contain <paramref name="expected"/> (scrapes are cached briefly).</summary>
        public async Task<string> AdminMetricsAsync(string expected)
        {
            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (true)
            {
                var text = await Http.GetStringAsync(new Uri($"http://127.0.0.1:{AdminPort}/metrics"), Ct);
                if (text.Contains(expected, StringComparison.Ordinal))
                {
                    return text;
                }

                Assert.True(DateTime.UtcNow < deadline, $"The metrics never contained {expected}:\n{text[..Math.Min(text.Length, 2000)]}");
                await Task.Delay(250, Ct);
            }
        }
    }

    [Fact]
    public async Task The_admin_listener_serves_the_gateways_meters_without_addresses_or_paths()
    {
        using (await _gateway.PublicAsync("/secret-path-xyz?q=1", from: "81.82.83.84")) { }
        using (await _gateway.PublicAsync("/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", from: "81.82.83.84")) { }

        var text = await _gateway.AdminMetricsAsync("waf_blocks_total");

        Assert.Contains("waf_requests_total{", text, StringComparison.Ordinal);
        Assert.Contains("route=\"website\"", text, StringComparison.Ordinal);
        Assert.Contains("kind=\"attack_blocked\"", text, StringComparison.Ordinal);
        Assert.Contains("waf_backend_duration_seconds_bucket", text, StringComparison.Ordinal);
        Assert.Contains("waf_fail_closed", text, StringComparison.Ordinal);
        Assert.Contains("waf_configuration_version", text, StringComparison.Ordinal);
        Assert.Contains("http_server_request_duration_seconds", text, StringComparison.Ordinal); // ASP.NET Core's own meter

        Assert.DoesNotContain("81.82.83.84", text, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-path-xyz", text, StringComparison.Ordinal);
        Assert.DoesNotContain("user=\"", text, StringComparison.Ordinal);
        Assert.DoesNotContain("client=\"", text, StringComparison.Ordinal);
        Assert.DoesNotContain("client_address=\"", text, StringComparison.Ordinal);
        Assert.DoesNotContain("url_path", text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Every metric the Grafana dashboards and the alert rules in deploy/monitoring use is one the gateway exports (those
    /// that only appear with a certificate, an ACME failure, a pair or a detection-only match are listed here), and no
    /// query groups or filters by a client address or a path (step 83).
    /// </summary>
    [Fact]
    public async Task The_dashboards_and_alert_rules_use_metrics_the_gateway_exports()
    {
        using (await _gateway.PublicAsync("/")) { }
        using (await _gateway.PublicAsync("/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")) { }
        var text = await _gateway.AdminMetricsAsync("waf_blocks_by_country_total");
        var exported = new HashSet<string>(
            text.Split('\n').Where(l => l.StartsWith("# TYPE ", StringComparison.Ordinal)).Select(l => l.Split(' ')[2]), StringComparer.Ordinal)
        {
            "waf_certificate_expiry_days", "waf_acme_failures_total", "waf_ha_in_sync", "waf_detections_total",
        };

        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root.FullName, "WafGateway.sln")))
        {
            root = root.Parent!;
        }

        var monitoring = Path.Combine(root.FullName, "deploy", "monitoring");
        var files = Directory.GetFiles(Path.Combine(monitoring, "grafana", "dashboards"), "*.json").Append(Path.Combine(monitoring, "prometheus", "alerts.yml")).ToList();
        Assert.Equal(5, files.Count);
        foreach (var file in files)
        {
            var content = await File.ReadAllTextAsync(file, Ct);
            var used = System.Text.RegularExpressions.Regex.Matches(content, @"\b(waf|dotnet|kestrel|http_server)_[a-z_]+")
                .Select(m => m.Value.EndsWith("_bucket", StringComparison.Ordinal) ? m.Value[..^"_bucket".Length] : m.Value)
                .Where(name => name is not ("waf_gateway" or "waf_overview" or "waf_attacks" or "waf_backends" or "waf_health"))
                .Distinct();
            Assert.All(used, name => Assert.True(exported.Contains(name), $"{Path.GetFileName(file)} uses {name}, which the gateway does not export."));
            foreach (var label in new[] { "client=", "client_address", "client_ip", "url_path", "path=" })
            {
                Assert.DoesNotContain(label, content, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public async Task Refused_requests_are_counted_by_country_and_configuration_failures_from_zero()
    {
        using (await _gateway.PublicAsync("/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", from: "81.82.83.84")) { }
        var text = await _gateway.AdminMetricsAsync("waf_blocks_by_country_total");

        Assert.Contains("waf_configuration_failures_total", text, StringComparison.Ordinal);
        Assert.Contains("waf_memory_limit_bytes", text, StringComparison.Ordinal);
        Assert.Contains("waf_start_time_seconds", text, StringComparison.Ordinal);
        Assert.Contains($"version=\"{FASoft.Waf.Core.ProductInfo.Version}\"", text, StringComparison.Ordinal);
        Assert.Contains("country=\"", text, StringComparison.Ordinal);
        Assert.DoesNotContain("81.82.83.84", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Metrics_on_a_public_port_is_an_ordinary_path()
    {
        using var response = await _gateway.PublicAsync("/metrics");
        var body = await response.Content.ReadAsStringAsync(Ct);

        Assert.DoesNotContain("# TYPE", body, StringComparison.Ordinal);
        Assert.DoesNotContain("waf_requests", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_own_port_needs_the_token_and_an_allowed_address()
    {
        var port = GatewayFixture.FreePort();
        Assert.Empty(await _gateway.Monitoring.SaveAsync(new MonitoringInput(port, string.Empty, false, string.Empty, "http", null, 60), Admin, Ct));
        Assert.True(_gateway.Monitoring.Status.PortListening);
        var address = new Uri($"http://127.0.0.1:{port}/metrics");

        using (var noToken = await _gateway.Http.GetAsync(address, Ct))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, noToken.StatusCode); // no token made yet: nobody gets in
        }

        var token = await _gateway.Monitoring.NewTokenAsync(Admin, Ct);
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(address, "wrong-token"));
        Assert.Equal(HttpStatusCode.OK, await GetAsync(address, token));
        Assert.Equal(HttpStatusCode.NotFound, await GetAsync(new Uri($"http://127.0.0.1:{port}/other"), token));

        // Not on the allowlist: refused even with the token.
        Assert.Empty(await _gateway.Monitoring.SaveAsync(new MonitoringInput(port, "10.0.0.0/8", false, string.Empty, "http", null, 60), Admin, Ct));
        Assert.Equal(HttpStatusCode.Unauthorized, await GetAsync(address, token));

        // The token is stored as a hash only.
        var stored = await _gateway.Monitoring.GetAsync(Ct);
        Assert.Equal(MonitoringSettingsStore.HashToken(token), stored.TokenHash);
        Assert.DoesNotContain(token, stored.TokenHash, StringComparison.Ordinal);

        // Switched off: the port closes.
        Assert.Empty(await _gateway.Monitoring.SaveAsync(new MonitoringInput(0, string.Empty, false, string.Empty, "http", null, 60), Admin, Ct));
        Assert.False(_gateway.Monitoring.Status.PortListening);
        await Assert.ThrowsAsync<HttpRequestException>(() => _gateway.Http.GetAsync(address, Ct));
    }

    [Fact]
    public async Task Settings_are_checked()
    {
        var problems = await _gateway.Monitoring.SaveAsync(
            new MonitoringInput(_gateway.HttpPort, "not-an-address", false, "ftp://otlp", "smtp", "no-equals-sign", 1), Admin, Ct);

        Assert.Equal(6, problems.Count);
    }

    private async Task<HttpStatusCode> GetAsync(Uri address, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await _gateway.Http.SendAsync(request, Ct);
        return response.StatusCode;
    }
}
