using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using FASoft.Waf.Ai;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Pipeline;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;

namespace FASoft.Waf.IntegrationTests.Docs;

/// <summary>
/// Makes the screenshots of <c>docs/images</c> (1280×720) with the example configuration, realistic traffic from several
/// countries (a stand-in for ip2location.io), a fake AI provider and an uploaded certificate. Not a test: it only runs
/// when <c>WAF_DOC_SCREENSHOTS=1</c>, and then overwrites the images.
/// <code>
/// WAF_DOC_SCREENSHOTS=1 dotnet test --project tests/Waf.IntegrationTests -c Release -- --filter-class "*DocumentationScreenshots"
/// </code>
/// </summary>
public sealed partial class DocumentationScreenshots
{
    private const string SqlInjectionPath = "/search?q=1%27%20OR%20%271%27=%271";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The documentation gateway: example configuration, trusted proxy 127.0.0.1, fake location and AI services.</summary>
    private sealed class DocsGateway : AdminGateway
    {
        public FakeIp2Location Locations { get; private set; } = null!;

        public FakeAnthropic Anthropic { get; private set; } = null!;

        protected override async ValueTask BeforeStartAsync()
        {
            await base.BeforeStartAsync();
            Locations = await FakeIp2Location.StartAsync();
            Anthropic = await FakeAnthropic.StartAsync();
        }

        protected override IEnumerable<string> ExtraArgs =>
        [
            "--environment=Development",
            "--Gateway:Settings:TrustedProxies:0=127.0.0.1",
            $"--Gateway:Locations:BaseUrl=http://127.0.0.1:{Locations.Port}/",
            "--Gateway:Locations:LookupsPerSecond=100",
            "--Gateway:HighAvailability:NodeName=gw1", // not the name of the machine that makes the pictures
            $"--{AiProviderFactory.AnthropicBaseUrlSetting}={Anthropic.BaseUrl}",
        ];

        /// <summary>E-mail is "set up" for the pictures: the invitation page is only shown with it. Nothing is sent.</summary>
        private sealed class NoMailSender : IMailSender
        {
            public bool IsConfigured => true;

            public Task SendAsync(MailMessage message, CancellationToken cancellationToken) => Task.CompletedTask;
        }

        protected override void ConfigureServices(IServiceCollection services) =>
            services.AddSingleton<IMailSender, NoMailSender>();

        protected override async ValueTask AfterStopAsync()
        {
            await base.AfterStopAsync();
            if (Locations is not null)
            {
                await Locations.DisposeAsync();
            }

            if (Anthropic is not null)
            {
                await Anthropic.DisposeAsync();
            }
        }
    }

    /// <summary>A gateway nobody signed in to yet, whose only route has no backend: the setup page and the error page.</summary>
    private sealed class FreshGateway : GatewayFixture
    {
        protected override IEnumerable<string> ExtraArgs =>
            ["--environment=Development", .. new RouteArgs().Add("shop", [("http", ClosedPort())]).ToArray()];
    }

    private static int ClosedPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "WafGateway.sln")))
        {
            directory = directory.Parent;
        }

        return directory.FullName;
    }

    private static string Images => Path.Combine(RepositoryRoot(), "docs", "images");

    [Fact]
    public async Task Make_the_documentation_screenshots()
    {
        if (Environment.GetEnvironmentVariable("WAF_DOC_SCREENSHOTS") != "1")
        {
            Assert.Skip("Makes the screenshots of docs/images: run with WAF_DOC_SCREENSHOTS=1.");
        }

        var playwright = await Microsoft.Playwright.Playwright.CreateAsync();
        var browser = await LayoutTests.LaunchAsync(playwright);
        Assert.NotNull(browser);
        using var _ = playwright;
        await using var __ = browser;

        await FreshGatewayShotsAsync(browser!);

        await using var gateway = new DocsGateway();
        await gateway.InitializeAsync();
        var shots = new Shots(browser!, gateway);
        await SetUpAsync(gateway);
        await shots.FailedSignInsAsync(); // for the login history
        await SeedHistoryAsync(gateway);
        await SendTrafficAsync(gateway);
        await shots.AllAsync();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The setup page and the error page, on a gateway of their own
    // ---------------------------------------------------------------------------------------------------------------

    private static async Task FreshGatewayShotsAsync(IBrowser browser)
    {
        await using var fresh = new FreshGateway();
        await fresh.InitializeAsync();

        async Task ShotAsync(string url, string file, string locale = "en-US", ColorScheme scheme = ColorScheme.Light)
        {
            await using var context = await browser.NewContextAsync(new() { ViewportSize = new() { Width = 1280, Height = 720 }, Locale = locale, ColorScheme = scheme });
            var page = await context.NewPageAsync();
            await page.GotoAsync(url, new() { WaitUntil = WaitUntilState.NetworkIdle });
            await page.WaitForTimeoutAsync(300);
            await page.ScreenshotAsync(new() { Path = Path.Combine(Images, file) });
        }

        var shop = $"http://127.0.0.1:{fresh.HttpPort}/";
        await ShotAsync(shop, "error-page.png");
        await ShotAsync(shop, "error-page-dark.png", scheme: ColorScheme.Dark);
        await ShotAsync(shop, "error-page-nl.png", "nl-NL");
        await ShotAsync($"http://127.0.0.1:{fresh.AdminPort}/account/setup", "admin-setup.png");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Configuration, certificate, AI key and client locations
    // ---------------------------------------------------------------------------------------------------------------

    private static async Task SetUpAsync(DocsGateway gateway)
    {
        var services = gateway.App.Services;
        var configurations = services.GetRequiredService<IGatewayConfigurationService>();
        var admin = AuditActor.System(GatewayFixture.AdminUserName);

        // An uploaded certificate for the website's host names.
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=www.example.com", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("www.example.com");
        names.AddDnsName("example.com");
        request.CertificateExtensions.Add(names.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(335));
        var upload = await services.GetRequiredService<ICertificateManager>().UploadAsync(certificate.Export(X509ContentType.Pfx, "docs"), "docs", null, admin, Ct);
        Assert.Empty(upload.Errors);
        var thumbprint = upload.Certificate!.Thumbprint;

        // The example configuration: the website on backend A; the API's primaries do not answer, its failover is B.
        var json = await File.ReadAllTextAsync(Path.Combine(RepositoryRoot(), "schemas", "gateway-config.example.json"), Ct);
        json = json.Replace("\"Port\": 8080", $"\"Port\": {gateway.A.Port}", StringComparison.Ordinal)
            .Replace("{ \"Scheme\": \"https\", \"Address\": \"10.0.0.5\", \"Port\": 8443 }", $"{{ \"Scheme\": \"http\", \"Address\": \"127.0.0.1\", \"Port\": {ClosedPort()} }}", StringComparison.Ordinal)
            .Replace("{ \"Scheme\": \"https\", \"Address\": \"10.0.0.6\", \"Port\": 8443 }", $"{{ \"Scheme\": \"http\", \"Address\": \"127.0.0.1\", \"Port\": {ClosedPort()} }}", StringComparison.Ordinal)
            .Replace("{ \"Scheme\": \"https\", \"Address\": \"10.0.1.5\", \"Port\": 8443, \"Failover\": 1 }", $"{{ \"Scheme\": \"http\", \"Address\": \"127.0.0.1\", \"Port\": {gateway.B.Port}, \"Failover\": 1 }}", StringComparison.Ordinal);
        var configuration = GatewayConfigurationJson.Parse(json).Configuration!;
        // The test sends its requests through 127.0.0.1 with X-Forwarded-For: trusted, so they come from the clients' addresses.
        configuration.Settings.TrustedProxies.Add("127.0.0.1");
        foreach (var binding in configuration.Certificates.Where(c => c.HostName is "www.example.com" or "example.com"))
        {
            binding.Source = CertificateSource.Uploaded;
            binding.Thumbprint = thumbprint;
        }

        Assert.True((await configurations.ActivateAsync(configuration, admin, "Example configuration", Ct)).Succeeded);

        // A few more versions, as made through the admin UI.
        configuration = (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration;
        configuration.Rules.Add(new WafRule
        {
            Name = "block-ips",
            Description = "Block these IP addresses and ranges.",
            Priority = 5,
            Conditions = { new RuleCondition { Field = ConditionField.ClientIp, Operator = ConditionOperator.InCidr, Values = { "198.51.100.0/24", "2001:db8:bad::/48" } } },
        });
        Assert.True((await configurations.ActivateAsync(configuration, admin, "IP block list", Ct)).Succeeded);

        configuration = (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration;
        configuration.Rules.Add(new WafRule
        {
            Name = "block-country-cn",
            Description = "Block requests from China (CN). From the request log.",
            Priority = 15,
            Conditions = { new RuleCondition { Field = ConditionField.Country, Operator = ConditionOperator.Equals, Values = { "CN" } } },
        });
        configuration.Rules.Add(new WafRule
        {
            Name = "block-proxies",
            Description = "Refuse known proxies, VPNs and anonymizers.",
            Priority = 20,
            Conditions = { new RuleCondition { Field = ConditionField.IsProxy, Operator = ConditionOperator.Equals, Values = { "true" } } },
        });
        Assert.True((await configurations.ActivateAsync(configuration, admin, "Rules on the location", Ct)).Succeeded);

        // Client locations and the AI assistant.
        await gateway.PostAsync("/locations", "client-locations", new() { ["Model.Enabled"] = "true", ["Model.DailyBudget"] = "1000", ["Model.ApiKey"] = string.Empty });
        Assert.Empty(await services.GetRequiredService<AiAssistant>().SaveKeyAsync("sk-ant-api03-documentation-key-DOCS", admin, Ct));
        gateway.Anthropic.Answer = FakeAnthropic.Proposal(
            "Adds a rate limit of 120 requests per minute per client on the API, counted per client IP.",
            """{"RateLimits":[{"Name":"api-per-client","Description":"At most 120 API requests per minute per client.","PermitLimit":120,"WindowSeconds":60,"Key":"ClientIp","Routes":["api"]}]}""");
        await gateway.PostAsync("/ai", "ai-ask", new() { ["Ask.Prompt"] = "Limit every client to 120 requests per minute on the API." });
    }

    // ---------------------------------------------------------------------------------------------------------------
    // A day of history: written into the request log and the traffic counts as if the requests had come in
    // ---------------------------------------------------------------------------------------------------------------

    /// <summary>Where the traffic comes from: country, share, the first part of its addresses, how many addresses.</summary>
    private static readonly (string? Country, int Weight, string Prefix, int Addresses)[] Origins =
    [
        ("US", 26, "23.94", 40), ("DE", 12, "46.114", 25), ("NL", 10, "77.161", 22), ("BE", 10, "81.82", 20),
        ("FR", 8, "90.84", 18), ("GB", 7, "86.142", 16), ("IN", 5, "49.36", 14), ("BR", 4, "177.71", 10),
        ("JP", 3, "126.72", 8), ("CA", 3, "99.230", 8), ("PL", 2, "83.27", 6), ("SE", 2, "78.69", 6),
        ("CN", 4, "116.204", 18), ("RU", 3, "95.165", 14), (null, 3, "64.43", 10), ("local", 2, "192.168.0", 8),
    ];

    /// <summary>The attackers: a few addresses send most of the attacks.</summary>
    private static readonly (string Ip, string? Country, int Weight)[] Attackers =
    [
        ("116.204.2.20", "CN", 9), ("116.204.0.48", "CN", 6), ("95.165.1.12", "RU", 6), ("23.94.2.10", "US", 5),
        ("177.71.3.5", "BR", 3), ("64.43.0.77", null, 3), ("95.165.3.40", "RU", 2), ("49.36.1.9", "IN", 2),
    ];

    private static readonly string[] WebsitePages =
        ["/", "/", "/", "/products", "/products/42", "/products/17", "/about", "/contact", "/blog", "/blog/new-release", "/css/site.css", "/js/site.js", "/img/logo.svg"];

    private static readonly string[] ApiPaths = ["/v1/orders", "/v1/orders/1038", "/v1/customers", "/v1/stock"];

#pragma warning disable CA5394 // Sample data, not security: a fixed seed so the screenshots look the same every time.
    private static async Task SeedHistoryAsync(DocsGateway gateway)
    {
        var random = new Random(20261129);
        var now = DateTimeOffset.UtcNow;
        var entries = new List<RequestLogEntry>();
        var website = $"http://127.0.0.1:{gateway.A.Port}/";
        var api = $"http://127.0.0.1:{gateway.B.Port}/";

        string Address((string? Country, int Weight, string Prefix, int Addresses) origin)
        {
            var n = random.Next(origin.Addresses);
            return origin.Prefix.Count(c => c == '.') == 1
                ? $"{origin.Prefix}.{n % 4}.{(n * 37 % 250) + 2}"
                : $"{origin.Prefix}.{n + 10}";
        }

        (string? Country, int Weight, string Prefix, int Addresses) Origin(params string?[] only)
        {
            var pool = only.Length == 0 ? Origins : Origins.Where(o => only.Contains(o.Country)).ToArray();
            var pick = random.Next(pool.Sum(o => o.Weight));
            foreach (var origin in pool)
            {
                if ((pick -= origin.Weight) < 0)
                {
                    return origin;
                }
            }

            return pool[0];
        }

        (string Ip, string? Country) Attacker()
        {
            var pick = random.Next(Attackers.Sum(a => a.Weight));
            foreach (var attacker in Attackers)
            {
                if ((pick -= attacker.Weight) < 0)
                {
                    return (attacker.Ip, attacker.Country);
                }
            }

            return (Attackers[0].Ip, Attackers[0].Country);
        }

        RequestLogEntry Attack(DateTimeOffset at, string host, string path, string? route, RequestAction action, WafEventKind? wafEvent, string? detail, int status)
        {
            var (ip, country) = Attacker();
            return new(at, ip, "GET", host, path, route, action, wafEvent, null, detail, null, status, 0.4, null, country);
        }

        RequestLogEntry Entry(DateTimeOffset at, (string? Country, int Weight, string Prefix, int Addresses) origin, string method, string host, string path, string? route,
            RequestAction action, WafEventKind? wafEvent, string? rule, string? detail, string? destination, int status, double latency, double? backend) =>
            new(at, Address(origin), method, host, path, route, action, wafEvent, rule, detail, destination, status, latency, backend,
                origin.Country is null or "local" ? null : origin.Country);

        void Request(DateTimeOffset at, bool attackWave)
        {
            var roll = random.NextDouble();
            var origin = Origin();
            var latency = Math.Round(8 + (Math.Exp(random.NextDouble() * 4.5) * 2), 1);

            if (attackWave && roll < 0.45)
            {
                var (path, detail) = random.Next(4) switch
                {
                    0 => ("/search", "SqlInjection in QueryString: ' OR '1'='1"),
                    1 => ("/download", "PathTraversal in QueryString: ../../../../etc/passwd"),
                    2 => ("/", "BadUserAgent in Header 'User-Agent': sqlmap/1.8.2"),
                    _ => ("/comment", "CrossSiteScripting in QueryString: <script>"),
                };
                entries.Add(Attack(at, "www.example.com", path, "website", RequestAction.Blocked, WafEventKind.AttackBlocked, detail, 403));
                return;
            }

            if (roll < 0.70)
            {
                var status = random.NextDouble() < 0.06 ? 304 : random.NextDouble() < 0.03 ? 404 : 200;
                entries.Add(Entry(at, origin, "GET", random.Next(3) == 0 ? "example.com" : "www.example.com", WebsitePages[random.Next(WebsitePages.Length)], "website",
                    RequestAction.Forwarded, null, null, null, website, status, latency, latency - 0.6));
            }
            else if (roll < 0.80)
            {
                if (random.NextDouble() < 0.12)
                {
                    entries.Add(Entry(at, origin, "GET", "api.example.com", ApiPaths[random.Next(ApiPaths.Length)], "api", RequestAction.BackendUnavailable, null, null, null, null, 502, 2.1, null));
                }
                else
                {
                    entries.Add(Entry(at, origin, random.Next(4) == 0 ? "POST" : "GET", "api.example.com", ApiPaths[random.Next(ApiPaths.Length)], "api",
                        RequestAction.Forwarded, null, null, null, api, 200, latency * 1.8, (latency * 1.8) - 0.7));
                }
            }
            else if (roll < 0.84)
            {
                entries.Add(Entry(at, Origin("CN"), "GET", "www.example.com", WebsitePages[random.Next(WebsitePages.Length)], "website", RequestAction.Blocked, WafEventKind.RuleBlocked, "block-country-cn", "Rule 'block-country-cn' matched.", null, 403, 0.3, null));
            }
            else if (roll < 0.87)
            {
                entries.Add(Entry(at, Origin("RU", "NL", "DE"), "GET", "www.example.com", "/", "website", RequestAction.Blocked, WafEventKind.RuleBlocked, "block-proxies", "Rule 'block-proxies' matched.", null, 403, 0.3, null));
            }
            else if (roll < 0.90)
            {
                entries.Add(Entry(at, origin, "GET", "www.example.com", "/admin/users", "website", RequestAction.Blocked, WafEventKind.RuleBlocked, "office-only-admin", "Rule 'office-only-admin' matched.", null, 403, 0.3, null));
            }
            else if (roll < 0.92)
            {
                entries.Add(Entry(at, origin, "GET", "api.example.com", ApiPaths[random.Next(ApiPaths.Length)], "api", RequestAction.Blocked, WafEventKind.RuleBlocked, "require-api-key", "Rule 'require-api-key' matched.", null, 403, 0.3, null));
            }
            else if (roll < 0.94)
            {
                var (path, detail) = random.Next(2) == 0
                    ? ("/search", "SqlInjection in QueryString: ' OR '1'='1")
                    : ("/download", "PathTraversal in QueryString: ../../etc/passwd");
                entries.Add(Attack(at, "www.example.com", path, "website", RequestAction.Blocked, WafEventKind.AttackBlocked, detail, 403));
            }
            else if (roll < 0.96)
            {
                entries.Add(Attack(at, random.Next(2) == 0 ? "probe.example.net" : "203.0.113.80", random.Next(2) == 0 ? "/.env" : "/wp-login.php", null, RequestAction.NoRoute, null, null, 404));
            }
            else if (roll < 0.97)
            {
                entries.Add(Entry(at, origin, "POST", "www.example.com", "/login", "website", RequestAction.RateLimited, WafEventKind.RateLimited, "login-brute-force", "Rate limit 'login-brute-force' exceeded.", null, 429, 0.2, null));
            }
            else
            {
                entries.Add(Entry(at, origin, "GET", "www.example.com", "/", "website", RequestAction.Forwarded, WafEventKind.RuleDetected, "watch-old-clients", "Rule 'watch-old-clients' matched.", website, 200, latency, latency - 0.6));
            }
        }

        // The last 24 hours: busier by day (UTC) than at night.
        for (var hour = 24; hour >= 1; hour--)
        {
            var start = now.AddHours(-hour);
            var daytime = Math.Max(0, Math.Sin(((start.Hour - 6) / 24.0) * 2 * Math.PI));
            var count = (int)(1500 + (3000 * daytime));
            for (var i = 0; i < count; i++)
            {
                Request(start.AddSeconds(random.Next(3600)), attackWave: false);
            }
        }

        // The last hour, per minute, with an attack wave 18 to 24 minutes ago.
        for (var minute = 60; minute >= 1; minute--)
        {
            var start = now.AddMinutes(-minute);
            var wave = minute is >= 18 and <= 24;
            var count = (int)(330 + (60 * Math.Sin(minute / 7.0)) + random.Next(70)) * (wave ? 3 : 1);
            for (var i = 0; i < count; i++)
            {
                Request(start.AddSeconds(random.Next(60)).AddMilliseconds(random.Next(1000)), wave);
            }
        }

        entries.Sort((a, b) => a.Timestamp.CompareTo(b.Timestamp));
        var metrics = gateway.App.Services.GetRequiredService<RequestMetricsWriter>();
        foreach (var chunk in entries.Chunk(4000))
        {
            foreach (var entry in chunk)
            {
                metrics.Record(entry, failed: false);
            }

            await metrics.FlushAsync(all: true, Ct);
        }

        var store = gateway.App.Services.GetRequiredService<IRequestLogStore>();
        foreach (var batch in entries.Chunk(500))
        {
            await store.WriteAsync(batch, Ct);
        }

        await SeedSamplesAsync(gateway, random, now);

        // The rollups (minutes, hours) as the history job makes them.
        await gateway.App.Services.GetRequiredService<SqliteMetricsStore>().MaintainAsync(new MetricsRetention(), now, Ct);
    }

    /// <summary>
    /// A day of the gateway's own metrics (CPU, memory, queues, backend health) for the Gateway health and Backends
    /// dashboards, as the sampler writes them: four samples a minute, busier in the daytime and in the attack wave.
    /// </summary>
    private static async Task SeedSamplesAsync(DocsGateway gateway, Random random, DateTimeOffset now)
    {
        var cores = Environment.ProcessorCount;
        var sampler = gateway.App.Services.GetRequiredService<GatewaySampler>();
        await sampler.SampleAsync(DateTimeOffset.UtcNow, Ct); // the destinations of the configuration
        var destinations = sampler.Latest(GatewayMetrics.BackendHealthy).Keys.Order(StringComparer.Ordinal).ToList();
        var samples = new List<GatewaySample>();
        var first = MetricsBuckets.Start(MetricsTier.Minute, now.AddHours(-24).ToUnixTimeSeconds());
        var last = MetricsBuckets.Start(MetricsTier.Minute, now.ToUnixTimeSeconds());
        for (var minute = first; minute < last; minute += 60)
        {
            var at = DateTimeOffset.FromUnixTimeSeconds(minute);
            var daytime = Math.Max(0, Math.Sin(((at.Hour + (at.Minute / 60.0) - 6) / 24.0) * 2 * Math.PI));
            var ago = (now - at).TotalMinutes;
            var wave = ago is >= 18 and <= 24 ? 1.0 : 0;
            double Noise(double size) => (random.NextDouble() - 0.5) * size;

            void Gauge(string metric, double value, string series = "") =>
                samples.Add(new GatewaySample(minute, metric, series, value * 4, 4, value * 0.97, value * 1.03));

            void Counter(string metric, double perSecond, string series = "")
            {
                var sum = Math.Max(0, perSecond) * 60;
                samples.Add(new GatewaySample(minute, metric, series, sum, 4, sum / 4 * 0.8, sum / 4 * 1.2));
            }

            var busy = 0.25 + (0.6 * daytime) + (0.8 * wave);
            Counter(GatewayMetrics.CpuTime, cores * ((0.012 * busy) + Math.Abs(Noise(0.004))));
            Gauge(GatewayMetrics.CpuCount, cores);
            Gauge(GatewayMetrics.WorkingSet, (182 + (46 * busy) + Noise(6)) * 1024 * 1024);
            Gauge(GatewayMetrics.GcHeap, (58 + (30 * busy) + Noise(8)) * 1024 * 1024);
            Gauge(GatewayMetrics.MemoryLimit, 16.0 * 1024 * 1024 * 1024);
            Counter(GatewayMetrics.GcCollections, (1.6 * busy) + Math.Abs(Noise(0.3)), "gen0");
            Counter(GatewayMetrics.GcCollections, (0.2 * busy) + Math.Abs(Noise(0.05)), "gen1");
            Counter(GatewayMetrics.GcCollections, 0.004 + (0.01 * wave), "gen2");
            Counter(GatewayMetrics.GcPause, (0.0012 * busy) + Math.Abs(Noise(0.0004)));
            Gauge(GatewayMetrics.Threads, Math.Round(10 + (8 * busy) + Noise(2)));
            Gauge(GatewayMetrics.ThreadQueue, Math.Max(0, Math.Round((2 * wave) + Noise(1))));
            Gauge(GatewayMetrics.FailClosed, 0);
            Gauge(GatewayMetrics.ConnectionsOpen, Math.Round(24 + (70 * busy) + Noise(10)));
            Counter(GatewayMetrics.ConnectionsRefused, (0.9 * wave) + (random.NextDouble() < 0.02 ? 0.05 : 0));
            Gauge(GatewayMetrics.RequestLogQueue, Math.Max(0, Math.Round((6 * busy) + Noise(4))));
            Counter(GatewayMetrics.RequestLogDropped, 0);
            Counter(GatewayMetrics.TrafficCountsDropped, 0);
            Gauge(GatewayMetrics.RateLimiterClients, Math.Round(60 + (240 * busy) + Noise(20)));
            Gauge(GatewayMetrics.Bans, ago < 20 ? 3 : 2);
            Gauge(GatewayMetrics.RouteSessions, Math.Round(3 + (5 * daytime)));
            Counter(GatewayMetrics.EventsSent, (5.5 * busy) + Math.Abs(Noise(0.5)));
            Counter(GatewayMetrics.EventsDropped, 0);
            Counter(GatewayMetrics.AlertsSent, ago is >= 17 and < 18 ? 2 / 60.0 : 0);
            Counter(GatewayMetrics.AlertsDropped, 0);
            Counter(GatewayMetrics.ConfigurationFailures, 0);
            Counter(GatewayMetrics.AcmeFailures, 0);

            // One destination was down for ten minutes three hours ago; its cluster ran on the others meanwhile.
            foreach (var destination in destinations)
            {
                var down = destination == destinations[^1] && ago is >= 180 and < 190;
                samples.Add(new GatewaySample(minute, GatewayMetrics.BackendHealthy, destination, down ? 0 : 4, 4, down ? 0 : 1, down ? 0 : 1));
            }
        }

        await gateway.App.Services.GetRequiredService<SqliteMetricsStore>().WriteSamplesAsync(samples, Ct);
    }
#pragma warning restore CA5394

    // ---------------------------------------------------------------------------------------------------------------
    // Traffic
    // ---------------------------------------------------------------------------------------------------------------

    private static readonly string[] Clients = ["8.8.8.8", "81.82.83.84", "5.6.7.8", "31.13.64.1", "45.80.1.1", "103.2.3.4", "185.220.101.1"];

    private static async Task SendAsync(DocsGateway gateway, string? clientIp, string host, string path, string? userAgent = null, string? apiKey = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{gateway.HttpPort}{path}"));
        request.Headers.Host = host;
        request.Headers.TryAddWithoutValidation("User-Agent", userAgent ?? "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36");
        if (clientIp is not null)
        {
            request.Headers.Add("X-Forwarded-For", clientIp);
        }

        if (apiKey is not null)
        {
            request.Headers.Add("X-Api-Key", apiKey);
        }

        using var response = await gateway.Public.SendAsync(request, Ct);
    }

    private static async Task SendTrafficAsync(DocsGateway gateway)
    {
        var locations = gateway.App.Services.GetRequiredService<IClientLocations>();
        foreach (var ip in Clients)
        {
            await SendAsync(gateway, ip, "www.example.com", "/"); // first requests: the location is not known yet
        }

        foreach (var ip in Clients)
        {
            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (locations.Find(IPAddress.Parse(ip))?.CountryCode is null && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, Ct);
            }
        }

        // Real requests, slowly, so they do not make a spike in the charts: from the gateway's own network, an attack
        // the real detectors block (the request log entry the screenshots show), and one request of every client last.
        var sent = Clients.Length;
        await SendAsync(gateway, null, "www.example.com", "/");
        await Task.Delay(300, Ct);
        await SendAsync(gateway, "81.82.83.84", "www.example.com", SqlInjectionPath);
        await Task.Delay(300, Ct);
        await SendAsync(gateway, "103.2.3.4", "www.example.com", "/");
        sent += 3;
        foreach (var ip in Clients.Reverse())
        {
            await SendAsync(gateway, ip, "www.example.com", "/"); // the newest entries: one of each
            await Task.Delay(150, Ct);
            sent++;
        }

        await gateway.App.Services.GetRequiredService<RequestMetricsWriter>().FlushAsync(all: true, Ct);
        var log = gateway.App.Services.GetRequiredService<IRequestLogMonitor>();
        var wait = DateTime.UtcNow.AddSeconds(30);
        while (log.Statistics!.Written < sent && DateTime.UtcNow < wait)
        {
            await Task.Delay(100, Ct);
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The screenshots
    // ---------------------------------------------------------------------------------------------------------------

    private sealed partial class Shots(IBrowser browser, DocsGateway gateway)
    {
        private string Admin => $"http://127.0.0.1:{gateway.AdminPort}";

        private async Task<IBrowserContext> ContextAsync(string locale = "en-US", bool signedIn = true)
        {
            var context = await browser.NewContextAsync(new() { ViewportSize = new() { Width = 1280, Height = 720 }, Locale = locale });
            if (signedIn)
            {
                await context.AddCookiesAsync(gateway.AdminCookies.GetAllCookies()
                    .Select(c => new Microsoft.Playwright.Cookie { Name = c.Name, Value = c.Value, Domain = "127.0.0.1", Path = "/", HttpOnly = c.HttpOnly }));
            }

            return context;
        }

        private static async Task ScrollToAsync(IPage page, string selector)
        {
            await page.Locator(selector).First.EvaluateAsync("e => { e.scrollIntoView({ block: 'start' }); window.scrollBy(0, -16); }");
            await page.WaitForTimeoutAsync(250);
        }

        private async Task ShotAsync(IPage page, string path, string file, string? scrollTo = null, Func<Task>? before = null, int wait = 500)
        {
            await page.GotoAsync(Admin + path, new() { WaitUntil = WaitUntilState.NetworkIdle });
            await page.WaitForTimeoutAsync(wait);
            if (before is not null)
            {
                await before();
            }

            if (scrollTo is not null)
            {
                await ScrollToAsync(page, scrollTo);
            }

            await SaveAsync(page, file);
        }

        private static async Task SaveAsync(IPage page, string file) => await page.ScreenshotAsync(new() { Path = Path.Combine(Images, file) });

        /// <summary>Two wrong passwords, for the failed attempts on the account page and in the login history.</summary>
        public async Task FailedSignInsAsync()
        {
            await using var context = await ContextAsync(signedIn: false);
            var page = await context.NewPageAsync();
            for (var i = 0; i < 2; i++)
            {
                await page.GotoAsync(Admin + "/account/login", new() { WaitUntil = WaitUntilState.NetworkIdle });
                await page.FillAsync("input[name='Model.UserName']", GatewayFixture.AdminUserName);
                await page.FillAsync("input[name='Model.Password']", "wrong password " + i.ToString(CultureInfo.InvariantCulture));
                await page.ClickAsync("form button[type='submit']");
                await page.WaitForTimeoutAsync(400);
            }
        }

        public async Task AllAsync()
        {
            await SignInPagesAsync();
            await LivePagesAsync();

            await using var context = await ContextAsync();
            var page = await context.NewPageAsync();
            var reader = gateway.App.Services.GetRequiredService<RequestLogReader>();
            var configuration = (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration;

            // Performance
            await ShotAsync(page, "/performance?period=1h", "admin-performance-history.png", "#perf-figures");
            await ShotAsync(page, "/performance?period=1h", "admin-performance-breakdown.png", "#kinds-heading");
            await ShotAsync(page, "/performance?period=1h&sources=network", "admin-performance-networks.png", "#kinds-heading", async () =>
            {
                await page.ClickAsync("#sources-heading ~ .view-switch button[data-view='table'], section[aria-labelledby='sources-heading'] .view-switch button[data-view='table']");
                await page.WaitForTimeoutAsync(200);
            });
            await page.ClickAsync("section[aria-labelledby='sources-heading'] .view-switch button[data-view='pie']"); // back to charts for the next ones
            await ShotAsync(page, "/performance?period=1h", "admin-performance-origins.png", "#origins-heading");
            await ShotAsync(page, "/performance?period=1h", "admin-performance-destinations.png", "#destinations-heading");
            await ShotAsync(page, "/performance?period=1h", "admin-performance-latency.png", "#latency-heading");
            await ShotAsync(page, "/performance?period=1h", "admin-performance-backends.png", "#backends-heading");
            await ShotAsync(page, "/performance?period=1h", "admin-performance-notices.png", "#alerts-heading");
            await ShotAsync(page, "/performance/settings", "admin-notice-settings.png");

            // The built-in dashboards (the Grafana dashboards without Grafana): the whole page, and no script errors.
            var errors = new List<string>();
            page.Console += (_, message) =>
            {
                if (message.Type == "error")
                {
                    errors.Add(message.Text);
                }
            };
            page.PageError += (_, error) => errors.Add(error);

            // The e-mail app's certificate and client secret, for the overview's days left of app credentials.
            await gateway.PostAsync("/email", "mail-settings", new()
            {
                ["Model.Provider"] = "Microsoft365", ["Model.TenantId"] = "contoso.onmicrosoft.com", ["Model.ClientId"] = "1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d",
                ["Model.ClientSecret"] = "documentation secret", ["Model.ClientSecretExpires"] = DateTime.UtcNow.AddDays(12).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                ["Model.Port"] = "587", ["Model.FromAddress"] = "waf@example.com", ["Model.FromName"] = "WAF Gateway", ["Model.BaseAddress"] = "https://admin.example.com",
            });
            await gateway.PostAsync("/email", "mail-certificate-create", []);
            foreach (var view in new[] { Dashboards.Overview, Dashboards.Attacks, Dashboards.Backends, Dashboards.Health })
            {
                await page.GotoAsync($"{Admin}/performance?view={view}&period=24h", new() { WaitUntil = WaitUntilState.NetworkIdle });
                await page.WaitForTimeoutAsync(800);
                await page.ScreenshotAsync(new() { Path = Path.Combine(Images, $"admin-dashboard-{view}.png"), FullPage = true });
            }

            Assert.True(errors.Count == 0, "Script errors on the dashboards:\n" + string.Join("\n", errors));

            // Request log
            await ShotAsync(page, "/logs?range=all", "admin-logs.png");
            await ShotAsync(page, "/logs?range=all&show=Blocked", "admin-logs-blocked.png");
            var all = (await reader.ReadPageAsync(new RequestLogFilter(), null, null, RequestLogReader.MaxPageSize, Ct)).Items;
            var sql = all.First(e => e.Event == "AttackBlocked" && e.Path == "/search");
            await ShotAsync(page, $"/logs/{sql.Id}", "admin-log-entry.png");
            await ShotAsync(page, LogActionsUrl(sql, configuration), "admin-exclusion-from-log.png");
            await ShotAsync(page, "/logs/settings", "admin-log-retention.png");
            await ShotAsync(page, "/logs/settings", "admin-traffic-history.png", "#history-heading");

            // Routes and targets
            await ShotAsync(page, "/routes", "admin-routes.png");
            await ShotAsync(page, "/routes/website/edit", "admin-route-edit.png");
            await ShotAsync(page, "/routes/website/edit", "admin-route-https.png", "legend:has-text('HTTPS')");
            await ShotAsync(page, "/routes/api/edit", "admin-route-failover.png", "legend:has-text('Where to')");
            await ShotAsync(page, "/routes/website/delete", "admin-route-delete.png");
            await ShotAsync(page, "/routes/website/edit", "admin-route-target.png", "legend:has-text('Where to')");
            await ShotAsync(page, "/targets", "admin-targets.png");
            await ShotAsync(page, "/targets/iis/edit", "admin-target-edit.png");
            await ShotAsync(page, "/targets/nas/edit", "admin-target-mac.png", "legend:has-text('Changing address')");

            // Rules and rate limits
            await ShotAsync(page, "/rules", "admin-rules.png");
            await ShotAsync(page, "/rules/office-only-admin/edit", "admin-rule-edit.png");
            await ShotAsync(page, "/rules/new?action=Block&country=CN", "admin-rule-edit-country.png", ".condition");
            await ShotAsync(page, "/rules/block-ips/edit", "admin-ip-block-list.png", ".condition");
            await ShotAsync(page, "/rate-limits", "admin-rate-limits.png");
            await ShotAsync(page, "/rate-limits/login-brute-force/edit", "admin-rate-limit-edit.png");

            // Certificates
            await ShotAsync(page, "/certificates", "admin-certificates.png");
            await ShotAsync(page, "/certificates/upload", "admin-certificate-upload.png");
            var stored = (await gateway.App.Services.GetRequiredService<ICertificateManager>().GetStoredAsync(Ct))[0];
            await ShotAsync(page, $"/certificates/{stored.Thumbprint}", "admin-certificate-hosts.png");
            await ShotAsync(page, "/certificates", "admin-letsencrypt.png", "#letsencrypt-heading");
            await ShotAsync(page, "/certificates", "admin-hsts.png", "#hsts-heading");

            // Templates, presets and testing
            await ShotAsync(page, "/library", "admin-library.png", "#presets-heading");
            await ShotAsync(page, "/presets/allow-countries", "admin-preset-countries.png");
            await ShotAsync(page, "/presets/block-common-attacks", "admin-preset-preview.png", null, async () =>
            {
                if (await page.Locator("button[value='preview']").CountAsync() > 0)
                {
                    await page.ClickAsync("button[value='preview']");
                    await page.WaitForTimeoutAsync(600);
                }
            });
            await ShotAsync(page, "/presets/lock-path", "admin-preset-lock-path.png", null, async () =>
            {
                await page.FillAsync("#ips", "203.0.113.0/24");
                await page.ClickAsync("button[value='preview']");
                await page.WaitForTimeoutAsync(600);
                await page.EvaluateAsync("window.scrollTo(0, 260)");
            });
            await ShotAsync(page, "/test-request", "admin-test-request.png", "#client-ip", async () =>
            {
                await page.EvaluateAsync("document.querySelectorAll('details.advanced').forEach(d => { if (d.querySelector('#test-country')) d.open = true; })");
                await page.FillAsync("#test-country", "CN");
                await page.FillAsync("#test-region", "Guangdong");
            });
            await page.ClickAsync("form button[type='submit']:has-text('Test')");
            await page.WaitForSelectorAsync("#result-heading", new() { Timeout = 15_000 });
            await page.EvaluateAsync("window.scrollTo(0, document.documentElement.scrollHeight)");
            await page.WaitForTimeoutAsync(250);
            await SaveAsync(page, "admin-test-request-result.png");

            // History, audit, backup
            await ShotAsync(page, "/history", "admin-history.png");
            await ShotAsync(page, "/history/3", "admin-history-version.png");
            await ShotAsync(page, "/audit", "admin-audit.png");
            await ShotAsync(page, "/backup", "admin-backup.png");
            await ImportPreviewAsync(page);

            // Remote access, AI, locations
            await ShotAsync(page, "/remote-access", "admin-remote-access.png");
            await ShotAsync(page, "/ai", "admin-ai.png");
            var proposal = Regex.Match(await gateway.GetPageAsync("/ai"), "href=\"ai/proposals/(?<id>[0-9]+)\"").Groups["id"].Value;
            await ShotAsync(page, $"/ai/proposals/{proposal}", "admin-ai-proposal.png");
            await ShotAsync(page, "/ai/settings", "admin-ai-settings.png");
            await ShotAsync(page, "/locations", "admin-client-locations.png");

            // E-mail settings (the server is not contacted for the picture)
            await gateway.PostAsync("/email", "mail-settings", new()
            {
                ["Model.Host"] = "smtp.example.com", ["Model.Port"] = "587", ["Model.Security"] = "StartTls", ["Model.UserName"] = "waf@example.com",
                ["Model.Password"] = "app password", ["Model.FromAddress"] = "waf@example.com", ["Model.FromName"] = "WAF Gateway",
                ["Model.BaseAddress"] = "https://admin.example.com",
            });
            await ShotAsync(page, "/email", "admin-email.png");

            // Microsoft 365 with an app, with a certificate made on the gateway (nothing is sent for the pictures).
            await gateway.PostAsync("/email", "mail-settings", new()
            {
                ["Model.Provider"] = "Microsoft365", ["Model.TenantId"] = "contoso.onmicrosoft.com", ["Model.ClientId"] = "1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d",
                ["Model.Port"] = "587", ["Model.FromAddress"] = "waf@example.com", ["Model.FromName"] = "WAF Gateway", ["Model.BaseAddress"] = "https://admin.example.com",
            });
            await gateway.PostAsync("/email", "mail-certificate-create", []);
            await ShotAsync(page, "/email", "admin-email-microsoft365.png", "legend:has-text('Microsoft 365 app')", async () =>
            {
                await page.ClickAsync("details.steps summary");
                await page.WaitForTimeoutAsync(200);
            });

            // Pages added after the first screenshots: protection, routes' API settings, monitoring, export, pair
            await NewerPagesAsync(page);

            // Users and teams
            await UsersAndTeamsAsync(page);

            // Language menu
            await ShotAsync(page, "/", "admin-language.png", null, async () =>
            {
                await page.ClickAsync("details.language-switch summary");
                await page.WaitForTimeoutAsync(200);
            });

            await LanguagePagesAsync();
            await DarkPagesAsync();
            await AccountPagesAsync(page);
        }

        /// <summary>The pages of steps 70 to 83 that had no picture yet.</summary>
        private async Task NewerPagesAsync(IPage page)
        {
            // Protection
            await ShotAsync(page, "/signatures", "admin-signatures.png");
            await ShotAsync(page, "/blocklists", "admin-blocklists.png");
            await gateway.PostAsync("/bans", "ban-now", new() { ["address"] = "116.204.2.20", ["minutes"] = "1440", ["reason"] = "SQL injection attempts from the request log" });
            await ShotAsync(page, "/bans", "admin-bans.png");
            await ShotAsync(page, "/flood-protection", "admin-flood-protection.png");
            await ShotAsync(page, "/challenge-settings", "admin-challenge-settings.png");

            // APIs: the inventory and a route's contract, token and GraphQL settings
            await ShotAsync(page, "/api-inventory", "admin-api-inventory.png");
            await ShotAsync(page, "/routes/api/api", "admin-route-api-contract.png");
            await ShotAsync(page, "/routes/api/graphql", "admin-route-graphql.png");
            await ShotAsync(page, "/identity-providers", "admin-identity-providers.png");

            // Monitoring, with a Grafana address (step 83), event export and the pair
            var form = AdminGateway.ScrapeForm(await gateway.GetPageAsync("/monitoring"), "monitoring");
            form["grafana"] = "https://grafana.example.com";
            await gateway.PostAsync("/monitoring", "monitoring", form);
            await ShotAsync(page, "/monitoring", "admin-monitoring.png");
            await ShotAsync(page, "/monitoring", "admin-monitoring-grafana.png", "#grafana-heading");
            await ShotAsync(page, "/event-export", "admin-event-export.png");
            await ShotAsync(page, "/high-availability", "admin-high-availability.png");
        }

        private static string LogActionsUrl(RequestEvent entry, GatewayConfiguration configuration) =>
            "/" + LogActions.Url(entry, LogAction.Allow, configuration);

        private async Task SignInPagesAsync()
        {
            foreach (var (locale, file) in new[] { ("en-US", "admin-login.png"), ("nl-NL", "admin-login-nl.png"), ("fr-FR", "admin-login-fr.png"), ("de-DE", "admin-login-de.png") })
            {
                await using var context = await ContextAsync(locale, signedIn: false);
                await ShotAsync(await context.NewPageAsync(), "/account/login", file);
            }
        }

        /// <summary>The dashboard and the live view, with requests arriving meanwhile.</summary>
        private async Task LivePagesAsync()
        {
            using var stop = new CancellationTokenSource();
            var traffic = Task.Run(async () =>
            {
                var i = 0;
                while (!stop.IsCancellationRequested)
                {
                    var ip = Clients[i % 6];
                    await SendAsync(gateway, ip, "www.example.com", i % 9 == 0 ? "/wp-login.php" : "/");
                    i++;
                    await Task.Delay(80, CancellationToken.None);
                }
            });

            await using var context = await ContextAsync();
            var page = await context.NewPageAsync();
            await ShotAsync(page, "/", "admin-dashboard.png", wait: 7000);
            await ShotAsync(page, "/performance", "admin-performance-live.png", wait: 7000);
            await ScrollToAsync(page, "#origins-heading");
            await page.WaitForTimeoutAsync(1500); // the pies follow the traffic every second
            await SaveAsync(page, "admin-performance-live-origins.png");
            await stop.CancelAsync();
            await traffic;
        }

        /// <summary>Some users and teams, and the pages of them.</summary>
        private async Task UsersAndTeamsAsync(IPage page)
        {
            string peter, sophie;
            await using (var scope = gateway.App.Services.CreateAsyncScope())
            {
                var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
                async Task<string> AddAsync(string name, string email)
                {
                    var user = new IdentityUser(name) { Email = email };
                    await users.CreateAsync(user, "an unrelated set of words");
                    await users.ResetAuthenticatorKeyAsync(user);
                    await users.SetTwoFactorEnabledAsync(user, true);
                    return user.Id;
                }

                peter = await AddAsync("peter.devries", "peter.devries@example.com");
                sophie = await AddAsync("sophie.martin", "sophie.martin@example.com");
            }

            // The invitation: as an administrator would send it (nothing is sent in these pictures).
            await gateway.PostAsync("/users/new", "invite-user", new() { ["Model.UserName"] = "maria.jansen", ["Model.Email"] = "maria.jansen@example.com", ["Model.Language"] = "nl" });

            var operations = await gateway.App.Services.CreateAsyncScope().ServiceProvider.GetRequiredService<AdminDirectory>()
                .CreateTeamAsync("Operations", "Runs the gateway day to day", administrator: true, [peter, sophie]);
            await gateway.App.Services.CreateAsyncScope().ServiceProvider.GetRequiredService<AdminDirectory>()
                .CreateTeamAsync("Support", "Reads the request log", administrator: false, [sophie]);

            await ShotAsync(page, "/users", "admin-users.png");
            await ShotAsync(page, "/users/new", "admin-user-invite.png");
            string maria;
            await using (var scope = gateway.App.Services.CreateAsyncScope())
            {
                maria = (await scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>().FindByNameAsync("maria.jansen"))!.Id;
            }

            await ShotAsync(page, $"/users/{maria}", "admin-user-edit.png");
            await ShotAsync(page, "/teams", "admin-teams.png");
            await ShotAsync(page, $"/teams/{operations.Id}", "admin-team-edit.png");

            // Protect a path with a sign-in: the preset (filled in, with its preview), and the route it made.
            await ShotAsync(page, "/presets/protect-path", "admin-preset-protect-path.png", null, async () =>
            {
                await page.SelectOptionAsync("#source-route", "website");
                await page.FillAsync("#access-users", "peter.devries");
                await page.FillAsync("#access-teams", "Operations");
                await page.FillAsync("#access-max", "4");
                await page.ClickAsync("button[value='preview']");
                await page.WaitForTimeoutAsync(800);
            });
            var tagPage = await gateway.PostAsync("/presets/protect-path", "preset-apply", new()
            {
                ["Model.Command"] = "preview", ["Model.PathPrefix"] = "/admin", ["Model.SourceRoute"] = "website",
                ["Model.AccessUsers"] = "peter.devries", ["Model.AccessTeams"] = "Operations", ["Model.AccessIdleMinutes"] = "5", ["Model.AccessMaxHours"] = "4",
            });
            var tag = Regex.Match(tagPage, "name=\"Model.PreviewTag\" value=\"(?<tag>[^\"]*)\"").Groups["tag"].Value;
            await gateway.PostAsync("/presets/protect-path", "preset-apply", new()
            {
                ["Model.Command"] = "apply", ["Model.PreviewTag"] = tag, ["Model.PathPrefix"] = "/admin", ["Model.SourceRoute"] = "website",
                ["Model.AccessUsers"] = "peter.devries", ["Model.AccessTeams"] = "Operations", ["Model.AccessIdleMinutes"] = "5", ["Model.AccessMaxHours"] = "4",
            });
            await ShotAsync(page, "/routes/website-admin/edit", "admin-route-sign-in.png", "#sign-in");
            await OpenRoutesAsync(page);

            // What a visitor of the protected path sees: the gateway's own sign-in page (rendered as the gateway sends it).
            await page.GotoAsync("about:blank"); // not under the admin UI's Content-Security-Policy
            await page.SetContentAsync(FASoft.Waf.Proxy.AccessPages.SignInForm("en", "website-admin", "/admin", "token", new FASoft.Waf.Proxy.Limits(5, 4)));
            await page.WaitForTimeoutAsync(200);
            await SaveAsync(page, "public-sign-in.png");
        }

        /// <summary>
        /// Who has the protected path open: jan.peeters (named on the route, not an administrator) and two of the
        /// Operations team, signed in some minutes ago with the times they chose. The administrator's overview, the
        /// route's page, and what jan sees when he signs in to the admin UI.
        /// </summary>
        private async Task OpenRoutesAsync(IPage page)
        {
            const string JanPassword = "an unrelated set of words";
            string jan;
            await using (var scope = gateway.App.Services.CreateAsyncScope())
            {
                var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
                var user = new IdentityUser("jan.peeters") { Email = "jan.peeters@example.com" };
                await users.CreateAsync(user, JanPassword);
                jan = user.Id;
            }

            var configurations = gateway.App.Services.GetRequiredService<IGatewayConfigurationService>();
            var configuration = (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration;
            configuration.Routes.Single(r => r.Name == "website-admin").Access.Users.Add("jan.peeters");
            Assert.True((await configurations.ActivateAsync(configuration, AuditActor.System(GatewayFixture.AdminUserName), "Access for jan.peeters", Ct)).Succeeded);

            async Task<string> IdAsync(string name)
            {
                await using var scope = gateway.App.Services.CreateAsyncScope();
                return (await scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>().FindByNameAsync(name))!.Id;
            }

            var sessions = gateway.App.Services.GetRequiredService<FASoft.Waf.Proxy.RouteAccessSessions>();
            sessions.Start("website-admin", await IdAsync("peter.devries"), "stamp", 15, 4);
            sessions.Start("website-admin", await IdAsync("sophie.martin"), "stamp", 0, 2);
            sessions.Start("website-admin", jan, "stamp", 30, 0);
            await ((IdentityRouteAccess)gateway.App.Services.GetRequiredService<FASoft.Waf.Proxy.IRouteAccessDirectory>()).RebuildAsync(); // knows jan's name now

            await ShotAsync(page, "/open-routes", "admin-open-routes.png");
            await ShotAsync(page, "/routes/website-admin/edit", "admin-route-open-now.png", "#open-now-heading");

            // jan signs in to the admin UI: not an administrator, so he lands on his own open routes.
            await using var context = await ContextAsync(signedIn: false);
            var own = await context.NewPageAsync();
            await own.GotoAsync(Admin + "/account/login", new() { WaitUntil = WaitUntilState.NetworkIdle });
            await own.FillAsync("input[name='Model.UserName']", "jan.peeters");
            await own.FillAsync("input[name='Model.Password']", JanPassword);
            await own.ClickAsync("form button[type='submit']");
            await own.WaitForURLAsync(url => url.Contains("/account/routes", StringComparison.Ordinal), new() { Timeout = 15_000 });
            await own.WaitForTimeoutAsync(300);
            await SaveAsync(own, "admin-your-open-routes.png");
        }

        private async Task LanguagePagesAsync()
        {
            foreach (var language in new[] { "nl", "fr", "de" })
            {
                await using var context = await ContextAsync(language + "-" + language.ToUpperInvariant());
                var page = await context.NewPageAsync();
                await ShotAsync(page, "/", $"admin-dashboard-{language}.png", wait: 2500);
                await ShotAsync(page, "/routes/website/edit", $"admin-route-edit-{language}.png");
            }
        }

        private async Task ChooseThemeAsync(string theme)
        {
            using var response = await gateway.PostPlainFormAsync(AdminTheme.Path, "/", new() { ["theme"] = theme, ["returnUrl"] = "/" });
        }

        private async Task DarkPagesAsync()
        {
            await ChooseThemeAsync(AdminTheme.Dark);
            await using var context = await ContextAsync();
            var page = await context.NewPageAsync();
            await ShotAsync(page, "/", "admin-dashboard-dark.png", wait: 2500);
            await ShotAsync(page, "/logs?range=all", "admin-logs-dark.png");
            await ShotAsync(page, "/performance?period=1h", "admin-performance-dark.png");
            await ChooseThemeAsync(AdminTheme.Standard);
        }

        private async Task ImportPreviewAsync(IPage page)
        {
            // The configuration as exported without secrets (the API key of a header condition is left out).
            using var export = await gateway.PostPlainFormAsync(AdminDownloads.ConfigurationPath, "/backup", new() { ["includeSecrets"] = "false" });
            var file = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"), "gateway-config.json");
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            var json = await export.Content.ReadAsStringAsync(Ct);
            await File.WriteAllTextAsync(file, json.Replace("\"PermitLimit\": 10,", "\"PermitLimit\": 5,", StringComparison.Ordinal), Ct);
            await ShotAsync(page, "/import", "admin-import-preview.png", null, async () =>
            {
                await page.SetInputFilesAsync("#config-file", file);
                await page.ClickAsync("button[value='preview']");
                await page.WaitForTimeoutAsync(800);
            });
        }

        /// <summary>The account pages, two-factor sign-in last: it changes how the admin signs in.</summary>
        private async Task AccountPagesAsync(IPage page)
        {
            await ShotAsync(page, "/account/two-factor", "admin-two-factor-setup.png");
            var key = AuthenticatorKey().Match(await page.ContentAsync()).Groups["key"].Value.Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
            await page.FillAsync("#enable-code", Totp.Code(key));
            await page.ClickAsync("#enable-code >> xpath=ancestor::form//button[@type='submit']");
            await page.WaitForTimeoutAsync(800);
            await ShotAsync(page, "/account", "admin-account.png");
            await ShotAsync(page, "/account/history", "admin-login-history.png");

            await using var context = await ContextAsync(signedIn: false);
            var signIn = await context.NewPageAsync();
            await signIn.GotoAsync(Admin + "/account/login", new() { WaitUntil = WaitUntilState.NetworkIdle });
            await signIn.FillAsync("input[name='Model.UserName']", GatewayFixture.AdminUserName);
            await signIn.FillAsync("input[name='Model.Password']", GatewayFixture.AdminPassword);
            await signIn.ClickAsync("form button[type='submit']");
            await signIn.WaitForURLAsync(url => url.Contains("/account/login/two-factor", StringComparison.Ordinal), new() { Timeout = 15_000 });
            await signIn.WaitForTimeoutAsync(300);
            await SaveAsync(signIn, "admin-two-factor-login.png");
        }

        [GeneratedRegex("""<code class="authenticator-key">(?<key>[^<]+)</code>""")]
        private static partial Regex AuthenticatorKey();
    }

    /// <summary>RFC 6238 codes (SHA-1, 30 s, 6 digits), as an authenticator app computes them.</summary>
    private static class Totp
    {
        public static string Code(string base32Key)
        {
            Span<byte> counter = stackalloc byte[8];
            System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
#pragma warning disable CA5350 // TOTP is defined on HMAC-SHA1.
            var hash = HMACSHA1.HashData(Base32(base32Key), counter);
#pragma warning restore CA5350
            var offset = hash[^1] & 0x0f;
            var value = ((hash[offset] & 0x7f) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
            return (value % 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
        }

        private static byte[] Base32(string text)
        {
            const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            var bytes = new List<byte>();
            int buffer = 0, bits = 0;
            foreach (var c in text.TrimEnd('='))
            {
                buffer = (buffer << 5) | Alphabet.IndexOf(c, StringComparison.Ordinal);
                bits += 5;
                if (bits >= 8)
                {
                    bits -= 8;
                    bytes.Add((byte)(buffer >> bits));
                }
            }

            return [.. bytes];
        }
    }
}
