using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>The Performance page and its CSV export, against running gateways.</summary>
public sealed class PerformancePageTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Gateway(params string[] extra) : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
            [.. new RouteArgs().Add("website", [("http", A.Port)], hosts: ["www.example.com"]).ToArray(), .. extra];
    }

    private static async Task SendAsync(AdminGateway gateway, string host, string path = "/")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{gateway.HttpPort}{path}"));
        request.Headers.Host = host;
        using var _ = await gateway.Public.SendAsync(request, Ct);
    }

    /// <summary>Traffic of the last seconds, stored: 6 forwarded, 2 blocked by a rule, 1 without a route; and in the request log.</summary>
    private static async Task WithTrafficAsync(Gateway gateway)
    {
        var configuration = (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration;
        configuration.Rules.Add(new WafRule
        {
            Name = "no-secret",
            Conditions = { new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = { "/secret" } } },
        });
        Assert.True((await gateway.App.Services.GetRequiredService<IGatewayConfigurationService>().ActivateAsync(configuration, AuditActor.System("test"), null, Ct)).Succeeded);

        for (var i = 0; i < 6; i++)
        {
            await SendAsync(gateway, "www.example.com");
        }

        await SendAsync(gateway, "www.example.com", "/secret/a");
        await SendAsync(gateway, "www.example.com", "/secret/b");
        await SendAsync(gateway, "unknown.example.com");
        await gateway.App.Services.GetRequiredService<RequestMetricsWriter>().FlushAsync(all: true, Ct);

        var log = gateway.App.Services.GetRequiredService<FASoft.Waf.Engine.IRequestLogMonitor>();
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (log.Statistics!.Written < 9 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50, Ct);
        }
    }

    [Fact]
    public async Task The_page_shows_good_bad_and_failed_traffic_with_links_to_the_request_log()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await WithTrafficAsync(gateway);

        var html = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h"));

        Assert.Contains("href=\"performance\"", html, StringComparison.Ordinal); // in the navigation
        Assert.Contains("id=\"perf-chart\"", html, StringComparison.Ordinal);
        Assert.Contains(">9<", html, StringComparison.Ordinal); // requests in total
        Assert.Contains("Blocked by a rule: no-secret", html, StringComparison.Ordinal);
        Assert.Contains("No route", html, StringComparison.Ordinal);
        Assert.Contains("<code>127.0.0.1</code>", html, StringComparison.Ordinal);
        Assert.Contains("show=Blocked&rule=no-secret", html, StringComparison.Ordinal); // to the request log
        Assert.Contains("type=RuleBlocked%3Ano-secret", html, StringComparison.Ordinal); // "only this"
        Assert.Contains("performance/export.csv?period=1h", html, StringComparison.Ordinal);
        Assert.Contains("\"buckets\":[[", html, StringComparison.Ordinal); // the chart's data
        Assert.Equal(6, System.Text.RegularExpressions.Regex.Count(html, "<table [^>]*data-pie")); // kinds, sources, destinations and the three by country: also as pie charts
        Assert.Contains("data-count=\"2\"", html, StringComparison.Ordinal);

        // A request log link opens the same requests.
        var link = System.Text.RegularExpressions.Regex.Match(html, "href=\"(?<url>logs\\?[^\"]*rule=no-secret[^\"]*)\"").Groups["url"].Value;
        var log = await gateway.GetPageAsync("/" + link);
        Assert.Contains("/secret/a", log, StringComparison.Ordinal);
        Assert.Contains("/secret/b", log, StringComparison.Ordinal);
        Assert.DoesNotContain("unknown.example.com", log, StringComparison.Ordinal);
        Assert.Contains("from the Performance page", log, StringComparison.Ordinal);

        // Requested destinations of the bad requests: host and path, each with "only this" and a log link.
        Assert.Contains("<code>www.example.com/secret/a</code>", html, StringComparison.Ordinal);
        Assert.Contains("<code>unknown.example.com/</code>", html, StringComparison.Ordinal);
        Assert.Contains("destination=www.example.com%2Fsecret%2Fb", html, StringComparison.Ordinal);
        var destinationLink = System.Text.RegularExpressions.Regex.Match(html, "href=\"(?<url>logs\\?[^\"]*host=www.example.com[^\"]*)\"").Groups["url"].Value;
        var destinationLog = await gateway.GetPageAsync("/" + destinationLink);
        Assert.Contains("/secret/", destinationLog, StringComparison.Ordinal);
        Assert.DoesNotContain("unknown.example.com", destinationLog, StringComparison.Ordinal);

        var onlyOne = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h&destination=www.example.com/secret/b"));
        Assert.Contains("Only bad requests to www.example.com/secret/b.", onlyOne, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Filters_narrow_every_table_and_the_export()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await WithTrafficAsync(gateway);

        var html = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h&type=NoRoute"));
        Assert.Contains("value=\"NoRoute\" checked", html, StringComparison.Ordinal);
        Assert.Contains(">1<", html, StringComparison.Ordinal);

        using var csv = await gateway.Admin.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/export.csv?period=1h"), Ct);
        Assert.Equal(HttpStatusCode.OK, csv.StatusCode);
        Assert.Equal("text/csv", csv.Content.Headers.ContentType!.MediaType);
        Assert.StartsWith("attachment", csv.Content.Headers.ContentDisposition!.ToString(), StringComparison.Ordinal);
        var lines = (await csv.Content.ReadAsStringAsync(Ct)).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("start_utc,seconds,good,bad,failed,total,per_second,peak_per_second", lines[0]);
        Assert.Equal(9, lines.Skip(1).Sum(l => long.Parse(l.Split(',')[5], System.Globalization.CultureInfo.InvariantCulture)));

        using var filtered = await gateway.Admin.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/export.csv?period=1h&type=RuleBlocked"), Ct);
        var bad = (await filtered.Content.ReadAsStringAsync(Ct)).Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Skip(1);
        Assert.Equal(2, bad.Sum(l => long.Parse(l.Split(',')[3], System.Globalization.CultureInfo.InvariantCulture)));

        // History periods and the live view render too, and every link on them is a real URL (the period tabs, Live and
        // Clear filters once rendered the query object's ToString() followed by ".Url()").
        foreach (var period in new[] { "", "?period=24h&compare=1", "?period=7d", "?period=30d", "?period=3m", "?period=1y", "?period=3y", "?period=1h&source=127.0.0.1&route=website" })
        {
            var page = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance" + period));
            Assert.Contains("id=\"perf-chart\"", page, StringComparison.Ordinal);
            Assert.DoesNotContain("PerformanceQuery {", page, StringComparison.Ordinal);
            Assert.DoesNotContain(".Url()", page, StringComparison.Ordinal);
            Assert.Contains("href=\"performance?period=7d", page, StringComparison.Ordinal);
        }

        var withFilter = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h&source=127.0.0.1&route=website"));
        Assert.Contains("class=\"button button-secondary\" href=\"performance?period=1h\"", withFilter, StringComparison.Ordinal);
    }

    /// <summary>
    /// How long the browser test waits for a page change or a chart (ms): generous, as CI runs all tests in parallel.
    /// </summary>
    private const int BrowserWait = 30_000;

    [Fact]
    public async Task Filters_apply_themselves_and_the_breakdowns_stay_pie_charts_after_switching_the_period()
    {
        var playwright = await Microsoft.Playwright.Playwright.CreateAsync();
        var browser = await LayoutTests.LaunchAsync(playwright);
        if (browser is null)
        {
            playwright.Dispose();
            Assert.Skip("No browser for Playwright on this machine: neither its own Chromium nor an installed Chrome or Edge.");
            return;
        }

        using var _ = playwright;
        await using var __ = browser;
        // Development: the scripts are served from the source folders (a test run has no published wwwroot).
        await using var gateway = new Gateway("--environment=Development");
        await gateway.InitializeAsync();
        await WithTrafficAsync(gateway);

        await using var context = await browser.NewContextAsync();
        await context.AddCookiesAsync(gateway.AdminCookies.GetAllCookies()
            .Select(c => new Microsoft.Playwright.Cookie { Name = c.Name, Value = c.Value, Domain = "127.0.0.1", Path = "/", HttpOnly = c.HttpOnly }));
        var page = await context.NewPageAsync();
        const string threePies = "document.querySelectorAll('table[data-pie]').length >= 3 && document.querySelectorAll('.pie-block:not([hidden]) canvas').length === document.querySelectorAll('table[data-pie]').length"; // a pie chart for every breakdown

        await page.GotoAsync($"http://127.0.0.1:{gateway.AdminPort}/performance?period=1h");
        await WaitUntilAsync(page, threePies, TimeSpan.FromMilliseconds(BrowserWait));

        // A period tab and a source level: Blazor's enhanced navigation updates the page in place (and removes what
        // the script added), so the pie charts must be drawn again, for the new data. The old ones are marked, so
        // only newly drawn charts count; they must still be there a moment later.
        const string markOld = "document.querySelectorAll('.pie-block canvas').forEach((c) => c.dataset.old = '1')";
        // Every breakdown table with data (two or three, depending on the period) has a newly drawn pie chart.
        const string newPiesForEveryTable = "(() => { const tables = document.querySelectorAll('table[data-pie]').length; return tables > 0 && document.querySelectorAll('.pie-block:not([hidden]) canvas:not([data-old])').length === tables && document.querySelectorAll('canvas[data-old]').length === 0; })()";
        await page.EvaluateAsync(markOld);
        await page.ClickAsync("nav.period-tabs a[href='performance?period=24h']");
        await page.WaitForSelectorAsync("nav.period-tabs a[aria-current='page'][href='performance?period=24h']", new() { Timeout = BrowserWait });
        await WaitUntilAsync(page, newPiesForEveryTable, TimeSpan.FromMilliseconds(BrowserWait));
        await page.WaitForTimeoutAsync(500);
        Assert.True(await page.EvaluateAsync<bool>(newPiesForEveryTable), "the pie charts stay after switching the period");

        await page.EvaluateAsync(markOld);
        await page.ClickAsync("nav.source-levels a:has-text('Networks')");
        await page.WaitForSelectorAsync("nav.source-levels a[aria-current='page']:has-text('Networks')", new() { Timeout = BrowserWait });
        await WaitUntilAsync(page, newPiesForEveryTable, TimeSpan.FromMilliseconds(BrowserWait));
        await page.WaitForTimeoutAsync(500);
        Assert.True(await page.EvaluateAsync<bool>(newPiesForEveryTable), "the pie charts stay after switching to networks");
        await page.ClickAsync("nav.source-levels a:has-text('Addresses')");
        await page.WaitForSelectorAsync("nav.source-levels a[aria-current='page']:has-text('Addresses')", new() { Timeout = BrowserWait });

        // The filters apply themselves (auto-apply.js) and the Apply button is not shown: a list choice at once, a
        // typed source when typing pauses, with the cursor back in the field afterwards.
        Assert.True(await page.IsHiddenAsync("form.perf-filter button[type='submit']"), "the Apply button is hidden");
        await page.SelectOptionAsync("#perf-route", "website");
        await page.WaitForURLAsync(url => url.Contains("period=24h&route=website", StringComparison.Ordinal), new() { Timeout = BrowserWait });
        await page.FillAsync("#perf-source", "127.0.0.1");
        await page.WaitForURLAsync(url => url.Contains("source=127.0.0.1", StringComparison.Ordinal), new() { Timeout = BrowserWait });
        await WaitUntilAsync(page, "document.activeElement && document.activeElement.id === 'perf-source'", TimeSpan.FromMilliseconds(BrowserWait));

        // Another period keeps the filters as the form holds them now, also a change not applied yet (the source
        // field emptied).
        await page.FillAsync("#perf-source", "");
        await page.ClickAsync("nav.period-tabs a:has-text('Last 7 days')");
        await page.WaitForURLAsync(url => url.Contains("period=7d", StringComparison.Ordinal), new() { Timeout = BrowserWait });
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(page.Url).Query);
        Assert.Equal("website", query["route"].ToString());
        Assert.False(query.ContainsKey("source"), page.Url);
        await page.WaitForSelectorAsync("nav.period-tabs a[aria-current='page']:has-text('Last 7 days')", new() { Timeout = BrowserWait }); // the new content is in place

        // Switching the sources between addresses and networks too.
        await page.FillAsync("#perf-source", "127.0.0.3");
        await page.ClickAsync("nav.source-levels a:has-text('Networks')");
        await page.WaitForURLAsync(url => url.Contains("sources=network", StringComparison.Ordinal), new() { Timeout = BrowserWait });
        query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(page.Url).Query);
        Assert.Equal("7d", query["period"].ToString());
        Assert.Equal("website", query["route"].ToString());
        Assert.Equal("127.0.0.3", query["source"].ToString());

        // A custom period applies itself as well (no Show button).
        await page.WaitForSelectorAsync("nav.source-levels a[aria-current='page']:has-text('Networks')", new() { Timeout = BrowserWait });
        await page.ClickAsync(".perf-custom summary");
        Assert.True(await page.IsHiddenAsync("form.perf-custom-form button[type='submit']"), "the Show button is hidden");
        var from = DateTime.Now.AddHours(-2).ToString("yyyy-MM-ddTHH:mm", System.Globalization.CultureInfo.InvariantCulture);
        await page.FillAsync("#perf-from", from);
        await page.WaitForURLAsync(url => url.Contains("period=custom", StringComparison.Ordinal), new() { Timeout = BrowserWait });
        Assert.True(await page.IsVisibleAsync("#perf-from"), "the custom period stays open");

        // The live view, reached with its tab (the page is updated in place): the live chart connects and receives
        // data. After a change in the live view (the route) it does again.
        const string liveData = "document.querySelector('#perf-chart ~ [data-live=\"status\"]')?.dataset.state === 'live'";
        await page.ClickAsync("nav.period-tabs a:first-child");
        await page.WaitForSelectorAsync("nav.period-tabs a:first-child[aria-current='page']", new() { Timeout = BrowserWait });
        await WaitUntilAsync(page, liveData, TimeSpan.FromMilliseconds(BrowserWait));
        await page.SelectOptionAsync("#perf-route", "");
        await page.WaitForURLAsync(url => !url.Contains("route=website", StringComparison.Ordinal), new() { Timeout = BrowserWait });
        await WaitUntilAsync(page, liveData, TimeSpan.FromMilliseconds(BrowserWait));

        // The request log and the audit log too.
        await page.GotoAsync($"http://127.0.0.1:{gateway.AdminPort}/logs");
        // The page's script may not have attached its handlers yet when the page has loaded: try again until it has.
        await RetryUntilUrlAsync(page, "show=Blocked", () => page.SelectOptionAsync("#show", "Blocked"));
        await page.GotoAsync($"http://127.0.0.1:{gateway.AdminPort}/audit");
        await RetryUntilUrlAsync(page, "version=1", async () =>
        {
            await page.FillAsync("#version", "1");
            await page.PressAsync("#version", "Enter");
        });
    }

    private static async Task RetryUntilUrlAsync(Microsoft.Playwright.IPage page, string part, Func<Task> act)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(BrowserWait);
        while (true)
        {
            await act();
            var until = DateTime.UtcNow.AddSeconds(3);
            while (!page.Url.Contains(part, StringComparison.Ordinal) && DateTime.UtcNow < until)
            {
                await page.WaitForTimeoutAsync(100);
            }

            if (page.Url.Contains(part, StringComparison.Ordinal))
            {
                return;
            }

            Assert.True(DateTime.UtcNow < deadline, $"The address did not get '{part}': {page.Url}");
        }
    }

    /// <summary>
    /// Waits until <paramref name="expression"/> is true on the page. Plain evaluation, polled: Playwright's own
    /// WaitForFunction can need eval, which the admin UI's Content-Security-Policy forbids.
    /// </summary>
    private static async Task WaitUntilAsync(Microsoft.Playwright.IPage page, string expression, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!await page.EvaluateAsync<bool>(expression))
        {
            Assert.True(DateTime.UtcNow < deadline, $"Not true within {timeout.TotalSeconds} s: {expression}");
            await Task.Delay(200, Ct);
        }
    }

    /// <summary>A website on backend A and a route whose backend is down (nothing listens on its port).</summary>
    private sealed class TwoRoutes : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
            new RouteArgs()
                .Add("website", [("http", A.Port)], hosts: ["www.example.com"])
                .Add("dead", [("http", ClosedPort())], hosts: ["dead.example.com"])
                .ToArray();

        private static int ClosedPort()
        {
            var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }
    }

    [Fact]
    public async Task Response_time_percentiles_match_the_request_log()
    {
        await using var gateway = new TwoRoutes();
        await gateway.InitializeAsync();
        for (var i = 0; i < 40; i++)
        {
            await SendAsync(gateway, "www.example.com", $"/slow?ms={i % 10 * 8}"); // 0 to 72 ms
        }

        await gateway.App.Services.GetRequiredService<RequestMetricsWriter>().FlushAsync(all: true, Ct);
        var log = gateway.App.Services.GetRequiredService<FASoft.Waf.Engine.IRequestLogMonitor>();
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (log.Statistics!.Written < 40 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(50, Ct);
        }

        var options = new Microsoft.EntityFrameworkCore.DbContextOptionsBuilder<EventDbContext>()
            .UseSqlite(SqliteRequestLogStore.ConnectionString(new StoragePaths(gateway.DataDirectory, gateway.DataDirectory)))
            .Options;
        await using var db = new EventDbContext(options);
        var latencies = db.RequestEvents.Select(e => e.LatencyMs).AsEnumerable().Order().ToList();
        Assert.Equal(40, latencies.Count);

        var store = gateway.App.Services.GetRequiredService<SqliteMetricsStore>();
        var now = DateTimeOffset.UtcNow;
        var (_, summary) = await store.ReadLatencyAsync(new TrafficQuery(now.AddHours(-1), now.AddMinutes(1), MetricsTier.Minute), Ct);
        Assert.Equal(40, summary.Requests);
        foreach (var (p, value) in new[] { (0.5, summary.P50), (0.95, summary.P95), (0.99, summary.P99) })
        {
            var exact = latencies[(int)Math.Ceiling(p * latencies.Count) - 1];
            Assert.InRange(value!.Value / exact, 1 / 1.12, 1.12);
        }

        // The backend's time is most of it; the gateway adds little.
        Assert.True(summary.GatewayP50 < summary.BackendP50, $"gateway {summary.GatewayP50} ms, backend {summary.BackendP50} ms");

        var html = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h&route=website"));
        Assert.Contains("id=\"perf-latency\"", html, StringComparison.Ordinal);
        Assert.Contains("95th percentile", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_backend_that_is_down_shows_its_errors_and_the_failover_period()
    {
        await using var gateway = new TwoRoutes();
        await gateway.InitializeAsync();
        await SendAsync(gateway, "www.example.com");
        for (var i = 0; i < 3; i++)
        {
            await SendAsync(gateway, "dead.example.com");
        }

        // A failover period that has ended: the gateway's own flush (every few seconds) records the real failover
        // state, which would end a period that is still open at any moment, so the test does not rely on one.
        await gateway.App.Services.GetRequiredService<RequestMetricsWriter>().FlushAsync(all: true, Ct);
        var store = gateway.App.Services.GetRequiredService<SqliteMetricsStore>();
        var since = DateTimeOffset.UtcNow.AddMinutes(-2);
        await store.RecordFailoversAsync([new FASoft.Waf.Core.Routing.RouteFailoverStatus("dead", 1, "http://10.0.0.99:8080/", since)], since.AddSeconds(5), Ct);
        await store.RecordFailoversAsync([], since.AddMinutes(1), Ct);

        var html = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h"));
        Assert.Contains("Failovers in this period", html, StringComparison.Ordinal);
        Assert.Contains("failover 1: http://10.0.0.99:8080/", html, StringComparison.Ordinal);
        Assert.Contains("\"failovers\":[[", html, StringComparison.Ordinal); // drawn as a band on the charts

        // The dead route's backend: three 502s, marked.
        var row = System.Text.RegularExpressions.Regex.Match(html, "<tr class=\"row-warning\">\\s*<td>dead</td>(?<cells>.*?)</tr>", System.Text.RegularExpressions.RegexOptions.Singleline);
        Assert.True(row.Success, "the dead route's backend row");
        var cells = System.Text.RegularExpressions.Regex.Matches(row.Groups["cells"].Value, "<td>(?<v>[^<]*)</td>").Select(m => m.Groups["v"].Value).ToList();
        Assert.Equal(["3", "0", "0", "0", "0", "3", "0", "0"], cells); // requests, 2xx..5xx, 502, 503, 504
    }

    [FactSkippedOnSelfHostedWindows]
    public async Task A_network_can_be_blocked_from_the_page_as_a_new_configuration_version()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await WithTrafficAsync(gateway);
        var before = (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Version;

        var html = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h&sources=network"));
        Assert.Contains("<code>127.0.0.0/24</code>", html, StringComparison.Ordinal);
        Assert.Contains("network=127.0.0.0%2F24", html, StringComparison.Ordinal); // "only this"
        Assert.Contains("q=127.0.0.", html, StringComparison.Ordinal);               // the request log, by prefix
        Assert.Contains("rate-limits/new?source=127.0.0.0%2F24", html, StringComparison.Ordinal);
        var block = System.Text.RegularExpressions.Regex.Match(html, "href=\"(?<url>rules/new\\?source=127.0.0.0%2F24[^\"]*)\"").Groups["url"].Value;
        Assert.NotEmpty(block);

        // The rule editor opens pre-filled; saving it is an ordinary change: a new version, which can be rolled back.
        var form = await gateway.GetPageAsync("/" + block);
        Assert.Contains("127.0.0.0/24", form, StringComparison.Ordinal);
        await gateway.PostAsync("/" + block, "rule-edit", AdminGateway.ScrapeForm(form, "rule-edit"));
        var after = (await gateway.Store.GetLastKnownGoodAsync(Ct))!;
        Assert.Equal(before + 1, after.Version);
        Assert.Contains(after.Configuration.Rules, r => r.Conditions.Any(c => c.Values.Contains("127.0.0.0/24")));
        using (var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{gateway.HttpPort}/")))
        {
            request.Headers.Host = "www.example.com";
            using var response = await gateway.Public.SendAsync(request, Ct);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        Assert.True((await gateway.App.Services.GetRequiredService<IGatewayConfigurationService>().RollbackAsync(before, after.Version, AuditActor.System("test"), Ct)).Succeeded);
        Assert.DoesNotContain((await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration.Rules, r => r.Conditions.Any(c => c.Values.Contains("127.0.0.0/24")));

        // The rate limit editor opens pre-filled too.
        var limit = WebUtility.HtmlDecode(await gateway.GetPageAsync("/rate-limits/new?source=127.0.0.0%2F24"));
        Assert.Contains("limit-127-0-0-0-24", limit, StringComparison.Ordinal);
        Assert.Contains("127.0.0.0/24", limit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_a_country_file_the_sources_can_be_listed_by_country()
    {
        var file = Path.Combine(Path.GetTempPath(), "waf-tests", Guid.NewGuid().ToString("N"), "countries.csv");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        await File.WriteAllTextAsync(file, "127.0.0.0,127.255.255.255,NL\n", Ct);
        try
        {
            await using var gateway = new Gateway($"--Gateway:Metrics:GeoIpFile={file}");
            await gateway.InitializeAsync();
            var history = gateway.App.Services.GetRequiredService<IMetricsHistory>();
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (history.CountrySource is null && DateTime.UtcNow < deadline)
            {
                await Task.Delay(50, Ct); // read in the background at start
            }

            Assert.Equal("countries.csv", history.CountrySource);
            await WithTrafficAsync(gateway);

            var html = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h&sources=country"));
            Assert.Contains("(NL)</th>", html, StringComparison.Ordinal);
            Assert.Contains("country=NL", html, StringComparison.Ordinal);
            Assert.Contains("Countries from countries.csv", html, StringComparison.Ordinal);
            Assert.Contains(">3<", WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h&country=NL")), StringComparison.Ordinal);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Delete(file);
        }
    }

    [FactSkippedOnSelfHostedWindows]
    public async Task Without_a_country_file_countries_are_not_offered()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        var html = await gateway.GetPageAsync("/performance?period=1h");
        Assert.Contains("sources=network", html, StringComparison.Ordinal);
        Assert.DoesNotContain("sources=country", html, StringComparison.Ordinal);
    }

    [FactSkippedOnSelfHostedWindows]
    public async Task A_simulated_attack_shows_a_notice_on_the_dashboard_until_notices_are_switched_off()
    {
        // 90 connections at once from one address: more than the 50 new connections per second the gateway accepts from
        // one address by default (step 72), so this test allows more.
        await using var gateway = new Gateway("--Gateway:Settings:Connections:PerClientNewPerSecond=1000");
        await gateway.InitializeAsync();

        // Two days of history: 1 request a second, nothing bad.
        var store = gateway.App.Services.GetRequiredService<SqliteMetricsStore>();
        await store.InitializeAsync(Ct);
        var thisHour = DateTimeOffset.FromUnixTimeSeconds(MetricsBuckets.Start(MetricsTier.Hour, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={store.DatabasePath}"))
        {
            await connection.OpenAsync(Ct);
            for (var hour = thisHour.AddDays(-2); hour < thisHour; hour = hour.AddHours(1))
            {
                await using var command = connection.CreateCommand();
                command.CommandText = "INSERT INTO TrafficCounts VALUES (2, $start, 1, '', 'website', 0, 3600)";
                command.Parameters.AddWithValue("$start", hour.ToUnixTimeSeconds());
                await command.ExecuteNonQueryAsync(Ct);
            }
        }

        // The attack: 90 requests for a host without a route, at once.
        await Task.WhenAll(Enumerable.Range(0, 90).Select(i => SendAsync(gateway, "unknown.example.com", $"/.env?{i}")));
        await gateway.App.Services.GetRequiredService<RequestMetricsWriter>().FlushAsync(all: true, Ct);
        await Task.Delay(TimeSpan.FromSeconds(6), Ct); // the check leaves out the last seconds (counts are written every few)
        var alerts = gateway.App.Services.GetRequiredService<TrafficAlertService>();
        await alerts.CheckAsync(Ct);

        var dashboard = WebUtility.HtmlDecode(await gateway.GetPageAsync("/"));
        Assert.Contains("Bad traffic: up to", dashboard, StringComparison.Ordinal);
        // "/.env" is caught by attack detection before "no route" applies.
        Assert.Contains("Mostly Blocked by attack detection: path traversal, from 127.0.0.0/24.", dashboard, StringComparison.Ordinal);
        Assert.Contains("Show it on the Performance page", dashboard, StringComparison.Ordinal);
        var performance = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h"));
        Assert.Contains("Notices of unusual traffic", performance, StringComparison.Ordinal);
        Assert.Contains("class=\"running\"", performance, StringComparison.Ordinal);
        Assert.Contains("\"usual\":[[", performance, StringComparison.Ordinal); // the band on the chart

        // Switched off in the settings (a new configuration version): the notice ends at the next check.
        var settings = await gateway.GetPageAsync("/performance/settings");
        var form = AdminGateway.ScrapeForm(settings, "traffic-alerts");
        form.Remove("Model.Enabled");
        await gateway.PostAsync("/performance/settings", "traffic-alerts", form);
        Assert.False((await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration.Settings.TrafficAlerts.Enabled);
        await alerts.CheckAsync(Ct);
        Assert.DoesNotContain("Bad traffic: up to", WebUtility.HtmlDecode(await gateway.GetPageAsync("/")), StringComparison.Ordinal);
        Assert.NotNull(Assert.Single(await alerts.RecentAsync(10, Ct)).End);
    }

    [Fact]
    public async Task The_built_in_dashboards_render_and_their_data_updates_from_the_json_endpoint()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await WithTrafficAsync(gateway);

        // Every view renders, with the view tabs, and the page has the data its script draws and the address it polls.
        var traffic = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?period=1h"));
        Assert.Contains("href=\"performance?view=overview&period=1h\"", traffic, StringComparison.Ordinal);
        foreach (var view in new[] { Dashboards.Overview, Dashboards.Attacks, Dashboards.Backends, Dashboards.Health })
        {
            var html = WebUtility.HtmlDecode(await gateway.GetPageAsync($"/performance?view={view}"));
            Assert.Contains("id=\"dashboard\"", html, StringComparison.Ordinal);
            Assert.Contains($"data-source=\"performance/dashboard.json?view={view}&period=1h\"", html, StringComparison.Ordinal);
            Assert.Contains("data-refresh=\"15\"", html, StringComparison.Ordinal);
            Assert.DoesNotContain("id=\"perf-chart\"", html, StringComparison.Ordinal);
        }

        var overview = WebUtility.HtmlDecode(await gateway.GetPageAsync("/performance?view=overview&period=1h"));
        Assert.Contains("running", overview, StringComparison.Ordinal); // the WAF engine
        Assert.Contains("class=\"dashboard-bar-label\">website<", overview, StringComparison.Ordinal); // the top routes

        using var response = await gateway.Admin.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/dashboard.json?view=overview&period=1h"), Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType!.MediaType);
        Assert.Contains("no-store", response.Headers.CacheControl!.ToString(), StringComparison.Ordinal);
        using var json = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
        var outcome = json.RootElement.GetProperty("charts").GetProperty("by-outcome").GetProperty("lines");
        var total = outcome.EnumerateArray().Sum(l => l.GetProperty("values").EnumerateArray().Sum(v => v.ValueKind == System.Text.Json.JsonValueKind.Number ? v.GetDouble() : 0));
        Assert.True(total > 0, "No requests in the chart.");
        Assert.Equal("ok", json.RootElement.GetProperty("stats").GetProperty("engine").GetProperty("tone").GetString());

        // The gateway samples its own metrics: the health dashboard has the newest values.
        var health = await gateway.Admin.GetStringAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/dashboard.json?view=health"), Ct);
        using var healthJson = System.Text.Json.JsonDocument.Parse(health);
        Assert.NotEqual("–", healthJson.RootElement.GetProperty("stats").GetProperty("memory").GetProperty("value").GetString());

        // The traffic view has no JSON; without a session there is none either.
        using var none = await gateway.Admin.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/dashboard.json"), Ct);
        Assert.Equal(HttpStatusCode.NotFound, none.StatusCode);
        using var anonymous = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
        using var refused = await anonymous.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/dashboard.json?view=overview"), Ct);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
    }

    [Fact]
    public async Task The_page_and_the_export_need_a_session()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        using var anonymous = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });

        using var pageRequest = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance"));
        pageRequest.Headers.Accept.ParseAdd("text/html");
        using var page = await anonymous.SendAsync(pageRequest, Ct);
        Assert.Equal(HttpStatusCode.Redirect, page.StatusCode);
        using var csv = await anonymous.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/export.csv"), Ct);
        Assert.Equal(HttpStatusCode.Unauthorized, csv.StatusCode);
    }

    [Fact]
    public async Task Without_traffic_counts_the_page_says_so()
    {
        await using var gateway = new Gateway("--Gateway:Metrics:Enabled=false");
        await gateway.InitializeAsync();

        Assert.Contains("Gateway:Metrics:Enabled", await gateway.GetPageAsync("/performance"), StringComparison.Ordinal);
        using var csv = await gateway.Admin.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/performance/export.csv"), Ct);
        Assert.Equal(HttpStatusCode.NotFound, csv.StatusCode);
    }
}
