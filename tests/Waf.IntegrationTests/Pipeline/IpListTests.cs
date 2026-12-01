using System.Collections.Concurrent;
using System.Net;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 70: IP reputation lists downloaded from a (fake) list server and used by rules.</summary>
public sealed class IpListTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Admin = AuditActor.System("test");

    /// <summary>A list server: what each URL answers, and what was asked.</summary>
    private sealed class FakeListServer : HttpMessageHandler
    {
        public ConcurrentDictionary<string, Func<HttpRequestMessage, HttpResponseMessage>> Answers { get; } = new(StringComparer.Ordinal);

        public ConcurrentQueue<HttpRequestMessage> Requests { get; } = new();

        public void Serve(string url, string text, string? etag = null) => Answers[url] = request =>
        {
            if (etag is not null && request.Headers.IfNoneMatch.Any(t => t.Tag == etag))
            {
                return new HttpResponseMessage(HttpStatusCode.NotModified);
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(text) };
            if (etag is not null)
            {
                response.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue(etag);
            }

            return response;
        };

        public void Fail(string url, HttpStatusCode status = HttpStatusCode.ServiceUnavailable) =>
            Answers[url] = _ => new HttpResponseMessage(status);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Enqueue(request);
            return Task.FromResult(Answers.TryGetValue(request.RequestUri!.ToString(), out var answer)
                ? answer(request)
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class Gateway(FakeListServer server, string? dataDirectory = null) : GatewayFixture
    {
        public BackendServer A { get; private set; } = null!;

        public HttpClient Public { get; } = new() { Timeout = TimeSpan.FromSeconds(10) };

        public IIpLists Lists => App.Services.GetRequiredService<IIpLists>();

        protected override async ValueTask BeforeStartAsync() => A = await BackendServer.StartAsync("A");

        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs().Add("website", [("http", A.Port)]).ToArray(),
            "--Gateway:Settings:TrustedProxies:0=127.0.0.1",
            .. dataDirectory is null ? Array.Empty<string>() : [$"--Gateway:Storage:DataDirectory={dataDirectory}"],
        ];

        protected override void ConfigureServices(IServiceCollection services) => services.AddSingleton(new IpListHttp(server));

        protected override async ValueTask AfterStopAsync()
        {
            Public.Dispose();
            await A.DisposeAsync();
        }

        /// <summary>A request from <paramref name="client"/> (through the trusted proxy 127.0.0.1).</summary>
        public async Task<HttpStatusCode> SendFromAsync(string client)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"http://127.0.0.1:{HttpPort}/"));
            request.Headers.Add("X-Forwarded-For", client);
            using var response = await Public.SendAsync(request, Ct);
            return response.StatusCode;
        }

        public async Task ApplyBadNetworksPresetAsync()
        {
            var service = App.Services.GetRequiredService<GatewayConfigurationService>();
            var configuration = ConfigurationEditing.Clone((await service.GetActiveAsync(Ct))!.Configuration);
            Presets.Find("block-bad-networks")!.Apply(new PresetFormModel(), configuration);
            Assert.True((await service.ActivateAsync(configuration, Admin, "Block known bad networks.", Ct)).Succeeded);
        }

        public async Task<RequestEvent> LastLogEntryAsync()
        {
            var monitor = App.Services.GetRequiredService<IRequestLogMonitor>();
            var reader = App.Services.GetRequiredService<RequestLogReader>();
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (monitor.Statistics!.Queued > 0 || await reader.GetLatestIdAsync(Ct) == 0)
            {
                Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the request log.");
                await Task.Delay(50, Ct);
            }

            return (await reader.GetAsync(await reader.GetLatestIdAsync(Ct), Ct))!;
        }
    }

    private const string DropUrl = "https://www.spamhaus.org/drop/drop.txt";
    private const string DropText = "; Spamhaus DROP List\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22 ; SBL459831\n";

    /// <summary>Every source of the preset serves something; DROP serves <see cref="DropText"/>.</summary>
    private static FakeListServer ServerWithPresetLists()
    {
        var server = new FakeListServer();
        foreach (var name in Presets.BadNetworkLists)
        {
            server.Serve(IpListCatalog.Find(name)!.Url, "192.0.2.0/24\n");
        }

        server.Serve(DropUrl, DropText, etag: "\"v1\"");
        return server;
    }

    [Fact]
    public async Task The_preset_blocks_an_address_in_a_drop_range_and_the_log_names_the_list()
    {
        var server = ServerWithPresetLists();
        await using var gateway = new Gateway(server);
        await gateway.InitializeAsync();

        await gateway.ApplyBadNetworksPresetAsync();
        Assert.Null(await gateway.Lists.RefreshAsync("spamhaus-drop", Admin, Ct));

        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendFromAsync("1.10.17.1"));
        var entry = await gateway.LastLogEntryAsync();
        Assert.Equal(("Blocked", "block-bad-networks", "Client address on IP list 'spamhaus-drop'"), (entry.Action, entry.RuleName, entry.Detail));

        Assert.Equal(HttpStatusCode.OK, await gateway.SendFromAsync("8.8.8.8"));
        Assert.Equal(HttpStatusCode.OK, await gateway.SendFromAsync("10.1.2.3")); // local addresses are never on these lists
        Assert.Equal(2, gateway.Lists.Status.Single(s => s.Name == "spamhaus-drop").Entries);
    }

    [Fact]
    public async Task A_failing_source_or_an_error_page_keeps_the_last_good_list_and_shows_a_warning()
    {
        var server = ServerWithPresetLists();
        await using var gateway = new Gateway(server);
        await gateway.InitializeAsync();
        await gateway.ApplyBadNetworksPresetAsync();
        Assert.Null(await gateway.Lists.RefreshAsync("spamhaus-drop", Admin, Ct));

        // Unchanged: a conditional request, answered 304.
        Assert.Null(await gateway.Lists.RefreshAsync("spamhaus-drop", Admin, Ct));
        Assert.Contains(server.Requests, r => r.Headers.IfNoneMatch.Any(t => t.Tag == "\"v1\""));

        server.Fail(DropUrl);
        Assert.NotNull(await gateway.Lists.RefreshAsync("spamhaus-drop", Admin, Ct));
        server.Serve(DropUrl, "<html><body>Maintenance</body></html>");
        Assert.Contains("no addresses", await gateway.Lists.RefreshAsync("spamhaus-drop", Admin, Ct), StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendFromAsync("1.10.17.1")); // still the last good list
        var status = gateway.Lists.Status.Single(s => s.Name == "spamhaus-drop");
        Assert.Equal(2, status.Entries);
        Assert.NotNull(status.LastError);
    }

    [Fact]
    public async Task Without_internet_the_gateway_starts_with_the_last_downloaded_lists()
    {
        var dataDirectory = GatewayFixture.NewDataDirectory();
        try
        {
            await using (var first = new Gateway(ServerWithPresetLists(), dataDirectory))
            {
                await first.InitializeAsync();
                await first.ApplyBadNetworksPresetAsync();
                Assert.Null(await first.Lists.RefreshAsync("spamhaus-drop", Admin, Ct));
            }

            var offline = new FakeListServer(); // every URL fails (404)
            await using var second = new Gateway(offline, dataDirectory);
            await second.InitializeAsync();

            Assert.Equal(HttpStatusCode.Forbidden, await second.SendFromAsync("1.10.17.1"));
            Assert.Equal(2, second.Lists.Status.Single(s => s.Name == "spamhaus-drop").Entries);
        }
        finally
        {
            GatewayFixture.DeleteDataDirectory(dataDirectory);
        }
    }
}
