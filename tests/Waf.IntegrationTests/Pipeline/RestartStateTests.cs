using System.Net;
using System.Text.RegularExpressions;
using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Proxy;
using FASoft.Waf.Web;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// Step 73: a gateway is stopped and started again on the same data folder. A visitor signed in to a protected route
/// stays signed in, a client at its rate limit stays limited, a ban stays, and a damaged counter file is ignored.
/// </summary>
public sealed partial class RestartStateTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Password = "a long unrelated passphrase";
    private const string Host = "www.example.com";
    private const string Visitor = "81.82.83.84";

    /// <summary>
    /// Route "website" (/) and a protected route "intranet" (/intranet: anna, 30 minutes idle); a rate limit of 3 requests
    /// per 10 minutes on /limited. Requests come through the trusted proxy 127.0.0.1 with X-Forwarded-For.
    /// </summary>
    private sealed class Gateway(string dataDirectory, int backendPort) : GatewayFixture
    {
        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs()
                .Add("website", [("http", backendPort)], hosts: [Host])
                .Add("intranet", [("http", backendPort)], hosts: [Host], pathPrefix: "/intranet")
                .ToArray(),
            "--Gateway:Routes:1:Access:Enabled=true",
            "--Gateway:Routes:1:Access:Users:0=anna",
            "--Gateway:Routes:1:Access:IdleMinutes=30",
            "--Gateway:RateLimits:0:Name=limited",
            "--Gateway:RateLimits:0:PermitLimit=3",
            "--Gateway:RateLimits:0:WindowSeconds=600",
            "--Gateway:RateLimits:0:Conditions:0:Field=Path",
            "--Gateway:RateLimits:0:Conditions:0:Operator=StartsWith",
            "--Gateway:RateLimits:0:Conditions:0:Values:0=/limited",
            "--Gateway:Settings:TrustedProxies:0=127.0.0.1",
            $"--Gateway:Storage:DataDirectory={dataDirectory}",
        ];

        public async Task CreateAnnaAsync()
        {
            await using (var scope = App.Services.CreateAsyncScope())
            {
                var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
                Assert.True((await users.CreateAsync(new IdentityUser("anna"), Password)).Succeeded);
            }

            await ((IdentityRouteAccess)App.Services.GetRequiredService<IRouteAccessDirectory>()).RebuildAsync();
        }
    }

    /// <summary>A browser with its own cookies, kept across gateways (cookies do not depend on the port).</summary>
    private sealed class Browser : IDisposable
    {
        private readonly HttpClient _client = new(new HttpClientHandler { UseCookies = true, CookieContainer = new CookieContainer(), AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(15),
        };

        public GatewayFixture Gateway { get; set; } = null!;

        public void Dispose() => _client.Dispose();

        public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string pathAndQuery, HttpContent? content = null)
        {
            using var request = new HttpRequestMessage(method, new Uri($"http://127.0.0.1:{Gateway.HttpPort}{pathAndQuery}")) { Content = content };
            request.Headers.Host = Host;
            request.Headers.Accept.ParseAdd("text/html");
            request.Headers.Add("X-Forwarded-For", Visitor);
            return await _client.SendAsync(request, Ct);
        }

        public async Task<HttpStatusCode> StatusAsync(string path)
        {
            using var response = await SendAsync(HttpMethod.Get, path);
            return response.StatusCode;
        }

        public async Task SignInAsync()
        {
            using var page = await SendAsync(HttpMethod.Get, "/.waf/access/sign-in?route=intranet&return=%2Fintranet%2F");
            var html = await page.Content.ReadAsStringAsync(Ct);
            using var signedIn = await SendAsync(HttpMethod.Post, "/.waf/access/sign-in", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["route"] = "intranet", ["return"] = "/intranet/", ["token"] = TokenPattern().Match(html).Groups["token"].Value,
                ["userName"] = "anna", ["password"] = Password, ["idle"] = "30", ["hours"] = string.Empty,
            }));
            Assert.Equal(HttpStatusCode.Found, signedIn.StatusCode);
            Assert.Equal("/intranet/", signedIn.Headers.Location!.OriginalString);
        }
    }

    private static async Task WithFolderAsync(Func<string, BackendServer, Task> test)
    {
        var data = GatewayFixture.NewDataDirectory();
        var backend = await BackendServer.StartAsync("A");
        try
        {
            await test(data, backend);
        }
        finally
        {
            await backend.DisposeAsync();
            GatewayFixture.DeleteDataDirectory(data);
        }
    }

    [Fact]
    public async Task A_sign_in_a_rate_limit_and_a_ban_survive_a_restart()
    {
        await WithFolderAsync(async (data, backend) =>
        {
            using var browser = new Browser();
            await using (var first = new Gateway(data, backend.Port))
            {
                await first.InitializeAsync();
                browser.Gateway = first;
                await first.CreateAnnaAsync();
                await browser.SignInAsync();
                Assert.Equal(HttpStatusCode.OK, await browser.StatusAsync("/intranet/"));

                for (var i = 0; i < 3; i++)
                {
                    Assert.Equal(HttpStatusCode.OK, await browser.StatusAsync("/limited"));
                }

                Assert.Equal(HttpStatusCode.TooManyRequests, await browser.StatusAsync("/limited"));
                await first.App.Services.GetRequiredService<IBans>().BanAsync(IPAddress.Parse("92.93.94.95"), TimeSpan.FromHours(1), "test", AuditActor.System("test"), Ct);
            }

            await using var second = new Gateway(data, backend.Port);
            await second.InitializeAsync();
            browser.Gateway = second;

            Assert.Equal(HttpStatusCode.OK, await browser.StatusAsync("/intranet/")); // no new sign-in
            Assert.Equal(HttpStatusCode.TooManyRequests, await browser.StatusAsync("/limited"));
            Assert.Equal("92.93.94.95", Assert.Single(second.App.Services.GetRequiredService<IBans>().Active).Network);

            // Closing the access ends it in identity.db too: after another restart it is gone.
            var sessions = second.App.Services.GetRequiredService<RouteAccessSessions>();
            Assert.NotNull(sessions.Close(Assert.Single(sessions.List()).Id));
            await second.App.Services.GetRequiredService<StateKeeper>().SaveAsync(final: false, Ct);
            await using var db = second.App.Services.CreateAsyncScope();
            Assert.Empty(db.ServiceProvider.GetRequiredService<AdminIdentityDbContext>().RouteSessions);
        });
    }

    [Fact]
    public async Task A_damaged_counter_file_is_ignored_and_sign_ins_are_not_kept_when_switched_off()
    {
        await WithFolderAsync(async (data, backend) =>
        {
            using var browser = new Browser();
            await using (var first = new Gateway(data, backend.Port))
            {
                await first.InitializeAsync();
                browser.Gateway = first;
                await first.CreateAnnaAsync();
                var service = first.App.Services.GetRequiredService<GatewayConfigurationService>();
                var configuration = ConfigurationEditing.Clone((await service.GetActiveAsync(Ct))!.Configuration);
                configuration.Settings.KeepSignInsAcrossRestarts = false;
                Assert.True((await service.ActivateAsync(configuration, AuditActor.System("test"), "Do not keep sign-ins.", Ct)).Succeeded);
                await browser.SignInAsync();
                Assert.Equal(HttpStatusCode.OK, await browser.StatusAsync("/intranet/"));
            }

            await File.WriteAllBytesAsync(Path.Combine(data, StateKeeper.SnapshotFileName), [1, 2, 3, 4], Ct);

            await using var second = new Gateway(data, backend.Port);
            await second.InitializeAsync();
            browser.Gateway = second;

            Assert.Equal(HttpStatusCode.OK, await browser.StatusAsync("/limited"));
            Assert.Equal(HttpStatusCode.Found, await browser.StatusAsync("/intranet/")); // signed in again
        });
    }

    [GeneratedRegex("""name="token" value="(?<token>[^"]+)""")]
    private static partial Regex TokenPattern();
}
