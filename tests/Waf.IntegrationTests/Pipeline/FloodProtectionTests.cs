using System.Net;
using System.Net.Sockets;
using System.Text;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// Step 72 against a real gateway: connection limits per address, the header timeout against slowloris, automatic bans,
/// and the admin listener staying reachable meanwhile.
/// </summary>
public sealed class FloodProtectionTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const int PerClient = 5;
    private const string Attacker = "81.82.83.84"; // public: documentation ranges count as local

    private readonly Gateway _gateway = new();

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class Gateway : GatewayFixture
    {
        public BackendServer A { get; private set; } = null!;

        public HttpClient Public { get; } = new() { Timeout = TimeSpan.FromSeconds(10) };

        protected override async ValueTask BeforeStartAsync() => A = await BackendServer.StartAsync("A");

        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs().Add("website", [("http", A.Port)]).ToArray(),
            $"--Gateway:Settings:Connections:PerClientConnections={PerClient}",
            "--Gateway:Settings:Connections:RequestHeadersTimeoutSeconds=2",
            "--Gateway:Settings:TrustedProxies:0=127.0.0.10",
        ];

        protected override async ValueTask AfterStopAsync()
        {
            Public.Dispose();
            await A.DisposeAsync();
        }
    }

    /// <summary>A TCP connection to the public HTTP port from <paramref name="from"/> (another loopback address is another client).</summary>
    private async Task<Socket> ConnectAsync(string from = "127.0.0.1")
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Parse(from), 0));
        await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, _gateway.HttpPort), Ct);
        return socket;
    }

    /// <summary>Sends a request on <paramref name="socket"/>; the start of the answer, or null when the connection was closed.</summary>
    private static async Task<string?> RequestAsync(Socket socket, string path = "/", params string[] headers)
    {
        var request = $"GET {path} HTTP/1.1\r\nHost: localhost\r\n{string.Concat(headers.Select(h => h + "\r\n"))}Connection: close\r\n\r\n";
        try
        {
            await socket.SendAsync(Encoding.ASCII.GetBytes(request), SocketFlags.None, Ct);
            var buffer = new byte[256];
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            var read = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
            return read == 0 ? null : Encoding.ASCII.GetString(buffer, 0, read);
        }
        catch (SocketException)
        {
            return null; // reset by the gateway
        }
    }

    private async Task AdminAnswersAsync()
    {
        // Generous: a busy CI runner can take seconds for the first admin page; what matters is that it answers at all.
        using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(30) };
        using var response = await client.GetAsync(new Uri($"http://127.0.0.1:{_gateway.AdminPort}/"), Ct);
        Assert.True((int)response.StatusCode < 500, $"The admin listener answered {(int)response.StatusCode}.");
    }

    [Fact]
    public async Task One_address_cannot_open_more_than_its_limit_while_others_and_the_admin_are_served()
    {
        var open = new List<Socket>();
        try
        {
            for (var i = 0; i < PerClient; i++)
            {
                open.Add(await ConnectAsync());
            }

            await Task.Delay(200, Ct); // the server has accepted them

            // Refused: already while connecting (a reset), or at the first request (closed without an answer).
            Socket? extra = null;
            try
            {
                extra = await ConnectAsync();
                Assert.Null(await RequestAsync(extra));
            }
            catch (SocketException)
            {
                // reset while connecting: refused as well
            }
            finally
            {
                extra?.Dispose();
            }

            using var other = await ConnectAsync("127.0.0.2");
            Assert.StartsWith("HTTP/1.1 200", await RequestAsync(other), StringComparison.Ordinal);
            await AdminAnswersAsync();

            var statistics = _gateway.App.Services.GetRequiredService<IBans>().Connections;
            Assert.True(statistics.RefusedPerClient >= 1);
        }
        finally
        {
            open.ForEach(s => s.Dispose());
        }
    }

    [Fact]
    public async Task A_slowloris_client_is_disconnected_after_the_header_timeout()
    {
        using var slow = await ConnectAsync();
        await slow.SendAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\n"), SocketFlags.None, Ct);
        var started = DateTime.UtcNow;

        var buffer = new byte[256];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        int read;
        try
        {
            read = await slow.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
        }
        catch (SocketException)
        {
            read = 0;
        }

        var waited = DateTime.UtcNow - started;
        Assert.True(waited < TimeSpan.FromSeconds(12), $"Still connected after {waited}.");
        Assert.True(read == 0 || Encoding.ASCII.GetString(buffer, 0, read).StartsWith("HTTP/1.1 408", StringComparison.Ordinal));
        await AdminAnswersAsync();
    }

    [Fact]
    public async Task An_address_that_keeps_attacking_is_banned_listed_and_can_be_unbanned()
    {
        // Through the trusted proxy 127.0.0.10, so the attacker is the address in X-Forwarded-For.
        async Task<string?> SendAsync(string path)
        {
            using var socket = await ConnectAsync("127.0.0.10");
            return await RequestAsync(socket, path, $"X-Forwarded-For: {Attacker}");
        }

        for (var i = 0; i < FASoft.Waf.Core.Configuration.AutoBanSettings.DefaultBlockedRequests; i++)
        {
            Assert.StartsWith("HTTP/1.1 403", await SendAsync("/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"), StringComparison.Ordinal);
        }

        // The ban follows the last blocked request right after it is logged, not within it: wait until it is in force.
        var bans = _gateway.App.Services.GetRequiredService<IBans>();
        var banned = DateTime.UtcNow.AddSeconds(15);
        while (bans.Active.Count == 0)
        {
            Assert.True(DateTime.UtcNow < banned, "The attacker was not banned.");
            await Task.Delay(50, Ct);
        }

        // Banned now: even a clean request is refused, and the gateway's other visitors are not.
        Assert.StartsWith("HTTP/1.1 403", await SendAsync("/"), StringComparison.Ordinal);
        using (var other = await ConnectAsync("127.0.0.2"))
        {
            Assert.StartsWith("HTTP/1.1 200", await RequestAsync(other), StringComparison.Ordinal);
        }

        var ban = Assert.Single(bans.Active);
        Assert.Equal(Attacker, ban.Network);
        Assert.Equal(TimeSpan.FromMinutes(30), ban.Until - ban.Since);

        // The copy in bans.db, for wafctl and the next start.
        var store = _gateway.App.Services.GetRequiredService<BanStore>();
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while ((await store.GetActiveAsync(DateTimeOffset.UtcNow, Ct)).Count == 0)
        {
            Assert.True(DateTime.UtcNow < deadline, "The ban was not written to bans.db.");
            await Task.Delay(50, Ct);
        }

        Assert.NotNull(await bans.UnbanAsync(IPAddress.Parse(Attacker), AuditActor.System("test"), Ct));
        Assert.StartsWith("HTTP/1.1 200", await SendAsync("/"), StringComparison.Ordinal);
        Assert.Empty(bans.Active);
        await AdminAnswersAsync();
    }

    [Fact]
    public async Task A_ban_lifted_with_wafctl_is_lifted_in_the_running_gateway()
    {
        var bans = _gateway.App.Services.GetRequiredService<IBans>();
        await bans.BanAsync(IPAddress.Parse(Attacker), TimeSpan.FromHours(1), "test", AuditActor.System("test"), Ct);
        var store = _gateway.App.Services.GetRequiredService<BanStore>();

        Assert.True(await store.MarkRemovedAsync(Attacker, "wafctl", DateTimeOffset.UtcNow, Ct));

        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (bans.Active.Count > 0)
        {
            Assert.True(DateTime.UtcNow < deadline, "The running gateway did not lift the ban.");
            await Task.Delay(100, Ct);
        }
    }
}
