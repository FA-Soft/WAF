using System.Net;
using System.Text.Json;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Tls;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 76.2: alerts to webhooks (Teams, Slack, JSON), signed with HMAC-SHA256, once per change.</summary>
public sealed class AlertWebhookTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Actor = new("admin", "127.0.0.1", "admin UI");

    private static readonly TimeSpan Arrival = TimeSpan.FromSeconds(10);

    private readonly Gateway _gateway = new();
    private FakeWebhookServer _server = null!;

    public async ValueTask InitializeAsync()
    {
        await _gateway.InitializeAsync();
        _server = await FakeWebhookServer.StartAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await _server.DisposeAsync();
        await _gateway.DisposeAsync();
    }

    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs => new RouteArgs().Add("website", [("http", A.Port)]).ToArray();

        public IAlertWebhooks Webhooks => App.Services.GetRequiredService<IAlertWebhooks>();

        public AlertService Alerts => App.Services.GetRequiredService<AlertService>();
    }

    /// <summary>Adds a webhook to the fake server; returns its id and signing secret.</summary>
    private async Task<(int Id, string Secret)> AddAsync(string format, params string[] alerts)
    {
        var result = await _gateway.Webhooks.SaveAsync(new WebhookInput(0, $"{format} hook", true, _server.Url, format, alerts), Actor, Ct);
        Assert.Empty(result.Problems);
        Assert.NotNull(result.Secret);
        return (result.Id, result.Secret);
    }

    private static void AssertSigned(FakeWebhookServer.Received request, string secret)
    {
        var timestamp = long.Parse(request.Header(WebhookPayloads.TimestampHeader), System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - timestamp, -5, 60);
        Assert.Equal(WebhookPayloads.Signature(secret, timestamp, request.Body), request.Header(WebhookPayloads.SignatureHeader));
        Assert.StartsWith("application/json", request.Header("Content-Type"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fail_closed_and_recovery_each_give_one_signed_slack_message()
    {
        var (_, secret) = await AddAsync("slack", AlertKinds.FailClosed);

        var engines = _gateway.App.Services.GetRequiredService<WafEngineHolder>();
        var engine = engines.Current!;
        engines.MarkUnavailable("Test: the engine failed.");
        var down = await _server.WaitForAsync(r => r.Header(WebhookPayloads.EventHeader) == SecurityEvent.WafUnavailable, Arrival, Ct);
        engines.Activate(engine);
        var up = await _server.WaitForAsync(r => r.Header(WebhookPayloads.EventHeader) == SecurityEvent.WafAvailable, Arrival, Ct);

        AssertSigned(down, secret);
        AssertSigned(up, secret);
        using (var json = JsonDocument.Parse(down.Body))
        {
            Assert.StartsWith(":red_circle: The WAF is unavailable", json.RootElement.GetProperty("text").GetString(), StringComparison.Ordinal);
            Assert.Contains("Test: the engine failed.", down.Text, StringComparison.Ordinal);
        }

        Assert.StartsWith("{\"text\":\":white_check_mark: The WAF is available again", up.Text, StringComparison.Ordinal);

        // Once per change: nothing more, and the URL's key and the secret are in no message.
        await Task.Delay(2000, Ct);
        Assert.Equal(2, _server.Requests.Count);
        Assert.All(_server.Requests, r => Assert.DoesNotContain(secret, r.Text, StringComparison.Ordinal));
        Assert.All(_server.Requests, r => Assert.DoesNotContain("secret-token-xyz", r.Text, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_sign_in_from_a_new_address_and_a_lockout_go_to_teams_once()
    {
        var (_, secret) = await AddAsync("teams", AlertKinds.SignIn);

        await _gateway.AuditLog.RecordAsync(AuditCategory.SignIn, AuditActions.SignedIn, new AuditActor("bea", "198.51.100.7", "remote admin"), "Signed in.", cancellationToken: Ct);
        var first = await _server.WaitForAsync(r => r.Header(WebhookPayloads.EventHeader) == "signin.new-address", Arrival, Ct);
        AssertSigned(first, secret);
        using (var json = JsonDocument.Parse(first.Body))
        {
            var card = json.RootElement.GetProperty("attachments")[0].GetProperty("content");
            Assert.Equal("bea signed in from a new address", card.GetProperty("body")[0].GetProperty("text").GetString());
        }

        // The same address again: no alert. A lockout: an alert.
        await _gateway.AuditLog.RecordAsync(AuditCategory.SignIn, AuditActions.SignedIn, new AuditActor("bea", "198.51.100.7", "remote admin"), "Signed in.", cancellationToken: Ct);
        await _gateway.AuditLog.RecordAsync(AuditCategory.SignIn, AuditActions.LockedOut, new AuditActor("carl", "203.0.113.50", "remote admin"),
            "Account locked out after too many failed sign-ins.", cancellationToken: Ct);
        var locked = await _server.WaitForAsync(r => r.Header(WebhookPayloads.EventHeader) == AuditActions.LockedOut, Arrival, Ct);
        Assert.Contains("Account carl is locked out", locked.Text, StringComparison.Ordinal);

        await Task.Delay(2500, Ct);
        Assert.Single(_server.Requests, r => r.Header(WebhookPayloads.EventHeader) == "signin.new-address");
    }

    [Fact]
    public async Task A_failing_webhook_is_tried_again_with_the_same_delivery_id()
    {
        var (id, _) = await AddAsync("json", AlertKinds.Certificate);
        _server.AnswerNext(503, 503);

        _gateway.Alerts.CertificateFailed("shop.example.test", "The ACME server refused the order.");
        _gateway.Alerts.CertificateFailed("shop.example.test", "The same failure again, at the next attempt."); // reported once a day

        var delivered = await _server.WaitForAsync(r => r.AnsweredWith == 200, TimeSpan.FromSeconds(20), Ct);
        Assert.Equal(3, _server.Requests.Count);
        Assert.Single(_server.Requests.Select(r => r.Header(WebhookPayloads.DeliveryHeader)).Distinct());
        using var json = JsonDocument.Parse(delivered.Body);
        Assert.Equal("certificate.renewal-failed", json.RootElement.GetProperty("alert").GetString());
        Assert.Equal("shop.example.test", json.RootElement.GetProperty("facts").GetProperty("Host").GetString());

        // The server records the answer before the sender counts it: wait for the count.
        var status = _gateway.Webhooks.Status(id)!;
        for (var deadline = DateTime.UtcNow.AddSeconds(5); status.Sent == 0 && DateTime.UtcNow < deadline; status = _gateway.Webhooks.Status(id)!)
        {
            await Task.Delay(50, Ct);
        }

        Assert.Equal((1, 0), (status.Sent, status.Dropped));
        Assert.Null(status.LastError);
        await Task.Delay(1000, Ct);
        Assert.Equal(3, _server.Requests.Count);
    }

    [Fact]
    public async Task Expiring_certificates_and_unusual_traffic_are_reported_once()
    {
        await AddAsync("json", AlertKinds.Certificate, AlertKinds.Traffic);
        var now = DateTime.UtcNow;
        IReadOnlyList<CertificateStatus> statuses =
        [
            new("shop.example.test", CertificateSource.Uploaded, CertificateState.ExpiresSoon, "CN=shop", "AA11", now.AddDays(9.5), null),
            new("www.example.test", CertificateSource.Uploaded, CertificateState.ExpiresSoon, "CN=www", "BB22", now.AddDays(25), null),
        ];

        _gateway.Alerts.CheckCertificates(statuses);
        _gateway.Alerts.CheckCertificates(statuses);
        var expiring = await _server.WaitForAsync(r => r.Header(WebhookPayloads.EventHeader) == "certificate.expiring", Arrival, Ct);
        Assert.Contains("The certificate for shop.example.test expires in 9 days", expiring.Text, StringComparison.Ordinal);

        // Unusual traffic: a notice of the traffic counts that starts, then ends.
        await _gateway.Alerts.CheckNowAsync(Ct); // the notices running now are known
        var metrics = _gateway.App.Services.GetRequiredService<SqliteMetricsStore>();
        await metrics.InitializeAsync(Ct); // metrics.db gets its tables with the first counts; a fresh gateway may have none yet
        var notice = await metrics.OpenAlertAsync(AlertMetric.Bad, DateTimeOffset.UtcNow, 0.5, 42, TrafficKind.AttackBlocked, "SqlInjection", "203.0.113.0/24", Ct);
        await _gateway.Alerts.CheckNowAsync(Ct);
        var unusual = await _server.WaitForAsync(r => r.Header(WebhookPayloads.EventHeader) == "traffic.unusual", Arrival, Ct);
        Assert.Contains("Unusual Bad traffic", unusual.Text, StringComparison.Ordinal);
        Assert.Contains("203.0.113.0/24", unusual.Text, StringComparison.Ordinal);
        await metrics.CloseAlertsAsync(notice, DateTimeOffset.UtcNow, Ct);
        await _gateway.Alerts.CheckNowAsync(Ct);
        await _server.WaitForAsync(r => r.Header(WebhookPayloads.EventHeader) == "traffic.normal", Arrival, Ct);

        await Task.Delay(1000, Ct);
        Assert.Single(_server.Requests, r => r.Header(WebhookPayloads.EventHeader) == "certificate.expiring");
        Assert.DoesNotContain(_server.Requests, r => r.Text.Contains("www.example.test", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_webhook_that_refuses_is_not_retried_and_the_problem_is_shown()
    {
        var (id, _) = await AddAsync("json", AlertKinds.FailClosed);
        _server.AnswerNext(404);

        var test = await _gateway.Webhooks.TestAsync(id, Ct);
        Assert.False(test.Ok);
        Assert.Contains("was not found (404)", test.Message, StringComparison.Ordinal);

        var ok = await _gateway.Webhooks.TestAsync(id, Ct);
        Assert.True(ok.Ok, ok.Message);
        Assert.Equal("alert.test", _server.Requests[^1].Header(WebhookPayloads.EventHeader));

        // Nothing listens: refused, in plain words.
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var result = await _gateway.Webhooks.SaveAsync(new WebhookInput(id, "json hook", true, $"http://127.0.0.1:{port}/x", "json", [AlertKinds.FailClosed]), Actor, Ct);
        Assert.Empty(result.Problems);
        var refused = await _gateway.Webhooks.TestAsync(id, Ct);
        Assert.False(refused.Ok);
        Assert.Contains("refused the connection", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_page_adds_a_webhook_shows_its_secret_once_and_never_its_url()
    {
        var refused = await _gateway.PostAsync("/event-export/webhooks/new", "webhook", new()
        {
            ["name"] = "Teams", ["enabled"] = "true", ["format"] = "teams", ["url"] = "http://teams.example.com/hook",
        });
        Assert.Contains("The webhook was not saved.", refused, StringComparison.Ordinal);
        Assert.Contains("starting with https://", refused, StringComparison.Ordinal);
        Assert.Contains("Choose at least one kind of alert.", refused, StringComparison.Ordinal);

        var saved = await _gateway.PostAsync("/event-export/webhooks/new", "webhook", new()
        {
            ["name"] = "Teams", ["enabled"] = "true", ["format"] = "teams", ["url"] = _server.Url, ["alerts"] = AlertKinds.FailClosed,
        });
        Assert.Contains("Copy it now: it is not shown again.", saved, StringComparison.Ordinal);
        var webhook = Assert.Single(await _gateway.Webhooks.ListAsync(Ct));
        Assert.Equal("127.0.0.1", webhook.UrlHost);
        Assert.DoesNotContain("secret-token-xyz", System.Text.Encoding.UTF8.GetString(webhook.ProtectedUrl), StringComparison.Ordinal);

        var list = await _gateway.GetPageAsync("/event-export");
        var edit = await _gateway.GetPageAsync($"/event-export/webhooks/{webhook.Id}");
        Assert.Contains("Teams", list, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-token-xyz", list + edit, StringComparison.Ordinal);
        Assert.DoesNotContain("Copy it now", edit, StringComparison.Ordinal);

        var audit = await _gateway.AuditLog.ReadAfterAsync(0, 1000, Ct);
        Assert.Contains(audit, e => e.Action == "webhook.added" && !e.Summary.Contains("secret-token-xyz", StringComparison.Ordinal));

        var deleted = await _gateway.PostAsync($"/event-export/webhooks/{webhook.Id}/delete", "webhook-delete", []);
        Assert.Contains("The webhook is deleted.", deleted, StringComparison.Ordinal);
        Assert.Empty(await _gateway.Webhooks.ListAsync(Ct));
    }
}
