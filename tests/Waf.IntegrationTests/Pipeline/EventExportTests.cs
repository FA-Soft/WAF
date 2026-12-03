using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 76 (part 1): events to syslog servers and SIEMs over UDP, TCP and TLS, as JSON and CEF.</summary>
public sealed class EventExportTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Actor = new("admin", "127.0.0.1", "admin UI");

    private static readonly TimeSpan Arrival = TimeSpan.FromSeconds(10);

    /// <summary>Secrets in places the export must never copy: the query string, a cookie and a header.</summary>
    private static readonly string[] Secrets = ["topsecret", "cookiesecret", "headersecret", "<script", "token="];

    private readonly Gateway _gateway = new();

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs().Add("website", [("http", A.Port)]).ToArray(),
            "--Gateway:EventExport:QueueCapacity=20",
        ];

        public IEventExportAdmin Export => App.Services.GetRequiredService<IEventExportAdmin>();

        public async Task<int> AddAsync(string transport, int port, string format = "json", string filter = "blocked", string framing = "octet",
            string ca = "", byte[]? pfx = null, string? password = null, string host = "127.0.0.1")
        {
            var (id, problems) = await Export.SaveAsync(
                new EventExportInput(0, $"{transport}-{format}-{port}", true, host, port, transport, framing, format, filter, ca, pfx, password, false), Actor, Ct);
            Assert.Empty(problems);
            return id;
        }

        /// <summary>A request that attack detection blocks, with secrets in the query string, a cookie and a header.</summary>
        public async Task<HttpStatusCode> AttackAsync()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get,
                new Uri($"http://127.0.0.1:{HttpPort}/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E&token=topsecret"));
            request.Headers.Add("Cookie", "session=cookiesecret");
            request.Headers.Add("Authorization", "Bearer headersecret");
            using var response = await Public.SendAsync(request, Ct);
            return response.StatusCode;
        }

        public async Task<HttpStatusCode> GetAsync(string path)
        {
            using var response = await Public.GetAsync(new Uri($"http://127.0.0.1:{HttpPort}{path}"), Ct);
            return response.StatusCode;
        }
    }

    /// <summary>A self-signed server certificate for 127.0.0.1 and its PEM, to enter as the destination's CA.</summary>
    private static (X509Certificate2 Certificate, string Pem) ServerCertificate()
    {
        var certificate = BackendServer.CreateSelfSignedCertificate();
        return (certificate, certificate.ExportCertificatePem());
    }

    /// <summary>A client certificate (ECDSA, so not only RSA works) as a password-protected PFX file.</summary>
    private static (byte[] Pfx, string Thumbprint) ClientCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=waf-gateway", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], critical: false));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return (certificate.Export(X509ContentType.Pkcs12, "Pfx-Secret-42"), certificate.Thumbprint);
    }

    /// <summary>The body of a syslog message (after the seven header fields).</summary>
    private static string Body(string message)
    {
        var index = 0;
        for (var i = 0; i < 7; i++)
        {
            index = message.IndexOf(' ', index) + 1;
        }

        return message[index..];
    }

    [Fact]
    public async Task A_blocked_request_arrives_over_tls_as_json_within_seconds_without_secrets()
    {
        var (certificate, pem) = ServerCertificate();
        using (certificate)
        {
            await using var server = FakeSyslogServer.Tls(certificate);
            await _gateway.AddAsync("tls", server.Port, ca: pem);

            Assert.Equal(HttpStatusCode.Forbidden, await _gateway.AttackAsync());
            Assert.Equal(HttpStatusCode.OK, await _gateway.GetAsync("/forwarded-not-sent"));

            var message = await server.WaitForAsync(m => m.Contains(" AttackBlocked ", StringComparison.Ordinal), Arrival, Ct);
            Assert.StartsWith("<132>1 ", message, StringComparison.Ordinal);
            using var json = JsonDocument.Parse(Body(message));
            var root = json.RootElement;
            Assert.Equal("request", root.GetProperty("type").GetString());
            Assert.Equal("AttackBlocked", root.GetProperty("event").GetString());
            Assert.Equal(403, root.GetProperty("status").GetInt32());
            Assert.Equal("/search", root.GetProperty("path").GetString());
            Assert.Equal("website", root.GetProperty("route").GetString());
            Assert.Equal("CrossSiteScripting", root.GetProperty("category").GetString());
            Assert.True(root.GetProperty("configVersion").GetInt64() > 0);

            // Only blocked and detected requests: the forwarded one is not sent.
            await Task.Delay(1500, Ct);
            Assert.DoesNotContain(server.Messages, m => m.Contains("forwarded-not-sent", StringComparison.Ordinal));
            Assert.All(server.Messages, m => Assert.All(Secrets, secret => Assert.DoesNotContain(secret, m, StringComparison.OrdinalIgnoreCase)));
        }
    }

    [Fact]
    public async Task Cef_over_udp_and_json_over_tcp_with_one_message_per_line_and_every_request()
    {
        await using var udp = FakeSyslogServer.Udp();
        await using var tcp = FakeSyslogServer.Tcp(newline: true);
        await _gateway.AddAsync("udp", udp.Port, format: "cef");
        await _gateway.AddAsync("tcp", tcp.Port, filter: "all", framing: "newline");

        Assert.Equal(HttpStatusCode.Forbidden, await _gateway.AttackAsync());
        Assert.Equal(HttpStatusCode.OK, await _gateway.GetAsync("/hello"));

        var cef = Body(await udp.WaitForAsync(m => m.Contains("|AttackBlocked|", StringComparison.Ordinal), Arrival, Ct));
        Assert.StartsWith("CEF:0|FA-Soft|WAF Gateway|", cef, StringComparison.Ordinal);
        Assert.Contains("|Attack blocked (CrossSiteScripting)|7|", cef, StringComparison.Ordinal);
        Assert.Contains("request=/search", cef, StringComparison.Ordinal);
        Assert.Contains("cs1=website cs1Label=route", cef, StringComparison.Ordinal);

        await tcp.WaitForAsync(m => m.Contains(" AttackBlocked ", StringComparison.Ordinal), Arrival, Ct);
        var forwarded = await tcp.WaitForAsync(m => m.Contains("\"path\":\"/hello\"", StringComparison.Ordinal), Arrival, Ct);
        Assert.Contains(" Forwarded - {", forwarded, StringComparison.Ordinal);
        Assert.All(udp.Messages.Concat(tcp.Messages), m => Assert.All(Secrets, secret => Assert.DoesNotContain(secret, m, StringComparison.OrdinalIgnoreCase)));
    }

    [Fact]
    public async Task The_gateway_presents_its_client_certificate_and_stores_it_encrypted()
    {
        var (certificate, pem) = ServerCertificate();
        var (pfx, thumbprint) = ClientCertificate();
        using (certificate)
        {
            await using var server = FakeSyslogServer.Tls(certificate, requireClientCertificate: true);
            var id = await _gateway.AddAsync("tls", server.Port, ca: pem, pfx: pfx, password: "Pfx-Secret-42");

            var test = await _gateway.Export.TestAsync(id, Ct);
            Assert.True(test.Ok, test.Message);
            await server.WaitForAsync(m => m.Contains(" export.test ", StringComparison.Ordinal), Arrival, Ct);
            Assert.Equal(thumbprint, server.ClientThumbprint);

            var stored = Assert.Single(await _gateway.Export.ListAsync(Ct));
            Assert.Equal(thumbprint, stored.ClientCertificateThumbprint);
            Assert.NotEmpty(stored.ProtectedClientCertificate);
            Assert.False(stored.ProtectedClientCertificate.AsSpan().SequenceEqual(pfx));
        }
    }

    [Fact]
    public async Task An_untrusted_server_certificate_is_refused_with_the_reason()
    {
        var (certificate, _) = ServerCertificate();
        using (certificate)
        {
            await using var server = FakeSyslogServer.Tls(certificate);
            var id = await _gateway.AddAsync("tls", server.Port);

            var test = await _gateway.Export.TestAsync(id, Ct);

            Assert.False(test.Ok);
            Assert.Contains("not signed by a CA this machine trusts", test.Message, StringComparison.Ordinal);
            Assert.Empty(server.Messages);

            // The queued events fail the same way, and the page shows why.
            Assert.Equal(HttpStatusCode.Forbidden, await _gateway.AttackAsync());
            var deadline = DateTime.UtcNow + Arrival;
            while (_gateway.Export.Status(id)?.LastError is null && DateTime.UtcNow < deadline)
            {
                await Task.Delay(100, Ct);
            }

            Assert.Contains("The server's certificate was refused", _gateway.Export.Status(id)?.LastError, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Security_events_from_the_audit_log_and_the_fail_closed_state_arrive()
    {
        await using var server = FakeSyslogServer.Tcp();
        await _gateway.AddAsync("tcp", server.Port, filter: "security");

        await _gateway.AuditLog.RecordAsync(AuditCategory.SignIn, AuditActions.SignedIn, new AuditActor("bea", "198.51.100.7", "admin UI"),
            "Signed in.", "details that are never sent", Ct);
        var signIn = await server.WaitForAsync(m => m.Contains(" signin.succeeded ", StringComparison.Ordinal), Arrival, Ct);
        using (var json = JsonDocument.Parse(Body(signIn)))
        {
            Assert.Equal("security", json.RootElement.GetProperty("type").GetString());
            Assert.Equal("bea", json.RootElement.GetProperty("user").GetString());
            Assert.Equal("198.51.100.7", json.RootElement.GetProperty("clientIp").GetString());
        }

        Assert.DoesNotContain("never sent", signIn, StringComparison.Ordinal);

        // Saving the destination is itself in the audit log, before the export started: not sent.
        Assert.DoesNotContain(server.Messages, m => m.Contains(" export.added ", StringComparison.Ordinal));

        var engines = _gateway.App.Services.GetRequiredService<WafEngineHolder>();
        var engine = engines.Current!;
        engines.MarkUnavailable("Test: the engine failed.");
        var down = await server.WaitForAsync(m => m.Contains(" waf.unavailable ", StringComparison.Ordinal), Arrival, Ct);
        Assert.StartsWith("<130>1 ", down, StringComparison.Ordinal); // critical
        Assert.Contains("Test: the engine failed.", down, StringComparison.Ordinal);
        engines.Activate(engine);
        await server.WaitForAsync(m => m.Contains(" waf.available ", StringComparison.Ordinal), Arrival, Ct);

        // Security events only: requests are not sent.
        Assert.Equal(HttpStatusCode.Forbidden, await _gateway.AttackAsync());
        await Task.Delay(1500, Ct);
        Assert.DoesNotContain(server.Messages, m => m.Contains("AttackBlocked", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_unreachable_server_never_slows_down_requests_and_dropped_events_are_counted()
    {
        // TEST-NET-1: nothing answers, so connecting takes until the timeout while events keep coming.
        var id = await _gateway.AddAsync("tcp", 514, filter: "all", host: "192.0.2.1");

        var times = new List<TimeSpan>();
        for (var i = 0; i < 100; i++)
        {
            var watch = Stopwatch.StartNew();
            Assert.Equal(HttpStatusCode.OK, await _gateway.GetAsync($"/page-{i}"));
            times.Add(watch.Elapsed);
        }

        // A request that waited for the export would take about the connect timeout (10 s). A busy CI runner can pause
        // one request for a second, so: none near the timeout, and a typical one fast.
        times.Sort();
        Assert.True(times[^1] < FASoft.Waf.Host.Hosting.SyslogSender.ConnectTimeout / 2, $"The slowest request took {times[^1]}.");
        Assert.True(times[times.Count / 2] < TimeSpan.FromMilliseconds(500), $"The median request took {times[times.Count / 2]}.");
        var status = _gateway.Export.Status(id);
        Assert.NotNull(status);
        Assert.True(status.Dropped > 0, $"Dropped: {status.Dropped}, queued: {status.Queued}.");
        Assert.False(status.Connected);

        // The metric counts them too. Read from this gateway's own meter: other gateways of the test run have one of the
        // same name, and a Prometheus scrape would mix them up (one gateway per process in production).
        var meter = _gateway.App.Services.GetRequiredService<WafMeters>().Meter;
        long measured = -1;
        using var listener = new System.Diagnostics.Metrics.MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (ReferenceEquals(instrument.Meter, meter) && instrument.Name == "waf.event_export.dropped")
            {
                l.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((_, value, _, _) => measured = value);
        listener.Start();
        listener.RecordObservableInstruments();
        Assert.True(measured > 0, $"waf.event_export.dropped: {measured}.");
    }

    [Fact]
    public async Task The_page_adds_lists_and_deletes_a_destination_and_checks_the_input()
    {
        var empty = await _gateway.GetPageAsync("/event-export");
        Assert.Contains("No destinations yet", empty, StringComparison.Ordinal);

        var refused = await _gateway.PostAsync("/event-export/new", "event-export", new()
        {
            ["name"] = "Graylog", ["enabled"] = "true", ["host"] = "https://graylog:12201", ["port"] = "0", ["transport"] = "tls",
            ["framing"] = "octet", ["format"] = "json", ["filter"] = "blocked", ["ca"] = "not a certificate",
        });
        Assert.Contains("The destination was not saved.", refused, StringComparison.Ordinal);
        Assert.Contains("without http:// or a port", refused, StringComparison.Ordinal);
        Assert.Contains("Use a port from 1 to 65535.", refused, StringComparison.Ordinal);
        Assert.Contains("could not be read: paste it in PEM form", refused, StringComparison.Ordinal);

        var (pfx, thumbprint) = ClientCertificate();
        var saved = await _gateway.PostMultipartAsync("/event-export/new", "event-export", new()
        {
            ["name"] = "Graylog", ["enabled"] = "true", ["host"] = "graylog.example.com", ["port"] = "6514", ["transport"] = "tls",
            ["framing"] = "octet", ["format"] = "cef", ["filter"] = "security", ["ca"] = string.Empty, ["pfxPassword"] = "Pfx-Secret-42",
        }, "pfx", "client.pfx", pfx);
        Assert.Contains("The destination is saved", saved, StringComparison.Ordinal);
        Assert.Contains("graylog.example.com:6514", saved, StringComparison.Ordinal);

        var destination = Assert.Single(await _gateway.Export.ListAsync(Ct));
        Assert.Equal(thumbprint, destination.ClientCertificateThumbprint);
        var edit = await _gateway.GetPageAsync($"/event-export/{destination.Id}");
        Assert.Contains(thumbprint, edit, StringComparison.Ordinal);
        Assert.DoesNotContain("Pfx-Secret-42", edit, StringComparison.Ordinal);

        var audit = await _gateway.AuditLog.ReadAfterAsync(0, 1000, Ct);
        Assert.Contains(audit, e => e.Action == "export.added" && e.Summary.Contains("Graylog", StringComparison.Ordinal));

        var deleted = await _gateway.PostAsync($"/event-export/{destination.Id}/delete", "event-export-delete", []);
        Assert.Contains("The destination is deleted.", deleted, StringComparison.Ordinal);
        Assert.Empty(await _gateway.Export.ListAsync(Ct));
    }
}
