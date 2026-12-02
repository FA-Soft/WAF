using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Core.Tls;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Proxy;
using FASoft.Waf.Web;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 74, part 1: two gateways on this machine paired as primary and standby.</summary>
public sealed class HighAvailabilityTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly AuditActor Admin = new("admin", "127.0.0.1", "admin UI");

    /// <summary>The key test signature packs are signed with; both gateways trust it.</summary>
    private static readonly ECDsa PackKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private BackendServer _backend = null!;
    private Node _primary = null!;
    private Node _standby = null!;

    /// <summary>A gateway with its own replication port, checking its peer every second.</summary>
    private sealed class Node(string name, int backendPort) : GatewayFixture
    {
        public int HaPort { get; } = FreePort();

        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs().Add("website", [("http", backendPort)]).ToArray(),
            $"--Gateway:HighAvailability:Port={HaPort}",
            $"--Gateway:HighAvailability:NodeName={name}",
            "--Gateway:HighAvailability:CheckIntervalSeconds=1",
        ];

        protected override void ConfigureServices(IServiceCollection services) =>
            services.AddSingleton(new TrustedSignatureKeys(new Dictionary<string, byte[]> { ["test-key"] = PackKey.ExportSubjectPublicKeyInfo() }));

        public IHighAvailability Ha => App.Services.GetRequiredService<IHighAvailability>();

        public GatewayConfigurationService Configurations => App.Services.GetRequiredService<GatewayConfigurationService>();

        public ConfigurationStore Store => App.Services.GetRequiredService<ConfigurationStore>();

        public Task CheckAsync() => App.Services.GetRequiredService<HighAvailabilityService>().CheckAsync(Ct);

        public async Task<HttpStatusCode> GetAsync(string path)
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            using var response = await client.GetAsync(new Uri($"http://127.0.0.1:{HttpPort}{path}"), Ct);
            return response.StatusCode;
        }

        public async Task<ActivationResult> BlockAsync(string path, AuditActor actor)
        {
            var configuration = ConfigurationEditing.Clone((await Store.GetLastKnownGoodAsync(Ct))!.Configuration);
            configuration.Rules.Add(new WafRule
            {
                Name = "block" + path.Replace('/', '-'),
                Conditions = { new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = { path } } },
            });
            return await Configurations.ActivateAsync(configuration, actor, $"Block {path}.", Ct);
        }
    }

    public async ValueTask InitializeAsync()
    {
        _backend = await BackendServer.StartAsync("A");
        _primary = new Node("gw-a", _backend.Port);
        _standby = new Node("gw-b", _backend.Port);
        await _primary.InitializeAsync();
        await _standby.InitializeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await _standby.DisposeAsync();
        await _primary.DisposeAsync();
        await _backend.DisposeAsync();
    }

    private async Task PairAsync()
    {
        var (code, _) = await _primary.Ha.StartPairingAsync(Admin, Ct);
        Assert.Null(await _standby.Ha.JoinAsync($"127.0.0.1:{_primary.HaPort}", code.ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal), Admin, Ct));
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> condition, TimeSpan within, string what)
    {
        var deadline = DateTime.UtcNow + within;
        while (!await condition())
        {
            Assert.True(DateTime.UtcNow < deadline, what);
            await Task.Delay(100, Ct);
        }
    }

    [Fact]
    public async Task A_change_on_the_primary_is_active_on_the_standby_within_10_seconds()
    {
        await PairAsync();
        Assert.Equal((HaRole.Primary, "gw-b"), (_primary.Ha.Status.Role, _primary.Ha.Status.Peer!.Name));
        Assert.Equal((HaRole.Standby, "gw-a"), (_standby.Ha.Status.Role, _standby.Ha.Status.Peer!.Name));

        Assert.True((await _primary.BlockAsync("/secret", Admin)).Succeeded);
        var started = DateTime.UtcNow;
        await WaitUntilAsync(async () => await _standby.GetAsync("/secret") == HttpStatusCode.Forbidden, TimeSpan.FromSeconds(10),
            "The standby did not take over the change within 10 seconds.");
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(10));

        // The same configuration (the version is recorded right after the engine is swapped).
        var primary = (await _primary.Store.GetLastKnownGoodAsync(Ct))!;
        await WaitUntilAsync(async () => (await _standby.Store.GetLastKnownGoodAsync(Ct))!.Sha256 == primary.Sha256, TimeSpan.FromSeconds(5),
            "The standby does not run the primary's configuration.");
        var standby = (await _standby.Store.GetLastKnownGoodAsync(Ct))!;
        Assert.Contains("of gw-a", standby.Comment, StringComparison.Ordinal);
        await WaitUntilAsync(() => Task.FromResult(_standby.Ha.Status.InSync), TimeSpan.FromSeconds(5), "The standby does not report being in sync.");

        // The primary's audit entries are copied to the standby.
        var audit = _standby.App.Services.GetRequiredService<AuditLogStore>();
        await WaitUntilAsync(async () => (await audit.ReadAfterAsync(0, 1000, Ct)).Any(e => e.Action == AuditActions.HaPairingStarted && e.Source == "gw-a (primary)"),
            TimeSpan.FromSeconds(5), "The primary's audit entries were not copied.");
    }

    [Fact]
    public async Task Certificates_accounts_two_factor_keys_and_settings_arrive_on_the_standby_encrypted_with_its_own_keys()
    {
        await PairAsync();

        // On the primary: an uploaded certificate in use, a user with a password and two-factor sign-in, an AI key.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=shop.pair.test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("shop.pair.test");
        request.CertificateExtensions.Add(names.Build());
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var certificate = CertificateFiles.LoadPfx(created.Export(X509ContentType.Pkcs12));
        var (stored, _) = await _primary.App.Services.GetRequiredService<CertificateStore>().AddAsync(certificate, "admin", Ct);
        var configuration = ConfigurationEditing.Clone((await _primary.Store.GetLastKnownGoodAsync(Ct))!.Configuration);
        configuration.Certificates.Add(new CertificateBinding { HostName = "shop.pair.test", Source = CertificateSource.Uploaded, Thumbprint = stored.Thumbprint });
        Assert.True((await _primary.Configurations.ActivateAsync(configuration, Admin, "Use the shop certificate.", Ct)).Succeeded);

        string authenticatorKey;
        await using (var scope = _primary.App.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            var bea = new IdentityUser("bea");
            Assert.True((await users.CreateAsync(bea, "a long unrelated passphrase")).Succeeded);
            Assert.True((await users.ResetAuthenticatorKeyAsync(bea)).Succeeded);
            Assert.True((await users.SetTwoFactorEnabledAsync(bea, true)).Succeeded);
            authenticatorKey = (await users.GetAuthenticatorKeyAsync(bea))!;
        }

        await _primary.App.Services.GetRequiredService<AiSettingsStore>().SaveAsync("anthropic", "sk-test-secret", "admin", Ct);

        // An event export destination with a client certificate (step 76).
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var clientCertificate = new CertificateRequest("CN=waf-gateway", clientKey, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var clientPfx = clientCertificate.Export(X509ContentType.Pkcs12);
        await _primary.App.Services.GetRequiredService<EventExportStore>().SaveAsync(
            new EventExportDestination { Name = "SIEM", Host = "siem.pair.test", Port = 6514, Transport = "tls" }, (clientPfx, "AB12", DateTime.UtcNow.AddDays(1)), false,
            "admin", Ct);
        var (_, webhookSecret) = await _primary.App.Services.GetRequiredService<WebhookStore>().SaveAsync(
            new WebhookDestination { Name = "Teams", Format = "teams", Alerts = "fail-closed", UrlHost = "example.webhook.office.com" },
            "https://example.webhook.office.com/webhookb2/key-xyz", "admin", Ct);

        // On the standby, within a few checks: the certificate is stored with its own keys and served.
        var standbyCertificates = _standby.App.Services.GetRequiredService<CertificateStore>();
        await WaitUntilAsync(async () => await standbyCertificates.LoadAsync(stored.Thumbprint, Ct) is not null, TimeSpan.FromSeconds(15),
            "The certificate did not arrive on the standby.");
        var selector = _standby.App.Services.GetRequiredService<IServerCertificateSelector>();
        await WaitUntilAsync(() => Task.FromResult(selector.SelectCertificate("shop.pair.test") is not null), TimeSpan.FromSeconds(15),
            "The standby does not serve the certificate.");

        // The user arrives with her password hash and two-factor key (a copy made in between may still lack them).
        await WaitUntilAsync(async () =>
        {
            await using var scope = _standby.App.Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            return await users.FindByNameAsync("bea") is { } bea && await users.GetTwoFactorEnabledAsync(bea)
                && await users.GetAuthenticatorKeyAsync(bea) == authenticatorKey;
        }, TimeSpan.FromSeconds(15), "The user and her two-factor key did not arrive.");
        await using (var scope = _standby.App.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            Assert.True(await users.CheckPasswordAsync((await users.FindByNameAsync("bea"))!, "a long unrelated passphrase"));
        }

        var standbyAi = _standby.App.Services.GetRequiredService<AiSettingsStore>();
        await WaitUntilAsync(async () => await standbyAi.GetKeyAsync(Ct) is not null, TimeSpan.FromSeconds(15), "The AI key did not arrive.");
        Assert.Equal(("anthropic", "sk-test-secret"), await standbyAi.GetKeyAsync(Ct));

        // The export destination arrives with its client certificate, encrypted with the standby's keys, and is active there.
        var standbyExport = _standby.App.Services.GetRequiredService<EventExportStore>();
        await WaitUntilAsync(async () => (await standbyExport.ListAsync(Ct)).Count == 1, TimeSpan.FromSeconds(15), "The event export destination did not arrive.");
        var copied = Assert.Single(await standbyExport.ListAsync(Ct));
        Assert.Equal(("SIEM", "AB12"), (copied.Name, copied.ClientCertificateThumbprint));
        Assert.Equal(clientPfx, standbyExport.ClientCertificate(copied));
        var primaryCopy = Assert.Single(await _primary.App.Services.GetRequiredService<EventExportStore>().ListAsync(Ct));
        Assert.NotEqual(primaryCopy.ProtectedClientCertificate, copied.ProtectedClientCertificate);
        var standbyStatus = _standby.App.Services.GetRequiredService<FASoft.Waf.Web.IEventExportAdmin>();
        await WaitUntilAsync(() => Task.FromResult(standbyStatus.Status(copied.Id) is not null), TimeSpan.FromSeconds(15),
            "The standby does not send to the copied destination.");

        // The alert webhook arrives with its URL and secret, encrypted with the standby's keys (step 76.2).
        var standbyWebhooks = _standby.App.Services.GetRequiredService<WebhookStore>();
        await WaitUntilAsync(async () => (await standbyWebhooks.ListAsync(Ct)).Count == 1, TimeSpan.FromSeconds(15), "The alert webhook did not arrive.");
        var webhook = Assert.Single(await standbyWebhooks.ListAsync(Ct));
        Assert.Equal(("https://example.webhook.office.com/webhookb2/key-xyz", webhookSecret), standbyWebhooks.Open(webhook));
        Assert.NotEqual(Assert.Single(await _primary.App.Services.GetRequiredService<WebhookStore>().ListAsync(Ct)).ProtectedUrl, webhook.ProtectedUrl);

        // Encrypted with the standby's own keys: the primary's copy of the certificate is not the standby's.
        await using var primaryDb = await HaSecrets.Factory(_primary.App.Services.GetRequiredService<StoragePaths>()).CreateDbContextAsync(Ct);
        await using var standbyDb = await HaSecrets.Factory(_standby.App.Services.GetRequiredService<StoragePaths>()).CreateDbContextAsync(Ct);
        Assert.NotEqual(
            primaryDb.StoredCertificates.Single(c => c.Thumbprint == stored.Thumbprint).ProtectedPfx,
            standbyDb.StoredCertificates.Single(c => c.Thumbprint == stored.Thumbprint).ProtectedPfx);

        var audit = _standby.App.Services.GetRequiredService<AuditLogStore>();
        Assert.Contains(await audit.ReadAfterAsync(0, 1000, Ct), e => e.Action == AuditActions.HaSecretsCopied);
    }

    [Fact]
    public async Task Sign_in_sessions_bans_signature_packs_and_ip_lists_arrive_on_the_standby()
    {
        await PairAsync();

        // An IP list subscription (configuration) and its downloaded entries (lists.db), only on the primary.
        var configuration = ConfigurationEditing.Clone((await _primary.Store.GetLastKnownGoodAsync(Ct))!.Configuration);
        configuration.IpLists.Add(new IpListSubscription { Name = "my-list", Url = "https://lists.example.test/bad.txt" });
        Assert.True((await _primary.Configurations.ActivateAsync(configuration, Admin, "Subscribe to my-list.", Ct)).Succeeded);
        await _primary.App.Services.GetRequiredService<IpListCache>().SaveAsync(
            "my-list", "https://lists.example.test/bad.txt", "92.93.94.0/24", null, null, DateTimeOffset.UtcNow, Ct);

        // A signed-in visitor of a protected route, a ban and a signature pack on the primary.
        var token = _primary.App.Services.GetRequiredService<RouteAccessSessions>().Start("intranet", "user-1", "stamp-1", 30, 0);
        await _primary.App.Services.GetRequiredService<IBans>().BanAsync(IPAddress.Parse("81.82.83.84"), TimeSpan.FromHours(1), "test", Admin, Ct);
        var pack = SignaturePack.Sign(new SignaturePackContent
        {
            Version = "2026.12.02.1",
            Published = DateTimeOffset.UtcNow,
            MinimumGatewayVersion = "0.1",
            Changelog = "Test pack.",
            Signatures = [new PackSignatureDefinition { Id = "pack-pair-test", Pattern = "zz-pair-test-zz", Description = "Pair test.", Urgent = true }],
        }, PackKey, "test-key");
        Assert.True((await _primary.App.Services.GetRequiredService<ISignaturePacks>().ImportAsync(pack, Admin, Ct)).Succeeded);

        // On the standby, within a few checks.
        var sessions = _standby.App.Services.GetRequiredService<RouteAccessSessions>();
        await WaitUntilAsync(() => Task.FromResult(sessions.List(route: "intranet").Count == 1), TimeSpan.FromSeconds(15), "The sign-in session did not arrive.");
        Assert.Equal(
            _primary.App.Services.GetRequiredService<RouteAccessSessions>().List().Single().Id,
            Assert.Single(sessions.List(userId: "user-1")).Id);

        var bans = _standby.App.Services.GetRequiredService<BanList>();
        await WaitUntilAsync(() => Task.FromResult(bans.Find(IPAddress.Parse("81.82.83.84")) is not null), TimeSpan.FromSeconds(15), "The ban did not arrive.");

        var packs = _standby.App.Services.GetRequiredService<ISignaturePacks>();
        await WaitUntilAsync(async () => (await packs.GetHistoryAsync(Ct)).Any(p => p.Version == "2026.12.02.1"), TimeSpan.FromSeconds(15),
            "The signature pack did not arrive.");

        var lists = _standby.App.Services.GetRequiredService<IIpLists>();
        await WaitUntilAsync(() => Task.FromResult(lists.Status.Any(l => l.Name == "my-list" && l.Entries == 1)), TimeSpan.FromSeconds(15),
            "The IP list did not arrive.");

        // A lifted ban and an ended session are lifted and ended there too.
        await _primary.App.Services.GetRequiredService<IBans>().UnbanAsync(IPAddress.Parse("81.82.83.84"), Admin, Ct);
        _primary.App.Services.GetRequiredService<RouteAccessSessions>().End(token);
        await WaitUntilAsync(() => Task.FromResult(bans.Find(IPAddress.Parse("81.82.83.84")) is null && sessions.List().Count == 0),
            TimeSpan.FromSeconds(15), "The lifted ban or the ended session is still on the standby.");
    }

    [Fact]
    public async Task The_standby_refuses_changes_of_its_own_until_it_is_promoted()
    {
        await PairAsync();

        var refused = await _standby.BlockAsync("/local", Admin);
        Assert.False(refused.Succeeded);
        Assert.Contains("standby of gw-a", Assert.Single(refused.Errors), StringComparison.Ordinal);

        await _standby.Ha.PromoteAsync(Admin, Ct);
        Assert.Equal(HaRole.Primary, _standby.Ha.Status.Role);
        Assert.True((await _standby.BlockAsync("/local", Admin)).Succeeded);

        // Split brain: both act as primary; the one with the older configuration (gw-a) refuses changes.
        await _primary.CheckAsync();
        await _standby.CheckAsync();
        Assert.True(_primary.Ha.Status.SplitBrain);
        var older = await _primary.BlockAsync("/other", Admin);
        Assert.False(older.Succeeded);
        Assert.Contains("Both gateways act as primary", Assert.Single(older.Errors), StringComparison.Ordinal);
        Assert.True((await _standby.BlockAsync("/newer", Admin)).Succeeded);

        // Made the standby again, gw-a follows gw-b.
        await _primary.Ha.DemoteAsync(Admin, Ct);
        await WaitUntilAsync(async () => await _primary.GetAsync("/newer") == HttpStatusCode.Forbidden, TimeSpan.FromSeconds(10),
            "The former primary did not follow the new one.");
    }

    [Fact]
    public async Task The_replication_port_refuses_anything_without_the_paired_certificate()
    {
        await PairAsync();
        var address = new Uri($"https://127.0.0.1:{_primary.HaPort}/ha/v1/state");

        // No client certificate, and a certificate of another gateway: the TLS handshake fails.
        using var anonymous = Client(null);
        await Assert.ThrowsAsync<HttpRequestException>(() => anonymous.GetAsync(address, Ct));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = new CertificateRequest("CN=intruder", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var stranger = Client(X509CertificateLoader.LoadPkcs12(other.Export(X509ContentType.Pkcs12), null));
        await Assert.ThrowsAsync<HttpRequestException>(() => stranger.GetAsync(address, Ct));

        static HttpClient Client(X509Certificate2? certificate)
        {
            var handler = new SocketsHttpHandler();
            handler.SslOptions.RemoteCertificateValidationCallback = (_, server, _, _) => server is not null;
            if (certificate is not null)
            {
                handler.SslOptions.ClientCertificates = [certificate];
            }

            return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        }
    }

    [Fact]
    public async Task A_wrong_or_used_pairing_code_pairs_nothing()
    {
        var (code, _) = await _primary.Ha.StartPairingAsync(Admin, Ct);

        Assert.NotNull(await _standby.Ha.JoinAsync($"127.0.0.1:{_primary.HaPort}", "AAAA-BBBB-CCCC-DDDD", Admin, Ct));
        Assert.Equal(HaRole.Alone, _standby.Ha.Status.Role);
        Assert.Null(_primary.Ha.Status.Peer);

        Assert.Null(await _standby.Ha.JoinAsync($"127.0.0.1:{_primary.HaPort}", code, Admin, Ct));
        await _standby.Ha.UnpairAsync(Admin, Ct);
        await WaitUntilAsync(() => Task.FromResult(_primary.Ha.Status.Peer is null), TimeSpan.FromSeconds(5), "The primary did not end the pairing too.");
        Assert.NotNull(await _standby.Ha.JoinAsync($"127.0.0.1:{_primary.HaPort}", code, Admin, Ct)); // used once
    }

    [Fact]
    public async Task Wafctl_ha_promote_is_taken_over_by_the_running_standby()
    {
        await PairAsync();
        var state = HaState.Read(_standby.DataDirectory);

        (state with { Role = HaRole.Primary, PrimarySince = DateTimeOffset.UtcNow }).Write(_standby.DataDirectory);
        await _standby.CheckAsync();

        Assert.Equal(HaRole.Primary, _standby.Ha.Status.Role);
        Assert.True((await _standby.BlockAsync("/promoted", Admin)).Succeeded);
    }
}
