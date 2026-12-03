using System.Net;
using System.Security.Cryptography;
using FASoft.Waf.Cli;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 69: custom signatures from the admin UI, and signature packs installed, refused and rolled back.</summary>
public sealed class SignatureTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The key the test packs are signed with; the gateway trusts it instead of FA-Soft's.</summary>
    private static readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private const string KeyId = "test-key";

    private sealed class Gateway : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs => new RouteArgs().Add("website", [("http", A.Port)]).ToArray();

        protected override void ConfigureServices(IServiceCollection services) =>
            services.AddSingleton(new TrustedSignatureKeys(new Dictionary<string, byte[]> { [KeyId] = Key.ExportSubjectPublicKeyInfo() }));

        public ISignaturePacks Packs => App.Services.GetRequiredService<ISignaturePacks>();
    }

    private static async Task<Gateway> StartAsync()
    {
        var gateway = new Gateway();
        await gateway.InitializeAsync();
        return gateway;
    }

    private static byte[] Pack(string version, params PackSignatureDefinition[] signatures) => SignaturePack.Sign(new SignaturePackContent
    {
        Version = version,
        Published = DateTimeOffset.UtcNow,
        MinimumGatewayVersion = "0.1",
        Changelog = $"Pack {version}.",
        Signatures = signatures,
    }, Key, KeyId);

    private static readonly PackSignatureDefinition NewAttack = new() { Id = "pack-new-attack", Pattern = "zz-new-attack-zz", Description = "New attack." };
    private static readonly PackSignatureDefinition Urgent = new() { Id = "pack-urgent", Pattern = "zz-urgent-zz", Description = "Exploited now.", Urgent = true };
    private static readonly PackSignatureDefinition Second = new() { Id = "pack-second", Pattern = "zz-second-zz", Description = "Second pack.", Urgent = true };

    private static readonly AuditActor Admin = AuditActor.System("test");

    [Fact]
    public async Task A_pack_is_installed_new_signatures_log_first_and_a_bad_pack_changes_nothing()
    {
        await using var gateway = await StartAsync();

        var installed = await gateway.Packs.ImportAsync(Pack("2026.12.1", NewAttack, Urgent), Admin, Ct);
        Assert.True(installed.Succeeded, installed.Message);
        Assert.Equal(("2026.12.1", 2, 1), (gateway.Packs.Status.Version, gateway.Packs.Status.SignatureCount, gateway.Packs.Status.InTestMode));

        Assert.Equal(HttpStatusCode.OK, await gateway.SendAsync("/?q=zz-new-attack-zz")); // test period: logged, not blocked
        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendAsync("/?q=zz-urgent-zz")); // urgent: blocks at once

        // A pack changed after signing, and one signed by someone else, are refused: the signatures stay as they were.
        var tampered = System.Text.Encoding.UTF8.GetString(Pack("2026.12.9", Second)).Replace("\"Signature\": \"", "\"Signature\": \"AA", StringComparison.Ordinal);
        var refused = await gateway.Packs.ImportAsync(System.Text.Encoding.UTF8.GetBytes(tampered), Admin, Ct);
        Assert.False(refused.Succeeded);
        using (var other = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var foreign = SignaturePack.Sign(new SignaturePackContent { Version = "2026.12.9", MinimumGatewayVersion = "0.1", Signatures = [Second] }, other, KeyId);
            Assert.False((await gateway.Packs.ImportAsync(foreign, Admin, Ct)).Succeeded);
        }

        Assert.Equal("2026.12.1", gateway.Packs.Status.Version);
        Assert.Equal(HttpStatusCode.OK, await gateway.SendAsync("/?q=zz-second-zz"));
        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendAsync("/?q=zz-urgent-zz"));

        // A newer pack: a signature already known keeps its test period; the new urgent one blocks.
        Assert.True((await gateway.Packs.ImportAsync(Pack("2026.12.2", NewAttack, Second), Admin, Ct)).Succeeded);
        Assert.Equal((1, "2026.12.2"), (gateway.Packs.Status.InTestMode, gateway.Packs.Status.Version));
        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendAsync("/?q=zz-second-zz"));

        // Back to the previous pack.
        Assert.True((await gateway.Packs.RollbackAsync(Admin, Ct)).Succeeded);
        Assert.Equal("2026.12.1", gateway.Packs.Status.Version);
        Assert.Equal(HttpStatusCode.OK, await gateway.SendAsync("/?q=zz-second-zz"));

        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter(), null, null, 50, Ct);
        Assert.Equal(3, audit.Items.Count(e => e.Action == SignaturePackService.AuditAction));
        Assert.Equal(2, audit.Items.Count(e => e.Action == SignaturePackService.RefusedAuditAction));
    }

    [Fact]
    public async Task Wafctl_shows_the_pack_and_rolls_back_and_the_running_gateway_follows()
    {
        await using var gateway = await StartAsync();
        Assert.True((await gateway.Packs.ImportAsync(Pack("2026.12.1", NewAttack), Admin, Ct)).Succeeded);
        Assert.True((await gateway.Packs.ImportAsync(Pack("2026.12.2", NewAttack, Second), Admin, Ct)).Succeeded);
        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendAsync("/?q=zz-second-zz"));

        var status = await WafCtlAsync(gateway.DataDirectory, "signatures", "status");
        Assert.Equal(0, status.ExitCode);
        Assert.Contains("Installed signature pack: 2026.12.2", status.Output, StringComparison.Ordinal);

        var rollback = await WafCtlAsync(gateway.DataDirectory, "signatures", "rollback");
        Assert.Equal(0, rollback.ExitCode);
        Assert.Contains("2026.12.1 active again", rollback.Output, StringComparison.Ordinal);

        // The gateway checks config.db every 10 seconds; its status shows the pack a moment before the engine with the
        // pack's signatures is active, so wait for the request itself to pass.
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (gateway.Packs.Status.Version != "2026.12.1" || await gateway.SendAsync("/?q=zz-second-zz") != HttpStatusCode.OK)
        {
            Assert.True(DateTime.UtcNow < deadline, "The running gateway did not pick up the rollback.");
            await Task.Delay(200, Ct);
        }
    }

    [Fact]
    public async Task Wafctl_signs_a_pack_that_verifies()
    {
        var folder = Path.Combine(Path.GetTempPath(), "waf-sign-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var source = Path.Combine(folder, "pack.json");
            var keyFile = Path.Combine(folder, "key.pem");
            var output = Path.Combine(folder, "signatures.json");
            await File.WriteAllTextAsync(source, """{ "Version": "2026.12.3", "MinimumGatewayVersion": "0.1", "Changelog": "Test.", "Signatures": [ { "Id": "pack-x", "Pattern": "zz-x-zz", "Description": "X." } ] }""", Ct);
            await File.WriteAllTextAsync(keyFile, Key.ExportPkcs8PrivateKeyPem(), Ct);

            var result = await RunWafCtlAsync(["signatures", "sign", "--input", source, "--key", keyFile, "--key-id", KeyId, "--output", output]);

            Assert.Equal(0, result.ExitCode);
            var (pack, error) = SignaturePack.Verify(await File.ReadAllBytesAsync(output, Ct), new Dictionary<string, byte[]> { [KeyId] = Key.ExportSubjectPublicKeyInfo() });
            Assert.Null(error);
            Assert.Equal("pack-x", pack!.Content.Signatures.Single().Id);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task A_custom_signature_from_the_admin_ui_blocks_within_seconds_and_a_built_in_one_can_be_switched_off()
    {
        await using var gateway = await StartAsync();
        Assert.Equal(HttpStatusCode.OK, await gateway.SendAsync("/?q=zz-custom-zz"));

        var page = await gateway.GetPageAsync("/signatures/custom/new");
        var fields = AdminGateway.ScrapeForm(page, "custom-signature-edit");
        fields["Model.Id"] = "custom-test-attack";
        fields["Model.Pattern"] = "zz-custom-zz";
        fields["Model.Sample"] = "?q=zz-custom-zz";
        fields["intent"] = "try";
        var tried = await gateway.PostAsync("/signatures/custom/new", "custom-signature-edit", fields);
        Assert.Contains("The pattern matches the sample.", tried, StringComparison.Ordinal);
        Assert.Empty((await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration.Settings.AttackDetection.CustomSignatures); // trying saves nothing

        fields["intent"] = "save";
        await gateway.PostAsync("/signatures/custom/new", "custom-signature-edit", fields);
        Assert.Equal("custom-test-attack", Assert.Single((await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration.Settings.AttackDetection.CustomSignatures).Id);
        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendAsync("/?q=zz-custom-zz"));

        var signatures = await gateway.GetPageAsync("/signatures");
        Assert.Contains("custom-test-attack", signatures, StringComparison.Ordinal);
        Assert.Contains("xss-script-tag", signatures, StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.Forbidden, await gateway.SendAsync("/?q=%27%20or%20%27a%27%3D%27a"));
        await gateway.PostAsync("/signatures", "signature-toggle-sqli-quoted-tautology", []);
        Assert.Contains("sqli-quoted-tautology", (await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration.Settings.AttackDetection.DisabledSignatures);
        Assert.Equal(HttpStatusCode.OK, await gateway.SendAsync("/?q=%27%20or%20%27a%27%3D%27a"));
    }

    [Fact]
    public async Task An_invalid_pattern_is_explained_and_not_saved()
    {
        await using var gateway = await StartAsync();
        var page = await gateway.GetPageAsync("/signatures/custom/new");
        var fields = AdminGateway.ScrapeForm(page, "custom-signature-edit");
        fields["Model.Id"] = "custom-bad";
        fields["Model.Pattern"] = "(a)\\1";
        fields["intent"] = "save";

        var html = await gateway.PostAsync("/signatures/custom/new", "custom-signature-edit", fields);

        Assert.Contains("backreferences", html, StringComparison.Ordinal);
        Assert.Empty((await gateway.Store.GetLastKnownGoodAsync(Ct))!.Configuration.Settings.AttackDetection.CustomSignatures);
    }

    private sealed record Result(int ExitCode, string Output, string Error);

    private sealed class NoTerminal : ISecretReader
    {
        public string? Read(string prompt) => null;
    }

    private static Task<Result> WafCtlAsync(string dataDirectory, params string[] args) => RunWafCtlAsync(["--data-dir", dataDirectory, .. args]);

    private static async Task<Result> RunWafCtlAsync(string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        using var input = new StringReader(string.Empty);
        var exit = await new WafCtl(output, error, input, new NoTerminal(), TimeProvider.System).RunAsync(args, Ct);
        return new Result(exit, output.ToString(), error.ToString());
    }
}
