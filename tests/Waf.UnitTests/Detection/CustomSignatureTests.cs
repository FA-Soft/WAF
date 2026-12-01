using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Detection;

/// <summary>Step 69: custom signatures, switching off one signature, and signed signature packs.</summary>
public sealed class CustomSignatureTests : IDisposable
{
    private static readonly JsonSerializerOptions EnumsAsText = new() { Converters = { new JsonStringEnumConverter() } };

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose() => _key.Dispose();

    private IReadOnlyDictionary<string, byte[]> TrustedKeys => new Dictionary<string, byte[]> { ["test-key"] = _key.ExportSubjectPublicKeyInfo() };

    private static FakeRequest Query(string query) => new() { QueryString = query };

    private static CustomSignature Custom(string id, string pattern, Action<CustomSignature>? configure = null)
    {
        var signature = new CustomSignature { Id = id, Pattern = pattern, Description = "test" };
        configure?.Invoke(signature);
        return signature;
    }

    private static AttackDetector Detector(Action<AttackDetectionSettings> configure, IReadOnlyList<PackSignature>? pack = null, TimeProvider? time = null)
    {
        var settings = new AttackDetectionSettings();
        configure(settings);
        return new AttackDetector(settings, null, pack, time);
    }

    // ---- custom signatures ----

    [Fact]
    public void A_custom_signature_blocks_without_a_release()
    {
        var detector = Detector(s => s.CustomSignatures.Add(Custom("custom-cve-2026-1234", @"/api/export\?.*\bformat=\$\{")));

        var finding = detector.Inspect(Query("q=" + Uri.EscapeDataString("/api/export?id=1&format=${x}")));

        Assert.Equal((AttackCategory.Custom, "custom-cve-2026-1234", false), (finding?.Category, finding?.SignatureId, finding?.LogOnly));
        Assert.Null(detector.Inspect(Query("q=/api/export?format=pdf")));
        Assert.Contains("custom-cve-2026-1234", detector.SignatureIdSet);
    }

    [Fact]
    public void A_custom_signature_can_use_an_existing_category_and_level()
    {
        var detector = Detector(s => s.CustomSignatures.Add(Custom("custom-legacy-sql", "\\bxp_dirtree\\b", c =>
        {
            c.Category = AttackCategory.SqlInjection;
            c.Severity = SignatureSeverity.Notice;
            c.Level = 2;
        })));
        var request = Query("q=exec xp_dirtree");

        Assert.Null(detector.Inspect(request)); // level 2: not used at level 1
        var result = detector.Analyze(request, null, FASoft.Waf.Engine.BodyInspectionPolicy.Default with { SensitivityLevel = 2 });
        Assert.Equal((AttackCategory.SqlInjection, 2, false), (result.Findings.Single().Category, result.Score, result.Blocks));
    }

    [Fact]
    public void A_custom_signature_applies_only_where_it_is_set()
    {
        var detector = Detector(s => s.CustomSignatures.Add(Custom("custom-api-key-probe", "probe-me", c =>
        {
            c.Locations.Add(ExclusionLocation.Header);
            c.HeaderNames.Add("X-Api-*");
        })));

        Assert.Null(detector.Inspect(Query("q=probe-me")));
        var other = new FakeRequest();
        other.Headers["X-Other"] = "probe-me";
        Assert.Null(detector.Inspect(other));
        var api = new FakeRequest();
        api.Headers["x-api-key"] = "probe-me";
        Assert.Equal("custom-api-key-probe", detector.Inspect(api)?.SignatureId);
    }

    [Fact]
    public void A_custom_signature_that_is_off_is_not_used()
    {
        var detector = Detector(s => s.CustomSignatures.Add(Custom("custom-off", "zz-off-zz", c => c.Enabled = false)));

        Assert.Null(detector.Inspect(Query("q=zz-off-zz")));
    }

    [Fact]
    public void One_built_in_signature_can_be_switched_off()
    {
        var detector = Detector(s => s.DisabledSignatures.Add("sqli-quoted-tautology"));

        Assert.Null(detector.Inspect(Query("q=" + Uri.EscapeDataString("' or 'a'='a"))));
        Assert.NotNull(detector.Inspect(Query("q=" + Uri.EscapeDataString("1 UNION SELECT password FROM users")))); // the rest of SQL injection stays
    }

    [Fact]
    public void A_check_written_in_code_can_be_switched_off()
    {
        var detector = Detector(s => s.DisabledSignatures.Add("ssrf-internal-address"));

        Assert.Null(detector.Inspect(Query("url=" + Uri.EscapeDataString("http://127.0.0.1/admin"))));
        Assert.NotNull(detector.Inspect(Query("url=" + Uri.EscapeDataString("http://169.254.169.254/latest/meta-data/"))));
    }

    [Theory]
    [InlineData(@"(a)\1", "backreferences")]
    [InlineData("foo(?=bar)", "lookarounds")]
    [InlineData("x*", "empty value")]
    [InlineData("(unclosed", "not a valid regular expression")]
    public void Unusable_patterns_are_explained(string pattern, string expected)
    {
        var configuration = new GatewayConfiguration();
        configuration.Settings.AttackDetection.CustomSignatures.Add(Custom("custom-bad", pattern));

        Assert.Contains(GatewayConfigurationValidator.Validate(configuration), e => e.Contains(expected, StringComparison.Ordinal));
    }

    [Fact]
    public void Ids_and_the_number_of_custom_signatures_are_checked()
    {
        var configuration = new GatewayConfiguration();
        var detection = configuration.Settings.AttackDetection;
        detection.CustomSignatures.Add(Custom("no-prefix", "abc"));
        detection.CustomSignatures.Add(Custom("custom-twice", "abc"));
        detection.CustomSignatures.Add(Custom("custom-twice", "def"));
        detection.DisabledSignatures.Add("Not An Id");

        var errors = GatewayConfigurationValidator.Validate(configuration);

        Assert.Contains(errors, e => e.Contains("must start with 'custom-'", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("used twice", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("DisabledSignatures", StringComparison.Ordinal));

        var many = new GatewayConfiguration();
        for (var i = 0; i <= AttackDetectionSettings.MaxCustomSignatures; i++)
        {
            many.Settings.AttackDetection.CustomSignatures.Add(Custom($"custom-s{i}", $"pattern{i}"));
        }

        Assert.Contains(GatewayConfigurationValidator.Validate(many), e => e.Contains("at most 200", StringComparison.Ordinal));
    }

    [Fact]
    public void Custom_signatures_round_trip_and_empty_lists_are_left_out()
    {
        var configuration = new GatewayConfiguration();
        Assert.DoesNotContain("CustomSignatures", GatewayConfigurationJson.Serialize(configuration), StringComparison.Ordinal);

        configuration.Settings.AttackDetection.CustomSignatures.Add(Custom("custom-a", "abc", c => c.Locations.Add(ExclusionLocation.Body)));
        configuration.Settings.AttackDetection.DisabledSignatures.Add("xss-script-tag");
        var parsed = GatewayConfigurationJson.Parse(GatewayConfigurationJson.Serialize(configuration)).Configuration!.Settings.AttackDetection;

        Assert.Equal(("custom-a", ExclusionLocation.Body, "xss-script-tag"), (parsed.CustomSignatures[0].Id, parsed.CustomSignatures[0].Locations[0], parsed.DisabledSignatures[0]));
    }

    // ---- signature packs ----

    private static SignaturePackContent Pack(string version = "2026.12.1", string minimum = "0.1", params PackSignatureDefinition[] signatures) => new()
    {
        Version = version,
        Published = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero),
        MinimumGatewayVersion = minimum,
        Changelog = "Test pack.",
        Signatures = signatures.Length > 0 ? signatures : [new PackSignatureDefinition { Id = "pack-new-attack", Pattern = "zz-new-attack-zz", Description = "New." }],
    };

    [Fact]
    public void A_signed_pack_verifies()
    {
        var file = SignaturePack.Sign(Pack(), _key, "test-key");

        var (pack, error) = SignaturePack.Verify(file, TrustedKeys, "1.0.0");

        Assert.Null(error);
        Assert.Equal(("2026.12.1", "pack-new-attack"), (pack!.Content.Version, pack.Content.Signatures[0].Id));
    }

    [Fact]
    public void A_changed_pack_is_refused()
    {
        var file = SignaturePack.Sign(Pack(), _key, "test-key");
        var envelope = JsonSerializer.Deserialize<SignaturePackFile>(file)!;
        var changed = Encoding.UTF8.GetString(Convert.FromBase64String(envelope.Payload)).Replace("zz-new-attack-zz", "anything", StringComparison.Ordinal);
        var tampered = JsonSerializer.SerializeToUtf8Bytes(envelope with { Payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(changed)) });

        var (pack, error) = SignaturePack.Verify(tampered, TrustedKeys, "1.0.0");

        Assert.Null(pack);
        Assert.Contains("signature is not valid", error, StringComparison.Ordinal);
    }

    [Fact]
    public void A_pack_signed_by_another_key_is_refused()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var file = SignaturePack.Sign(Pack(), other, "test-key");

        Assert.Contains("signature is not valid", SignaturePack.Verify(file, TrustedKeys, "1.0.0").Error, StringComparison.Ordinal);
        Assert.Contains("unknown key", SignaturePack.Verify(SignaturePack.Sign(Pack(), other, "someone"), TrustedKeys, "1.0.0").Error, StringComparison.Ordinal);
        Assert.Contains("not a signature pack", SignaturePack.Verify("not json"u8.ToArray(), TrustedKeys).Error, StringComparison.Ordinal);
        Assert.NotNull(SignaturePack.Verify(file, SignaturePackKeys.Production).Error); // the production key did not sign it
    }

    [Fact]
    public void A_signed_pack_with_an_invalid_pattern_is_refused()
    {
        // Signed correctly, but by a tool that did not check the content.
        var content = Pack(signatures: new PackSignatureDefinition { Id = "pack-lookahead", Pattern = "a(?=b)" });
        var payload = JsonSerializer.SerializeToUtf8Bytes(content, EnumsAsText);
        var signature = _key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var file = JsonSerializer.SerializeToUtf8Bytes(new SignaturePackFile { KeyId = "test-key", Payload = Convert.ToBase64String(payload), Signature = Convert.ToBase64String(signature) });

        var (pack, error) = SignaturePack.Verify(file, TrustedKeys, "1.0.0");

        Assert.Null(pack);
        Assert.Contains("pack-lookahead", error, StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => SignaturePack.Sign(content, _key, "test-key"));
    }

    [Fact]
    public void A_pack_for_a_newer_gateway_or_with_a_built_in_id_is_refused()
    {
        Assert.Contains("needs gateway version 9.0", SignaturePack.Verify(SignaturePack.Sign(Pack(minimum: "9.0"), _key, "test-key"), TrustedKeys, "1.2.3").Error, StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => SignaturePack.Sign(Pack(signatures: new PackSignatureDefinition { Id = "xss-script-tag", Pattern = "abc" }), _key, "test-key"));
        Assert.Throws<InvalidOperationException>(() => SignaturePack.Sign(Pack(version: "latest"), _key, "test-key"));
    }

    [Fact]
    public void New_pack_signatures_only_log_during_their_test_period()
    {
        var time = new ManualTimeProvider();
        var installed = time.Now;
        var content = Pack(signatures:
        [
            new PackSignatureDefinition { Id = "pack-new-attack", Pattern = "zz-new-attack-zz" },
            new PackSignatureDefinition { Id = "pack-urgent", Pattern = "zz-urgent-zz", Urgent = true },
        ]);
        var pack = SignaturePack.ToDetector(content, new Dictionary<string, DateTimeOffset> { ["pack-new-attack"] = installed, ["pack-urgent"] = installed }, testDays: 7);
        var detector = Detector(_ => { }, pack, time);

        var testing = detector.Analyze(Query("q=zz-new-attack-zz"));
        Assert.Equal(("pack-new-attack", true, false), (testing.Findings.Single().SignatureId, testing.Findings.Single().LogOnly, testing.Blocks));
        Assert.True(testing.WouldBlock);
        Assert.True(detector.Analyze(Query("q=zz-urgent-zz")).Blocks); // urgent: at once

        time.Advance(TimeSpan.FromDays(7));
        Assert.True(detector.Analyze(Query("q=zz-new-attack-zz")).Blocks);
    }

    [Fact]
    public void Pack_signatures_can_be_switched_off_like_built_in_ones()
    {
        var pack = SignaturePack.ToDetector(Pack(), new Dictionary<string, DateTimeOffset>(), 0);

        Assert.NotNull(Detector(_ => { }, pack).Inspect(Query("q=zz-new-attack-zz")));
        Assert.Null(Detector(s => s.DisabledSignatures.Add("pack-new-attack"), pack).Inspect(Query("q=zz-new-attack-zz")));
    }

    [Fact]
    public void The_production_key_is_a_p256_public_key()
    {
        var (id, key) = Assert.Single(SignaturePackKeys.Production);
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo(key, out _);
        Assert.Equal(256, ecdsa.KeySize);
        Assert.Equal("fa-soft-signatures-2026", id);
    }
}
