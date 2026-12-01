using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FASoft.Waf.Core;
using FASoft.Waf.Core.Configuration;

namespace FASoft.Waf.Engine.Detection;

/// <summary>One signature of a pack: the shape of the built-in ones, and whether it blocks at once.</summary>
public sealed record PackSignatureDefinition
{
    public string Id { get; init; } = string.Empty;

    public AttackCategory Category { get; init; } = AttackCategory.Custom;

    public string Pattern { get; init; } = string.Empty;

    public string Description { get; init; } = string.Empty;

    public SignatureSeverity Severity { get; init; } = SignatureSeverity.Critical;

    public int Level { get; init; } = AttackDetectionSettings.MinSensitivityLevel;

    /// <summary>Blocks at once, without the test period (for an attack that is being exploited widely).</summary>
    public bool Urgent { get; init; }
}

/// <summary>The content of a signature pack (step 69): what FA-Soft signs.</summary>
public sealed record SignaturePackContent
{
    /// <summary>e.g. <c>2026.12.1</c>: two to four numbers; a higher version is newer.</summary>
    public string Version { get; init; } = string.Empty;

    public DateTimeOffset Published { get; init; }

    /// <summary>The oldest gateway version that can use the pack, e.g. <c>1.0</c>.</summary>
    public string MinimumGatewayVersion { get; init; } = "0.0";

    /// <summary>What changed, for the Signatures page.</summary>
    public string Changelog { get; init; } = string.Empty;

    public IReadOnlyList<PackSignatureDefinition> Signatures { get; init; } = [];
}

/// <summary>The signed file: the content (base64) and an ECDSA P-256 signature over its bytes.</summary>
public sealed record SignaturePackFile
{
    public const string CurrentFormat = "fasoft-waf-signatures/1";

    public string Format { get; init; } = CurrentFormat;

    /// <summary>Which key signed it (see <see cref="SignaturePackKeys"/>).</summary>
    public string KeyId { get; init; } = string.Empty;

    /// <summary>The UTF-8 JSON of <see cref="SignaturePackContent"/>, base64: signed exactly as it is, no canonical form needed.</summary>
    public string Payload { get; init; } = string.Empty;

    /// <summary>ECDSA P-256 with SHA-256 over the payload bytes (IEEE P1363 format, 64 bytes), base64.</summary>
    public string Signature { get; init; } = string.Empty;
}

/// <summary>A pack that passed every check.</summary>
/// <param name="Content">What it contains.</param>
/// <param name="File">The signed file as it was received (stored as is, and checked again when loaded).</param>
public sealed record VerifiedSignaturePack(SignaturePackContent Content, byte[] File);

/// <summary>
/// The public keys whose signature packs the gateway installs (step 69). Only FA-Soft has the private key (a CI secret,
/// see docs/security-review.md), so only FA-Soft can publish packs.
/// </summary>
public static class SignaturePackKeys
{
    /// <summary>The keys built into this version: key id → SubjectPublicKeyInfo (DER).</summary>
    public static IReadOnlyDictionary<string, byte[]> Production { get; } = new Dictionary<string, byte[]>(StringComparer.Ordinal)
    {
        ["fa-soft-signatures-2026"] = Convert.FromBase64String(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEI4dbHKqWAwhsYRw9v2x2vya5rC+CeAyhl9vOOFyAnZK6y2xRkcyGEh0NVlhwOyrk8F93Lqr2/BJYNa3+0pIZmw=="),
    };
}

/// <summary>Reads, checks and signs signature packs (step 69).</summary>
public static class SignaturePack
{
    /// <summary>Largest pack file accepted.</summary>
    public const int MaxFileBytes = 5 * 1024 * 1024;

    /// <summary>Most signatures in one pack.</summary>
    public const int MaxSignatures = 2000;

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) },
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    /// <summary>
    /// Checks a pack file: the format, a signature by one of <paramref name="trustedKeys"/>, the content, that this
    /// gateway is new enough, and every signature (id, category and a pattern the safe regex engine runs). Returns the
    /// pack, or why it is refused; a refused pack is never used.
    /// </summary>
    public static (VerifiedSignaturePack? Pack, string? Error) Verify(byte[] file, IReadOnlyDictionary<string, byte[]> trustedKeys, string? gatewayVersion = null)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(trustedKeys);

        if (file.Length > MaxFileBytes)
        {
            return (null, $"The file is larger than {MaxFileBytes / 1024 / 1024} MB.");
        }

        SignaturePackFile? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<SignaturePackFile>(file, Json);
        }
        catch (JsonException)
        {
            return (null, "This is not a signature pack file.");
        }

        if (envelope is null || envelope.Format != SignaturePackFile.CurrentFormat)
        {
            return (null, "This is not a signature pack file, or one of a format this version does not know.");
        }

        if (!trustedKeys.TryGetValue(envelope.KeyId, out var publicKey))
        {
            return (null, $"The pack is signed with an unknown key ('{envelope.KeyId}'): only packs signed by FA-Soft are installed.");
        }

        byte[] payload, signature;
        try
        {
            payload = Convert.FromBase64String(envelope.Payload);
            signature = Convert.FromBase64String(envelope.Signature);
        }
        catch (FormatException)
        {
            return (null, "The pack is damaged (its content or signature is not valid base64).");
        }

        using (var ecdsa = ECDsa.Create())
        {
            try
            {
                ecdsa.ImportSubjectPublicKeyInfo(publicKey, out _);
            }
            catch (CryptographicException)
            {
                return (null, $"The built-in key '{envelope.KeyId}' cannot be used.");
            }

            if (!ecdsa.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            {
                return (null, "The signature is not valid: the pack was changed after it was signed, or not signed by FA-Soft.");
            }
        }

        SignaturePackContent? content;
        try
        {
            content = JsonSerializer.Deserialize<SignaturePackContent>(payload, Json);
        }
        catch (JsonException ex)
        {
            return (null, $"The pack content cannot be read: {ex.Message}");
        }

        if (content is null)
        {
            return (null, "The pack is empty.");
        }

        return Check(content) is { } problem
            ? (null, problem)
            : IsTooNew(content, gatewayVersion ?? ProductInfo.Version) is { } tooNew ? (null, tooNew) : (new VerifiedSignaturePack(content, file), null);
    }

    /// <summary>Null when the content is usable; otherwise the first problem (also used before signing).</summary>
    public static string? Check(SignaturePackContent content)
    {
        ArgumentNullException.ThrowIfNull(content);

        if (ParseVersion(content.Version) is null)
        {
            return $"The pack version '{content.Version}' is not a version such as 2026.12.1.";
        }

        if (ParseVersion(content.MinimumGatewayVersion) is null)
        {
            return $"The minimum gateway version '{content.MinimumGatewayVersion}' is not a version such as 1.2.";
        }

        if (content.Signatures.Count > MaxSignatures)
        {
            return $"The pack has more than {MaxSignatures} signatures.";
        }

        var builtIn = AttackSignatures.All.Select(s => s.Id).Append(AttackSignatures.UploadScriptFileName.Id).ToHashSet(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var signature in content.Signatures)
        {
            if (!SignaturePatterns.IsValidId(signature.Id) || signature.Id.StartsWith(CustomSignature.IdPrefix, StringComparison.Ordinal))
            {
                return $"Signature '{signature.Id}': an id has lower-case letters, digits and hyphens, and does not start with '{CustomSignature.IdPrefix}'.";
            }

            if (!ids.Add(signature.Id) || builtIn.Contains(signature.Id) || AttackDetector.SignatureIds.ContainsKey(signature.Id))
            {
                return $"Signature '{signature.Id}': the id is used twice, or by a built-in signature.";
            }

            if (!Enum.IsDefined(signature.Category) || !Enum.IsDefined(signature.Severity)
                || signature.Level is < AttackDetectionSettings.MinSensitivityLevel or > AttackDetectionSettings.MaxSensitivityLevel)
            {
                return $"Signature '{signature.Id}': unknown category or severity, or a level other than 1 to 4.";
            }

            if (SignaturePatterns.Problem(signature.Pattern) is { } problem)
            {
                return $"Signature '{signature.Id}': {problem}.";
            }
        }

        return null;
    }

    private static string? IsTooNew(SignaturePackContent content, string gatewayVersion) =>
        ParseVersion(gatewayVersion) is { } current && ParseVersion(content.MinimumGatewayVersion) is { } minimum && current < minimum
            ? $"The pack needs gateway version {content.MinimumGatewayVersion} or newer (this is {gatewayVersion})."
            : null;

    /// <summary>A version of two to four numbers (<c>2026.12.1</c>); null otherwise. A pre-release suffix is ignored.</summary>
    public static Version? ParseVersion(string? text)
    {
        var numbers = (text ?? string.Empty).Split('-', '+')[0];
        return Version.TryParse(numbers, out var version) ? version : null;
    }

    /// <summary>The content of a verified pack file (read again when a stored pack is loaded; the caller verified it).</summary>
    public static SignaturePackContent? ReadContent(byte[] file)
    {
        var envelope = JsonSerializer.Deserialize<SignaturePackFile>(file, Json);
        return envelope is null ? null : JsonSerializer.Deserialize<SignaturePackContent>(Convert.FromBase64String(envelope.Payload), Json);
    }

    /// <summary>Signs <paramref name="content"/> with a private key (the CI workflow; the key never ships with the gateway).</summary>
    public static byte[] Sign(SignaturePackContent content, ECDsa privateKey, string keyId)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(privateKey);

        if (Check(content) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }

        var payload = JsonSerializer.SerializeToUtf8Bytes(content, Json);
        var signature = privateKey.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return JsonSerializer.SerializeToUtf8Bytes(new SignaturePackFile
        {
            KeyId = keyId,
            Payload = Convert.ToBase64String(payload),
            Signature = Convert.ToBase64String(signature),
        }, Json);
    }

    /// <summary>Reads pack content written by hand (the <c>signatures/</c> folder of the repository), unsigned.</summary>
    public static SignaturePackContent ReadSource(string json) =>
        JsonSerializer.Deserialize<SignaturePackContent>(json, Json) ?? throw new InvalidDataException("The pack source is empty.");

    /// <summary>The time a pack signature only logs: <paramref name="testDays"/> after it was first installed, unless it is urgent.</summary>
    public static DateTimeOffset? TestUntil(PackSignatureDefinition signature, DateTimeOffset firstInstalled, int testDays)
    {
        ArgumentNullException.ThrowIfNull(signature);
        return signature.Urgent || testDays <= 0 ? null : firstInstalled.AddDays(testDays);
    }

    /// <summary>The signatures of a pack as the detector uses them, with their test period.</summary>
    public static IReadOnlyList<PackSignature> ToDetector(SignaturePackContent content, IReadOnlyDictionary<string, DateTimeOffset> firstInstalled, int testDays)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(firstInstalled);

        return [.. content.Signatures.Select(s => new PackSignature(
            new AttackSignature(s.Id, s.Category, s.Pattern, s.Description, (AttackSeverity)(int)s.Severity, s.Level),
            firstInstalled.TryGetValue(s.Id, out var first) ? TestUntil(s, first, testDays) : null))];
    }

    /// <summary>A fingerprint of a pack file, for logs and the audit log (first 16 hex characters of its SHA-256).</summary>
    public static string Fingerprint(byte[] file) => Convert.ToHexStringLower(SHA256.HashData(file))[..16];

    /// <summary>UTF-8 text of a file (for storing it).</summary>
    public static string Text(byte[] file) => Encoding.UTF8.GetString(file);
}

/// <summary>A signature from a pack as the detector uses it.</summary>
/// <param name="Signature">The signature.</param>
/// <param name="TestUntil">Until when it only logs ("would block"); null: it blocks.</param>
public sealed record PackSignature(AttackSignature Signature, DateTimeOffset? TestUntil);
