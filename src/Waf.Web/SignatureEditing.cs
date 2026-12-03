using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.Web;

/// <summary>Where a signature comes from (step 69).</summary>
internal enum SignatureSource
{
    BuiltIn,
    Pack,
    Custom,
}

/// <summary>A signature as the Signatures page lists it.</summary>
/// <param name="Pattern">Null for a check written in code (header injection, SSRF, remote file inclusion, upload names).</param>
/// <param name="TestUntil">A pack signature that only logs until then.</param>
internal sealed record SignatureRow(
    string Id, AttackCategory Category, string? Pattern, string Description, int Severity, int Level, SignatureSource Source, bool Enabled,
    DateTimeOffset? TestUntil = null);

/// <summary>The signatures the Signatures page shows, and the "try it" check (step 69).</summary>
internal static class SignatureCatalog
{
    /// <summary>The checks written in code, with what they do.</summary>
    private static readonly (string Id, AttackCategory Category, string Description)[] CodeChecks =
    [
        (AttackSignatures.UploadScriptFileName.Id, AttackSignatures.UploadScriptFileName.Category, AttackSignatures.UploadScriptFileName.Description),
        (AttackDetector.HeaderInjectionSignatureId, AttackCategory.HeaderInjection, "A line break followed by a response header or a status line (CRLF injection)."),
        (AttackDetector.MailInjectionSignatureId, AttackCategory.MailInjection, "A line break followed by an SMTP or IMAP command (RCPT TO:, QUIT, A1 FETCH …)."),
        (AttackDetector.NewlineCommandSignatureId, AttackCategory.CommandInjection, "A line break followed by a shell command with options, or by a command such as id alone on its line."),
        ("ssrf-cloud-metadata", AttackCategory.ServerSideRequestForgery, "A URL to a cloud metadata service (169.254.169.254 and the like)."),
        ("ssrf-internal-address", AttackCategory.ServerSideRequestForgery, "A URL to a loopback, private or link-local address, also written in decimal, hex or octal."),
        ("ssrf-backend-address", AttackCategory.ServerSideRequestForgery, "A URL to one of the gateway's own backends."),
        ("ssrf-dangerous-scheme", AttackCategory.ServerSideRequestForgery, "A URL with a scheme such as gopher:, file: or ldap:."),
        ("rfi-stream-wrapper", AttackCategory.RemoteFileInclusion, "A PHP stream wrapper such as php://filter or phar://."),
        ("rfi-remote-script", AttackCategory.RemoteFileInclusion, "A remote script URL in an include-like parameter."),
    ];

    /// <summary>Built-in, pack and custom signatures, with whether they are on.</summary>
    public static IReadOnlyList<SignatureRow> All(AttackDetectionSettings settings, IReadOnlyList<PackSignature> pack)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(pack);

        var disabled = settings.DisabledSignatures.ToHashSet(StringComparer.Ordinal);
        var rows = AttackSignatures.All
            .Select(s => new SignatureRow(s.Id, s.Category, s.Pattern, s.Description, (int)s.Severity, s.Level, SignatureSource.BuiltIn, !disabled.Contains(s.Id)))
            .Concat(CodeChecks.Select(c => new SignatureRow(c.Id, c.Category, null, c.Description, (int)AttackSeverity.Critical, 1, SignatureSource.BuiltIn, !disabled.Contains(c.Id))))
            .Concat(pack.Select(p => new SignatureRow(p.Signature.Id, p.Signature.Category, p.Signature.Pattern, p.Signature.Description, (int)p.Signature.Severity,
                p.Signature.Level, SignatureSource.Pack, !disabled.Contains(p.Signature.Id), p.TestUntil)))
            .Concat(settings.CustomSignatures.Select(c => new SignatureRow(c.Id, c.Category, c.Pattern, c.Description ?? string.Empty, (int)c.Severity, c.Level,
                SignatureSource.Custom, c.Enabled && !disabled.Contains(c.Id))));
        return [.. rows];
    }

    /// <summary>
    /// The signatures whose pattern matches <paramref name="value"/> after normalizing it as the detector does (the
    /// checks written in code are not tried here; "Test a request" runs everything).
    /// </summary>
    public static IReadOnlyList<SignatureRow> Try(string value, IEnumerable<SignatureRow> signatures)
    {
        ArgumentNullException.ThrowIfNull(signatures);
        var normalized = InputNormalizer.Normalize(value);
        return [.. signatures.Where(s => s.Pattern is not null && Matches(s.Pattern, normalized))];
    }

    /// <summary>True when <paramref name="pattern"/> matches the normalized <paramref name="normalized"/>; false for a pattern that does not compile.</summary>
    public static bool Matches(string pattern, string normalized)
    {
        try
        {
            return new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)).IsMatch(normalized);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or RegexMatchTimeoutException)
        {
            return false;
        }
    }

    public static string SeverityLabel(int severity) => severity switch
    {
        >= 5 => Text.T("critical"),
        4 => Text.T("error"),
        3 => Text.T("warning"),
        _ => Text.T("notice"),
    };
}

/// <summary>Form model of the custom signature editor (step 69).</summary>
internal sealed class CustomSignatureFormModel : IValidatableObject
{
    public long BaseVersion { get; set; }

    /// <summary>The id the signature had when the form was opened; empty for a new one.</summary>
    public string? OriginalId { get; set; }

    [Required(ErrorMessage = "Enter an id, e.g. custom-cve-2026-1234.")]
    public string Id { get; set; } = CustomSignature.IdPrefix;

    public AttackCategory Category { get; set; } = AttackCategory.Custom;

    [Required(ErrorMessage = "Enter a pattern.")]
    [StringLength(CustomSignature.MaxPatternLength, ErrorMessage = "Keep the pattern under 2000 characters.")]
    public string Pattern { get; set; } = string.Empty;

    public List<LocationChoice> Locations { get => field; set => field = value ?? []; } = [];

    /// <summary>Header names, separated by commas; <c>*</c> for any text.</summary>
    [StringLength(2000, ErrorMessage = "Keep the header names under 2000 characters.")]
    public string? HeaderNames { get; set; }

    public SignatureSeverity Severity { get; set; } = SignatureSeverity.Critical;

    public int Level { get; set; } = AttackDetectionSettings.MinSensitivityLevel;

    [StringLength(CustomSignature.MaxDescriptionLength, ErrorMessage = "Keep the description under 500 characters.")]
    public string? Description { get; set; }

    public bool Enabled { get; set; } = true;

    /// <summary>A value to try the pattern on (not saved).</summary>
    [StringLength(10_000, ErrorMessage = "Keep the sample under 10,000 characters.")]
    public string? Sample { get; set; }

    public static CustomSignatureFormModel ForNew(long baseVersion) => new()
    {
        BaseVersion = baseVersion,
        Locations = [.. Enum.GetValues<ExclusionLocation>().Select(l => new LocationChoice { Location = l })],
    };

    public static CustomSignatureFormModel From(CustomSignature signature, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(signature);
        var model = ForNew(baseVersion);
        model.OriginalId = signature.Id;
        model.Id = signature.Id;
        model.Category = signature.Category;
        model.Pattern = signature.Pattern;
        model.HeaderNames = signature.HeaderNames.Count == 0 ? null : string.Join(", ", signature.HeaderNames);
        model.Severity = signature.Severity;
        model.Level = signature.Level;
        model.Description = signature.Description;
        model.Enabled = signature.Enabled;
        foreach (var choice in model.Locations)
        {
            choice.Selected = signature.Locations.Contains(choice.Location);
        }

        return model;
    }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        var id = (Id ?? string.Empty).Trim();
        if (!id.StartsWith(CustomSignature.IdPrefix, StringComparison.Ordinal) || id.Length == CustomSignature.IdPrefix.Length || !SignaturePatterns.IsValidId(id))
        {
            yield return new ValidationResult("The id starts with custom- and has lower-case letters, digits and hyphens only, e.g. custom-cve-2026-1234.", [nameof(Id)]);
        }

        if (!string.IsNullOrEmpty(Pattern) && SignaturePatterns.Problem(Pattern) is { } problem)
        {
            yield return new ValidationResult($"The pattern cannot be used: {problem}.", [nameof(Pattern)]);
        }

        if (Level is < AttackDetectionSettings.MinSensitivityLevel or > AttackDetectionSettings.MaxSensitivityLevel)
        {
            yield return new ValidationResult("Choose a level from 1 to 4.", [nameof(Level)]);
        }
    }

    public CustomSignature ToSignature()
    {
        var signature = new CustomSignature
        {
            Id = Id.Trim(),
            Category = Category,
            Pattern = Pattern,
            Severity = Severity,
            Level = Level,
            Description = string.IsNullOrWhiteSpace(Description) ? null : Description.Trim(),
            Enabled = Enabled,
        };

        foreach (var location in Locations.Where(l => l.Selected))
        {
            signature.Locations.Add(location.Location);
        }

        foreach (var name in (HeaderNames ?? string.Empty).Split([',', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            signature.HeaderNames.Add(name);
        }

        return signature;
    }
}
