using System.Text.RegularExpressions;

namespace FASoft.Waf.Core.Configuration;

/// <summary>How strongly a signature points to an attack: its score in the anomaly total (step 67).</summary>
public enum SignatureSeverity
{
    /// <summary>A weak signal (2): only a few together reach the default threshold.</summary>
    Notice = 2,

    /// <summary>Suspicious, but common in normal traffic too (3).</summary>
    Warning = 3,

    /// <summary>Very likely an attack (4).</summary>
    Error = 4,

    /// <summary>An attack (5): one is enough to reach the default threshold.</summary>
    Critical = 5,
}

/// <summary>Whether the gateway looks for new signature packs from FA-Soft (step 69).</summary>
public enum SignatureUpdateMode
{
    /// <summary>Never: nothing is downloaded (default). Packs can still be imported by hand.</summary>
    Off,

    /// <summary>Check once a day and show when a new pack is available; an administrator installs it.</summary>
    Check,

    /// <summary>Check once a day and install a new pack (its new signatures first only log, see <see cref="AttackDetectionSettings.NewSignatureTestDays"/>).</summary>
    Install,
}

/// <summary>
/// A signature written by an administrator (step 69): a pattern that marks an attack, e.g. for a new CVE before a
/// release or a signature pack has it.
/// </summary>
public sealed class CustomSignature
{
    /// <summary>Prefix of every custom signature id.</summary>
    public const string IdPrefix = "custom-";

    /// <summary>Longest pattern.</summary>
    public const int MaxPatternLength = 2000;

    /// <summary>Longest description.</summary>
    public const int MaxDescriptionLength = 500;

    /// <summary>The id, e.g. <c>custom-cve-2026-1234</c>: <c>custom-</c> and lower-case letters, digits and hyphens.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>The kind of attack it reports (an existing category, or <see cref="AttackCategory.Custom"/>).</summary>
    public AttackCategory Category { get; set; } = AttackCategory.Custom;

    /// <summary>
    /// A .NET regular expression, matched with the safe non-backtracking engine against the normalized value (decoded,
    /// lower case, whitespace collapsed): write it in lower case.
    /// </summary>
    public string Pattern { get; set; } = string.Empty;

    /// <summary>Only in these parts of the request. Empty means everywhere.</summary>
    public IList<ExclusionLocation> Locations { get; } = [];

    /// <summary>Only in these headers (<c>*</c> matches any text, case-insensitive). Empty means every header.</summary>
    public IList<string> HeaderNames { get; } = [];

    /// <summary>Its score (step 67).</summary>
    public SignatureSeverity Severity { get; set; } = SignatureSeverity.Critical;

    /// <summary>The lowest sensitivity level that uses it (1 to 4).</summary>
    public int Level { get; set; } = AttackDetectionSettings.MinSensitivityLevel;

    /// <summary>What it detects, shown on the Signatures page.</summary>
    public string? Description { get; set; }

    /// <summary>Off: kept, but not used.</summary>
    public bool Enabled { get; set; } = true;
}

/// <summary>Checks signature patterns: what the safe regular-expression engine can run (step 69).</summary>
public static class SignaturePatterns
{
    /// <summary>The engine's automaton limit setting, raised so large patterns compile as they do in the detector.</summary>
    private const string AutomatonLimitSetting = "REGEX_NONBACKTRACKING_MAX_AUTOMATA_SIZE";

    /// <summary>Null when <paramref name="pattern"/> is a usable signature pattern; otherwise why not, in plain words.</summary>
    public static string? Problem(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
        {
            return "the pattern is empty";
        }

        if (pattern.Length > CustomSignature.MaxPatternLength)
        {
            return $"the pattern is longer than {CustomSignature.MaxPatternLength} characters";
        }

        if (AppContext.GetData(AutomatonLimitSetting) is null)
        {
            AppContext.SetData(AutomatonLimitSetting, 40_000);
        }

        try
        {
            var regex = new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            return regex.IsMatch(string.Empty) ? "the pattern also matches an empty value, so it would flag every request" : null;
        }
        catch (NotSupportedException)
        {
            return "the pattern uses a construct the safe regular-expression engine does not support: backreferences (\\1), " +
                "lookarounds ((?=…), (?!…), (?<=…), (?<!…)), atomic groups ((?>…)), possessive quantifiers or conditionals";
        }
        catch (ArgumentException ex)
        {
            return $"the pattern is not a valid regular expression ({ex.Message})";
        }
    }

    /// <summary>True for an id of lower-case letters, digits and hyphens (1 to 100 characters).</summary>
    public static bool IsValidId(string? id) =>
        id is { Length: > 0 and <= 100 } && id.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-');
}
