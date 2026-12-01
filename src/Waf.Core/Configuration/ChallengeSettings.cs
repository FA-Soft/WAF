namespace FASoft.Waf.Core.Configuration;

/// <summary>
/// The browser check (step 71): a proof-of-work the visitor's browser solves at <c>/.waf/challenge</c>, after which it
/// gets a signed pass cookie for <see cref="PassMinutes"/>.
/// </summary>
public sealed class ChallengeSettings
{
    /// <summary>The defaults, used when <see cref="GatewaySettings.Challenge"/> is not set. Do not change.</summary>
    internal static ChallengeSettings Defaults { get; } = new();

    /// <summary>
    /// How hard the proof-of-work is: the number of leading zero bits the SHA-256 hash must have. Every extra bit doubles
    /// the work. The default (18) takes about a second on a phone.
    /// </summary>
    public int Difficulty { get; set; } = DefaultDifficulty;

    /// <summary>How long a pass is valid, in minutes (default 60).</summary>
    public int PassMinutes { get; set; } = DefaultPassMinutes;

    public const int DefaultDifficulty = 18;
    public const int MinDifficulty = 8;
    public const int MaxDifficulty = 24;
    public const int DefaultPassMinutes = 60;
    public const int MinPassMinutes = 5;
    public const int MaxPassMinutes = 1440;

    /// <summary>How long a visitor has to solve one challenge page, in seconds.</summary>
    public const int TokenSeconds = 300;
}
