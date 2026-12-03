namespace FASoft.Waf.UnitTests;

/// <summary>
/// Time limits of tests that check something is fast. Locally they are as strict as written; on a CI runner (GitHub
/// Actions sets <c>CI=true</c>) they are <see cref="CiFactor"/> times as long: the self-hosted Windows runner shares its
/// machine with the other test projects running in parallel, and was measured 25 times slower than an idle machine. A
/// real regression (waiting on a stalled database, a backtracking regex) still takes far longer than that.
/// </summary>
internal static class TestTiming
{
    public const int CiFactor = 5;

    public static bool OnCi => string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>The limit for this machine: <paramref name="local"/>, or <see cref="CiFactor"/> times it on CI.</summary>
    public static TimeSpan Limit(TimeSpan local) => OnCi ? local * CiFactor : local;
}
