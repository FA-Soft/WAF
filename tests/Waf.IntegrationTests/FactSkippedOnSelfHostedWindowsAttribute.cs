using System.Runtime.CompilerServices;

namespace FASoft.Waf.IntegrationTests;

/// <summary>
/// A test that is skipped on the self-hosted Windows runner (GitHub Actions, <c>RUNNER_ENVIRONMENT=self-hosted</c>).
/// There, admin UI form posts of these tests time out after 15 seconds; they pass on GitHub's own Windows runners, on
/// Linux and in a local run, where they keep running. The cause lies with that runner's service account and is not
/// found yet: remove this attribute (back to <c>[Fact]</c>) once it is.
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class FactSkippedOnSelfHostedWindowsAttribute : FactAttribute
{
    public FactSkippedOnSelfHostedWindowsAttribute(
        [CallerFilePath] string? sourceFilePath = null, [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        Skip = "Times out on the self-hosted Windows runner (admin UI form posts); runs everywhere else.";
        SkipType = typeof(SelfHostedWindowsRunner);
        SkipWhen = nameof(SelfHostedWindowsRunner.IsCurrent);
    }
}

/// <summary>Whether the tests run on Windows on a self-hosted GitHub Actions runner.</summary>
public static class SelfHostedWindowsRunner
{
    public static bool IsCurrent =>
        OperatingSystem.IsWindows()
        && string.Equals(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"), "self-hosted", StringComparison.OrdinalIgnoreCase);
}
