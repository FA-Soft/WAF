using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>The state of signature packs on this gateway (step 69), for the Signatures page and the dashboard.</summary>
/// <param name="Version">The installed pack's version; null when none is installed (only the built-in signatures).</param>
/// <param name="InstalledAt">When it was installed.</param>
/// <param name="InstalledBy">Who installed it.</param>
/// <param name="Changelog">What the pack changed.</param>
/// <param name="SignatureCount">How many signatures it has.</param>
/// <param name="InTestMode">How many of them only log now (their test period has not ended).</param>
/// <param name="AvailableVersion">A newer pack found by the last check and not installed yet.</param>
/// <param name="LastCheck">When the gateway last looked for a new pack.</param>
/// <param name="LastError">Why the last check or installation failed; null when it worked.</param>
public sealed record SignaturePackStatus(
    string? Version, DateTimeOffset? InstalledAt, string? InstalledBy, string? Changelog, int SignatureCount, int InTestMode,
    string? AvailableVersion, DateTimeOffset? LastCheck, string? LastError)
{
    public static SignaturePackStatus None { get; } = new(null, null, null, null, 0, 0, null, null, null);
}

/// <summary>The outcome of an action on signature packs, in plain language.</summary>
public sealed record SignaturePackResult(bool Succeeded, string Message);

/// <summary>Installs, checks and rolls back signature packs (step 69).</summary>
public interface ISignaturePacks
{
    SignaturePackStatus Status { get; }

    /// <summary>Installs a pack file an administrator uploaded (for machines without internet).</summary>
    Task<SignaturePackResult> ImportAsync(byte[] file, AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Looks for a new pack now; installs it when updates are set to install.</summary>
    Task<SignaturePackResult> CheckNowAsync(AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Installs the pack the last check found.</summary>
    Task<SignaturePackResult> InstallAvailableAsync(AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Returns to the pack installed before the current one.</summary>
    Task<SignaturePackResult> RollbackAsync(AuditActor actor, CancellationToken cancellationToken);

    /// <summary>The installed packs, newest first.</summary>
    Task<IReadOnlyList<InstalledSignaturePack>> GetHistoryAsync(CancellationToken cancellationToken);
}
