using FASoft.Waf.Data;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// What the rest of the gateway needs to know about the high-availability role (step 74), set by
/// <see cref="HighAvailabilityService"/>: whether configuration changes are refused here, and whether this gateway may
/// run Let's Encrypt. Kept apart so those services need not depend on the replication itself.
/// </summary>
internal sealed class HaGate
{
    /// <summary>The source of audit actors of changes that come from the primary: never refused.</summary>
    public const string ReplicationSource = "replication";

    private volatile string? _refusal;
    private volatile bool _standby;

    /// <summary>Why configuration changes made here are refused (standby, or the older primary in a split brain); null when allowed.</summary>
    public string? Refusal => _refusal;

    /// <summary>True on a standby: it does not request or renew certificates.</summary>
    public bool IsStandby => _standby;

    public void Set(HaRole role, string? refusal)
    {
        _standby = role == HaRole.Standby;
        _refusal = refusal;
    }

    /// <summary>Why a change by <paramref name="actor"/> is refused; null when it may go ahead.</summary>
    public string? RefusalFor(AuditActor actor) => actor.Source == ReplicationSource ? null : _refusal;
}
