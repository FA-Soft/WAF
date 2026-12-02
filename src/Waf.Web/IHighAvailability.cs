using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>The state of the high-availability pair as this gateway sees it (step 74).</summary>
/// <param name="Role">This gateway's role.</param>
/// <param name="NodeName">This gateway's name.</param>
/// <param name="Peer">The paired gateway; null when not paired.</param>
/// <param name="PeerRole">The peer's role at the last contact; null when it was never reached.</param>
/// <param name="LastContact">When the peer last answered.</param>
/// <param name="LastError">Why the last contact failed; null when it worked.</param>
/// <param name="InSync">True when both run the same configuration.</param>
/// <param name="PeerVersion">The configuration version that runs on the peer (its own number).</param>
/// <param name="VersionLag">Standby: how many versions of the primary it is behind (0 when in sync).</param>
/// <param name="SplitBrain">Both gateways act as primary.</param>
/// <param name="ChangesRefused">Why configuration changes are refused here; null when they are allowed.</param>
/// <param name="PairingCode">Primary: the pairing code while a pairing is open.</param>
/// <param name="PairingExpires">When that code expires.</param>
/// <param name="Port">The replication port; 0 when high availability is switched off.</param>
public sealed record HaStatus(
    HaRole Role, string NodeName, HaPeer? Peer, HaRole? PeerRole, DateTimeOffset? LastContact, string? LastError, bool InSync,
    long? PeerVersion, long? VersionLag, bool SplitBrain, string? ChangesRefused, string? PairingCode, DateTimeOffset? PairingExpires, int Port)
{
    /// <summary>True while paired.</summary>
    public bool IsPaired => Peer is not null;

    /// <summary>How long the pair has been out of sync or out of contact; null while it is in sync.</summary>
    public TimeSpan? BehindFor { get; init; }

    /// <summary>Out of sync or out of contact for more than 5 minutes: the dashboard shows an alert.</summary>
    public bool Alert { get; init; }
}

/// <summary>Pairing, promotion and the pair's state (step 74).</summary>
public interface IHighAvailability
{
    HaStatus Status { get; }

    /// <summary>Opens a pairing on this gateway (it becomes the primary): the code to enter on the standby, valid 10 minutes.</summary>
    Task<(string Code, DateTimeOffset Expires)> StartPairingAsync(AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Makes this gateway the standby of the primary at <paramref name="address"/>; null when it worked, otherwise why not.</summary>
    Task<string?> JoinAsync(string address, string code, AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Makes this gateway the primary.</summary>
    Task PromoteAsync(AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Makes this gateway the standby of its peer again (after a split brain, or to hand the primary role back).</summary>
    Task DemoteAsync(AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Ends the pairing on this gateway.</summary>
    Task UnpairAsync(AuditActor actor, CancellationToken cancellationToken);
}
