using System.Net;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Web;

/// <summary>Counts of the connection limits of the public listeners (step 72).</summary>
/// <param name="Open">Public connections open now.</param>
/// <param name="Clients">Client addresses with an open connection or one opened in the last second.</param>
/// <param name="RefusedTotal">Refused since start because all connections together were at the limit.</param>
/// <param name="RefusedPerClient">Refused since start because the client had too many open.</param>
/// <param name="RefusedRate">Refused since start because the client opened too many per second.</param>
/// <param name="RefusedBanned">Refused since start because the client is banned.</param>
/// <param name="RefusedLastMinute">Refused in the last full minute, for every reason.</param>
/// <param name="StartedWith">The connection settings the gateway started with (the Kestrel ones change at the next start).</param>
public sealed record ConnectionStatistics(
    int Open, int Clients, long RefusedTotal, long RefusedPerClient, long RefusedRate, long RefusedBanned, long RefusedLastMinute,
    ConnectionSettings StartedWith);

/// <summary>The banned addresses and the connection limits (step 72).</summary>
public interface IBans
{
    /// <summary>The bans that have not ended, the newest first.</summary>
    IReadOnlyList<Ban> Active { get; }

    /// <summary>The connection counts.</summary>
    ConnectionStatistics Connections { get; }

    /// <summary>
    /// Why <paramref name="address"/> may not be banned (the loopback address, a trusted proxy, an Allow rule's network,
    /// an administrator's address); null when it may.
    /// </summary>
    string? WhyExempt(IPAddress address);

    /// <summary>Bans <paramref name="address"/> for <paramref name="duration"/>; audited.</summary>
    Task<Ban> BanAsync(IPAddress address, TimeSpan duration, string reason, AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Lifts the ban of <paramref name="address"/>; audited. Null when it was not banned.</summary>
    Task<Ban?> UnbanAsync(IPAddress address, AuditActor actor, CancellationToken cancellationToken);
}
