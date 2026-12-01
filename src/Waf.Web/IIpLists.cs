using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>The state of one subscribed IP list (step 70).</summary>
/// <param name="Name">The subscription's name.</param>
/// <param name="Entries">Addresses and ranges in use (0 while it was never downloaded).</param>
/// <param name="InvalidLines">Lines of the last download that were not an address or range.</param>
/// <param name="Truncated">The list had more entries than are kept.</param>
/// <param name="FetchedAt">When the list in use was downloaded (or confirmed unchanged).</param>
/// <param name="AttemptedAt">When a download was last tried.</param>
/// <param name="LastError">Why the last download failed; null when it worked. The last good list stays in use.</param>
/// <param name="Stale">Older than three refresh intervals, or never downloaded: shown as a warning on the dashboard.</param>
public sealed record IpListStatus(
    string Name, int Entries, int InvalidLines, bool Truncated, DateTimeOffset? FetchedAt, DateTimeOffset? AttemptedAt, string? LastError, bool Stale);

/// <summary>The subscribed IP lists (step 70).</summary>
public interface IIpLists
{
    /// <summary>Every subscribed list, by name.</summary>
    IReadOnlyList<IpListStatus> Status { get; }

    /// <summary>Downloads a list now; null when it worked, otherwise why not (the last good list stays).</summary>
    Task<string?> RefreshAsync(string name, AuditActor actor, CancellationToken cancellationToken);
}
