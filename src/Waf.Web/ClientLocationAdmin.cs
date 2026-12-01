using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>What the location service is doing, for the settings page.</summary>
/// <param name="Known">Addresses with a location in memory.</param>
/// <param name="LookupsToday">Lookups made today (UTC).</param>
/// <param name="DailyBudget">Most lookups per day.</param>
/// <param name="Queued">Addresses waiting for a lookup.</param>
/// <param name="PausedUntil">Lookups pause until then (budget used or the service's limit reached); null when not paused.</param>
/// <param name="LastLookupAt">The last lookup; null when none yet.</param>
/// <param name="LastError">Why the last lookup failed; null when it worked.</param>
/// <param name="Backlog">Addresses from the request log's past without a location, waiting for a lookup when there is time.</param>
/// <param name="Corrected">Requests in the request log and traffic counts that got their country afterwards, since the gateway started.</param>
public sealed record ClientLocationStatus(
    long Known, int LookupsToday, int DailyBudget, int Queued, DateTimeOffset? PausedUntil, DateTimeOffset? LastLookupAt, string? LastError,
    int Backlog = 0, long Corrected = 0);

/// <summary>The settings and status of the client location lookups (ip2location.io), for the admin UI.</summary>
public interface IClientLocationAdmin
{
    ClientLocationStatus Status { get; }

    Task<LocationSettingsInfo> GetSettingsAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Saves the settings (audited) and applies them at once. <paramref name="apiKey"/>: a new key, or null to keep the
    /// stored one; <paramref name="removeKey"/> removes it. Returns the problems; empty when saved.
    /// </summary>
    Task<IReadOnlyList<string>> SaveSettingsAsync(bool enabled, int dailyBudget, string? apiKey, bool removeKey, AuditActor actor, CancellationToken cancellationToken);
}
