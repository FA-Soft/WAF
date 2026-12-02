using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>How a destination of the event export is doing (step 76), since the settings were last applied.</summary>
/// <param name="Connected">TCP and TLS: connected now. UDP: the last message could be sent.</param>
/// <param name="Sent">Messages sent.</param>
/// <param name="Dropped">Events dropped because the queue was full (the server too slow or unreachable).</param>
/// <param name="Queued">Events waiting.</param>
/// <param name="LastError">The last problem in plain words (English, translated where shown); null when none.</param>
/// <param name="LastErrorAt">When it happened.</param>
/// <param name="LastSentAt">When a message was last sent.</param>
public sealed record EventExportStatus(
    bool Connected, long Sent, long Dropped, int Queued, string? LastError, DateTimeOffset? LastErrorAt, DateTimeOffset? LastSentAt);

/// <summary>A destination as entered on the Event export page.</summary>
/// <param name="Id">0 for a new destination.</param>
/// <param name="ClientPfx">TLS: a new client certificate (PFX file); null keeps the stored one.</param>
/// <param name="ClientPfxPassword">Its password; null or empty without.</param>
/// <param name="RemoveClientCertificate">Remove the stored client certificate.</param>
public sealed record EventExportInput(
    int Id, string Name, bool Enabled, string Host, int Port, string Transport, string Framing, string Format, string Filter, string TrustedCaPem,
    byte[]? ClientPfx, string? ClientPfxPassword, bool RemoveClientCertificate);

/// <summary>The result of "Send a test event": whether it worked, in plain words (English, translated where shown).</summary>
public sealed record EventExportTestResult(bool Ok, string Message);

/// <summary>The Event export page's view of the export (step 76).</summary>
public interface IEventExportAdmin
{
    Task<IReadOnlyList<EventExportDestination>> ListAsync(CancellationToken cancellationToken);

    /// <summary>The status of a destination; null when it is switched off or unknown.</summary>
    EventExportStatus? Status(int id);

    /// <summary>Saves a destination and applies it at once; the problems when it cannot be saved (and its id when it was).</summary>
    Task<(int Id, IReadOnlyList<string> Problems)> SaveAsync(EventExportInput input, AuditActor actor, CancellationToken cancellationToken);

    Task<bool> DeleteAsync(int id, AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Sends one test event to the destination now, over a new connection, and says how it went.</summary>
    Task<EventExportTestResult> TestAsync(int id, CancellationToken cancellationToken);
}
