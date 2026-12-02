using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>How a webhook is doing (step 76.2), since the settings were last applied.</summary>
/// <param name="Sent">Alerts delivered.</param>
/// <param name="Dropped">Alerts given up: still failing after the retries, or the queue full.</param>
/// <param name="LastError">The last problem in plain words (English, translated where shown); null when the last delivery worked.</param>
/// <param name="LastErrorAt">When it happened.</param>
/// <param name="LastSentAt">When an alert was last delivered.</param>
public sealed record WebhookStatus(long Sent, long Dropped, string? LastError, DateTimeOffset? LastErrorAt, DateTimeOffset? LastSentAt);

/// <summary>A webhook as entered on the Event export page.</summary>
/// <param name="Id">0 for a new webhook.</param>
/// <param name="Url">The URL; empty keeps the stored one (of an existing webhook).</param>
/// <param name="Alerts">The alert kinds it receives (<c>AlertKinds</c>).</param>
public sealed record WebhookInput(int Id, string Name, bool Enabled, string Url, string Format, IReadOnlyList<string> Alerts);

/// <summary>The result of saving a webhook.</summary>
/// <param name="Id">Its id; 0 when it was not saved.</param>
/// <param name="Secret">A new webhook: its signing secret, shown once.</param>
/// <param name="Problems">Why it was not saved; empty when it was.</param>
public sealed record WebhookSaveResult(int Id, string? Secret, IReadOnlyList<string> Problems);

/// <summary>The Event export page's view of the alert webhooks (step 76.2).</summary>
public interface IAlertWebhooks
{
    Task<IReadOnlyList<WebhookDestination>> ListAsync(CancellationToken cancellationToken);

    /// <summary>The status of a webhook; null when it is switched off or unknown.</summary>
    WebhookStatus? Status(int id);

    Task<WebhookSaveResult> SaveAsync(WebhookInput input, AuditActor actor, CancellationToken cancellationToken);

    /// <summary>A new signing secret for the webhook (shown once); null when it does not exist.</summary>
    Task<string?> NewSecretAsync(int id, AuditActor actor, CancellationToken cancellationToken);

    Task<bool> DeleteAsync(int id, AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Sends a test alert to the webhook now and says how it went, in plain words.</summary>
    Task<EventExportTestResult> TestAsync(int id, CancellationToken cancellationToken);
}
