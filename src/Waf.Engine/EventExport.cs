namespace FASoft.Waf.Engine;

/// <summary>
/// Hands requests to the event export (step 76): syslog servers and SIEMs. Called on the request path for every request,
/// so <see cref="Offer"/> must never block, allocate much or throw: it only checks the filters and queues the entry.
/// </summary>
public interface IEventExport
{
    void Offer(RequestLogEntry entry);
}

/// <summary>What a destination receives. Each includes the ones above it.</summary>
public enum ExportFilter
{
    /// <summary>Security events only: the WAF unavailable and back, sign-ins and lockouts, configuration changes (the audit log).</summary>
    Security,

    /// <summary>Also every request with a WAF event: blocked, rate limited, challenged, banned, detected or logged.</summary>
    Blocked,

    /// <summary>Also every other request.</summary>
    All,
}

/// <summary>The message format inside the syslog message.</summary>
public enum ExportFormat
{
    /// <summary>One JSON object per message.</summary>
    Json,

    /// <summary>ArcSight Common Event Format (CEF), for SIEMs such as ArcSight, QRadar and Microsoft Sentinel.</summary>
    Cef,
}

/// <summary>
/// An event that is not a request: an entry of the audit log (sign-ins, configuration changes, …), or the WAF becoming
/// unavailable or available again.
/// </summary>
/// <param name="Timestamp">When it happened.</param>
/// <param name="Name">What happened, e.g. <c>signin.succeeded</c>, <c>config.saved</c> or <see cref="WafUnavailable"/>.</param>
/// <param name="Category">The audit category (<c>SignIn</c>, <c>Configuration</c>, <c>Security</c>, <c>Maintenance</c>) or <c>Gateway</c>.</param>
/// <param name="User">Who did it; null for the gateway itself.</param>
/// <param name="ClientIp">From where; null when not known.</param>
/// <param name="Summary">One line in plain words (the audit log's summary, never its details).</param>
public sealed record SecurityEvent(DateTimeOffset Timestamp, string Name, string Category, string? User, string? ClientIp, string Summary)
{
    /// <summary>The WAF became unavailable: every public request is refused (fail-closed).</summary>
    public const string WafUnavailable = "waf.unavailable";

    /// <summary>The WAF is available again.</summary>
    public const string WafAvailable = "waf.available";

    /// <summary>A test event from the Event export page.</summary>
    public const string Test = "export.test";

    /// <summary>The category of events of the gateway itself.</summary>
    public const string GatewayCategory = "Gateway";
}

/// <summary>One queued event: a request or a security event. A struct, so queuing a request allocates nothing.</summary>
public readonly record struct ExportItem(RequestLogEntry? Request, SecurityEvent? Security);

/// <summary>Which requests a filter lets through.</summary>
public static class ExportFilters
{
    /// <summary>Whether a destination with <paramref name="filter"/> receives <paramref name="entry"/>.</summary>
    public static bool Accepts(ExportFilter filter, RequestLogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return filter switch
        {
            ExportFilter.All => true,
            ExportFilter.Blocked => entry.Event is not null,
            _ => false,
        };
    }
}
