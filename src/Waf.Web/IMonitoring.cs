using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>What the monitoring is doing now (step 75).</summary>
/// <param name="AdminUrl">The metrics address on this machine (the admin listener).</param>
/// <param name="PortListening">True while the metrics port for other machines is open.</param>
/// <param name="OtlpExporting">True while metrics are exported over OTLP.</param>
/// <param name="LastError">Why the port or the export could not be started; null when they could.</param>
public sealed record MonitoringStatus(string AdminUrl, bool PortListening, bool OtlpExporting, string? LastError);

/// <summary>The form of the Monitoring page.</summary>
/// <param name="GrafanaUrl">The Grafana with the gateway's dashboards (step 83); empty: none.</param>
public sealed record MonitoringInput(
    int Port, string AllowedNetworks, bool SignatureIds, string OtlpEndpoint, string OtlpProtocol, string? OtlpHeaders, int OtlpIntervalSeconds,
    string GrafanaUrl = "");

/// <summary>The Prometheus endpoint and the OpenTelemetry export (step 75).</summary>
public interface IMonitoring
{
    MonitoringStatus Status { get; }

    Task<MonitoringSettings> GetAsync(CancellationToken cancellationToken);

    /// <summary>Checks and saves the settings and applies them at once; the problems, empty when saved. Audited.</summary>
    Task<IReadOnlyList<string>> SaveAsync(MonitoringInput input, AuditActor actor, CancellationToken cancellationToken);

    /// <summary>Makes a new bearer token for the metrics port (the old one stops working); returns it, to show once. Audited.</summary>
    Task<string> NewTokenAsync(AuditActor actor, CancellationToken cancellationToken);

    /// <summary>True when <paramref name="token"/> is the current token of the metrics port (compared by its hash).</summary>
    Task<bool> IsTokenAsync(string token, CancellationToken cancellationToken);
}
