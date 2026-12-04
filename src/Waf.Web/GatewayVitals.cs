namespace FASoft.Waf.Web;

/// <summary>
/// The gateway's own metrics as sampled in the process (CPU, memory, queues, backend health …), for the built-in
/// dashboards; kept over time in metrics.db when the traffic history is on.
/// </summary>
public interface IGatewayVitals
{
    /// <summary>
    /// The newest sample of an instrument per series (see <c>GatewayMetrics</c>): a gauge's value, a counter's increase
    /// per second since the sample before. Empty before the first samples.
    /// </summary>
    IReadOnlyDictionary<string, double> Latest(string metric);

    /// <summary>When the gateway started.</summary>
    DateTimeOffset Started { get; }
}
