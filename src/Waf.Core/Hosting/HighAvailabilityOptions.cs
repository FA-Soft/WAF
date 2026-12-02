namespace FASoft.Waf.Core.Hosting;

/// <summary>Host settings of high availability (step 74), section <c>Gateway:HighAvailability</c>.</summary>
public sealed class HighAvailabilityOptions
{
    /// <summary>The configuration section these options are bound from.</summary>
    public const string SectionName = "Gateway:HighAvailability";

    /// <summary>The default replication port.</summary>
    public const int DefaultPort = 8901;

    /// <summary>
    /// The port of the replication channel (mutual TLS), opened while this gateway is paired or a pairing is open, on
    /// <see cref="GatewayEndpointOptions.PublicBindAddress"/>. 0: high availability is switched off.
    /// </summary>
    public int Port { get; set; } = DefaultPort;

    /// <summary>How often the peer is asked for its state, in seconds.</summary>
    public int CheckIntervalSeconds { get; set; } = 15;
}
