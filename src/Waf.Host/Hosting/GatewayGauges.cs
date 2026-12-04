using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Core;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Proxy;
using FASoft.Waf.Web;
using Yarp.ReverseProxy;
using Yarp.ReverseProxy.Health;
using Yarp.ReverseProxy.Model;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// The gauges of the gateway's state on the <c>FASoft.Waf</c> meter (step 75). Read when the metrics are collected, from
/// memory only. Labels are route, cluster, destination and host names from the configuration; never a client address.
/// </summary>
internal sealed class GatewayGauges
{
    private long _configurationVersion;

    public GatewayGauges(WafMeters meters, IServiceProvider services, long startVersion)
    {
        _configurationVersion = startVersion;
        var meter = meters.Meter;
        var engines = services.GetRequiredService<WafEngineHolder>();

        meter.CreateObservableGauge("waf.fail_closed", () => engines.Current is null ? 1 : 0, "{state}",
            "1 while the WAF is unavailable and public traffic is refused (fail-closed), else 0.");
        meter.CreateObservableGauge("waf.configuration.version", () => Interlocked.Read(ref _configurationVersion), "{version}",
            "The active configuration version.");
        meter.CreateObservableGauge("waf.rate_limiter.tracked_clients", () => engines.Current?.RateLimiter.TrackedCount ?? 0, "{client}",
            "Rate-limit counters held in memory.");

        meter.CreateObservableGauge("waf.backend.healthy", () => BackendHealth(services), "{state}",
            "1 while a backend destination is healthy (or not checked), 0 while it is marked unhealthy.");
        meter.CreateObservableGauge("waf.certificate.expiry_days", () => CertificateDays(services), "d",
            "Days until the certificate of a host name expires (negative: expired).");

        meter.CreateObservableGauge("waf.request_log.queue", () => services.GetService<IRequestLogMonitor>()?.Statistics?.Queued ?? 0, "{entry}",
            "Request log entries waiting to be written.");
        meter.CreateObservableCounter("waf.request_log.dropped", () => services.GetService<IRequestLogMonitor>()?.Statistics?.Dropped ?? 0, "{entry}",
            "Request log entries dropped because the queue was full.");
        meter.CreateObservableCounter("waf.traffic_counts.dropped", () => services.GetService<IRequestMetricsMonitor>()?.Statistics?.Dropped ?? 0, "{request}",
            "Requests not counted because too many counts were waiting (MaxPendingCounts).");

        meter.CreateObservableGauge("waf.route_sessions", () => services.GetRequiredService<RouteAccessSessions>().Count, "{session}",
            "Open sign-in sessions of protected routes.");
        meter.CreateObservableGauge("waf.bans", () => services.GetRequiredService<BanList>().Count, "{ban}", "Banned client addresses.");
        meter.CreateObservableGauge("waf.connections.open", () => services.GetRequiredService<ConnectionGuard>().Statistics.Open, "{connection}",
            "Open connections on the public ports.");
        meter.CreateObservableCounter("waf.connections.refused", () =>
        {
            var s = services.GetRequiredService<ConnectionGuard>().Statistics;
            return s.RefusedTotal + s.RefusedPerClient + s.RefusedRate + s.RefusedBanned;
        }, "{connection}", "Connections refused by the connection limits or a ban.");

        meter.CreateObservableCounter("waf.event_export.sent", () => services.GetService<EventExportService>()?.Sent ?? 0, "{event}",
            "Events sent to syslog servers and SIEMs (step 76).");
        meter.CreateObservableCounter("waf.event_export.dropped", () => services.GetService<EventExportService>()?.Dropped ?? 0, "{event}",
            "Events not sent to a syslog server or SIEM because its queue was full (the server slow or unreachable).");

        meter.CreateObservableCounter("waf.alerts.sent", () => services.GetService<AlertService>()?.Sent ?? 0, "{alert}",
            "Alerts delivered to webhooks (step 76.2).");
        meter.CreateObservableCounter("waf.alerts.dropped", () => services.GetService<AlertService>()?.Dropped ?? 0, "{alert}",
            "Alerts given up: the webhook kept failing after the retries, or its queue was full.");

        meter.CreateObservableGauge("waf.ha.in_sync", () => PairInSync(services), "{state}",
            "High availability: 1 while the pair is in sync, 0 while not; nothing when not paired.");

        // Step 83: what the Gateway health dashboard and the memory alert need besides the .NET runtime's own metrics.
        meter.CreateObservableGauge("waf.memory.limit", () => GC.GetGCMemoryInfo().TotalAvailableMemoryBytes, "By",
            "The memory the gateway may use: the container or job limit, else the machine's memory.");
        var build = new KeyValuePair<string, object?>("version", ProductInfo.Version);
        meter.CreateObservableGauge("waf.build_info", () => new Measurement<int>(1, build), "{info}",
            "Always 1; the label version is the gateway's version.");
        var started = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        meter.CreateObservableGauge("waf.start_time", () => started, "s",
            "When the gateway started, in Unix seconds (uptime: time() - waf_start_time_seconds).");
    }

    /// <summary>A configuration version was activated.</summary>
    public void Activated(long version) => Interlocked.Exchange(ref _configurationVersion, version);

    private static IEnumerable<Measurement<int>> BackendHealth(IServiceProvider services)
    {
        var state = services.GetService<IProxyStateLookup>();
        if (state is null)
        {
            yield break;
        }

        foreach (var cluster in state.GetClusters())
        {
            foreach (var destination in cluster.Destinations.Values)
            {
                var health = destination.Health;
                var healthy = health.Active != DestinationHealth.Unhealthy && health.Passive != DestinationHealth.Unhealthy;
                yield return new Measurement<int>(healthy ? 1 : 0,
                    new KeyValuePair<string, object?>("cluster", cluster.ClusterId), new KeyValuePair<string, object?>("destination", destination.DestinationId));
            }
        }
    }

    private static IEnumerable<Measurement<double>> CertificateDays(IServiceProvider services)
    {
        var now = DateTime.UtcNow;
        foreach (var status in services.GetService<ICertificateManager>()?.Statuses ?? [])
        {
            if (status.NotAfterUtc is { } notAfter)
            {
                yield return new Measurement<double>(Math.Round((notAfter - now).TotalDays, 2), new KeyValuePair<string, object?>("host", status.HostName));
            }
        }
    }

    private static IEnumerable<Measurement<int>> PairInSync(IServiceProvider services)
    {
        if (services.GetService<IHighAvailability>()?.Status is { IsPaired: true } pair)
        {
            yield return new Measurement<int>(pair.InSync ? 1 : 0, new KeyValuePair<string, object?>("role", pair.Role == HaRole.Primary ? "primary" : "standby"));
        }
    }
}
