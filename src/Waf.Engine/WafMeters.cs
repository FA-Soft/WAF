using System.Diagnostics;
using System.Diagnostics.Metrics;
using FASoft.Waf.Core.Configuration;

namespace FASoft.Waf.Engine;

/// <summary>
/// The gateway's own meter, <see cref="MeterName"/> (step 75), for Prometheus and OpenTelemetry: requests by outcome, kind
/// and route, blocks by kind and reason, and backend response times. Gauges of the host's state are registered on
/// <see cref="Meter"/> by the host. Labels never carry a client address, a path or a user name: only route, rule, limit
/// and list names from the configuration, attack categories and (opt-in) signature ids, which keep the number of series
/// small. Recording a request allocates nothing.
/// </summary>
public sealed class WafMeters : IDisposable
{
    public const string MeterName = "FASoft.Waf";

    /// <summary>The label values of <see cref="TrafficKind"/>, made once (no ToString per request).</summary>
    private static readonly Dictionary<TrafficKind, string> KindNames = Enum.GetValues<TrafficKind>().ToDictionary(k => k, Snake);

    private static readonly string[] OutcomeNames = ["good", "bad", "failed"];

    /// <summary>
    /// The bucket boundaries of the backend response times, in seconds: every third edge of the admin UI's response time
    /// histogram (<see cref="LatencyHistogram"/>), from about 1 ms to about 70 seconds.
    /// </summary>
    public static readonly IReadOnlyList<double> DurationBuckets =
        [.. Enumerable.Range(1, LatencyHistogram.Bins / 3).Select(i => Math.Round(LatencyHistogram.UpperEdge(i * 3) / 1000, 6))];

    private readonly Counter<long> _requests;
    private readonly Counter<long> _blocks;
    private readonly Histogram<double> _backendDuration;
    private readonly Counter<long> _acmeFailures;
    private readonly Counter<long> _detections;
    private readonly Counter<long> _blocksByCountry;
    private readonly Counter<long> _configurationFailures;
    private volatile bool _signatureIds;

    public WafMeters()
    {
        Meter = new Meter(MeterName);
        _requests = Meter.CreateCounter<long>("waf.requests", "{request}", "Requests by outcome (good, bad, failed), kind and route.");
        _blocks = Meter.CreateCounter<long>("waf.blocks", "{request}", "Refused requests by kind and reason (rule, limit, list or attack category).");
        _backendDuration = Meter.CreateHistogram("waf.backend.duration", "s", "Time spent forwarding a request to its backend.",
            advice: new InstrumentAdvice<double> { HistogramBucketBoundaries = DurationBuckets });
        _acmeFailures = Meter.CreateCounter<long>("waf.acme.failures", "{failure}", "Let's Encrypt certificates that could not be obtained or renewed.");
        _detections = Meter.CreateCounter<long>("waf.detections", "{request}",
            "Requests forwarded that a rule, attack check or limit in detection-only mode would have blocked, by reason (step 83).");
        _blocksByCountry = Meter.CreateCounter<long>("waf.blocks.by_country", "{request}",
            "Refused requests by the client's country (ISO 3166-1 alpha-2, local or unknown; never an address) (step 83).");
        _configurationFailures = Meter.CreateCounter<long>("waf.configuration.failures", "{failure}",
            "Configuration changes that could not be activated, restored or applied (step 83).");
        _configurationFailures.Add(0); // exported from the start: an alert on increase() then sees the first failure
    }

    /// <summary>The meter; the host adds its gauges to it.</summary>
    public Meter Meter { get; }

    /// <summary>Also label attack blocks with the signature id (more series; off by default).</summary>
    public bool SignatureIds
    {
        get => _signatureIds;
        set => _signatureIds = value;
    }

    /// <summary>Counts a request that was answered (<paramref name="kind"/> and <paramref name="name"/> as <see cref="TrafficClassifier.Classify"/> gives them).</summary>
    public void Record(RequestLogEntry entry, TrafficKind kind, string name) => Record(entry, kind, name, null);

    /// <summary>
    /// Counts a request that was answered. <paramref name="country"/>: the client's country code,
    /// <see cref="TrafficCounter.LocalCountry"/> or <see cref="TrafficCounter.UnknownCountry"/> (null: unknown); only
    /// refused requests are counted by country.
    /// </summary>
    public void Record(RequestLogEntry entry, TrafficKind kind, string name, string? country)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var outcome = TrafficClassifier.OutcomeOf(kind);
        var kindName = KindNames.TryGetValue(kind, out var known) ? known : "other";
        var route = entry.RouteName ?? string.Empty;
        _requests.Add(1, new KeyValuePair<string, object?>("outcome", OutcomeNames[(int)outcome]), new KeyValuePair<string, object?>("kind", kindName),
            new KeyValuePair<string, object?>("route", route));

        if (outcome == TrafficOutcome.Bad)
        {
            var tags = new TagList
            {
                { "kind", kindName },
                { "reason", name },
            };
            if (_signatureIds && kind == TrafficKind.AttackBlocked && entry.RuleName is { } signature)
            {
                tags.Add("signature", signature);
            }

            _blocks.Add(1, tags);
            _blocksByCountry.Add(1, new KeyValuePair<string, object?>("country", country ?? TrafficCounter.UnknownCountry));
        }
        else if (kind == TrafficKind.WouldBeBlocked)
        {
            _detections.Add(1, new KeyValuePair<string, object?>("reason", name));
        }

        if (entry.BackendMs is { } backend)
        {
            _backendDuration.Record(backend / 1000, new KeyValuePair<string, object?>("route", route));
        }
    }

    /// <summary>A Let's Encrypt certificate could not be obtained or renewed.</summary>
    public void AcmeFailed() => _acmeFailures.Add(1);

    /// <summary>A configuration change could not be activated, restored or applied.</summary>
    public void ConfigurationFailed() => _configurationFailures.Add(1);

    public void Dispose() => Meter.Dispose();

    /// <summary>"RuleBlocked" → "rule_blocked".</summary>
    private static string Snake(TrafficKind kind)
    {
        var text = kind.ToString();
        var builder = new System.Text.StringBuilder(text.Length + 4);
        for (var i = 0; i < text.Length; i++)
        {
            if (char.IsUpper(text[i]) && i > 0)
            {
                builder.Append('_');
            }

            builder.Append(char.ToLowerInvariant(text[i]));
        }

        return builder.ToString();
    }
}
