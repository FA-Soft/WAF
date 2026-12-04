using System.Diagnostics.Metrics;
using FASoft.Waf.Engine;

namespace FASoft.Waf.UnitTests.Engine;

/// <summary>The gateway's meter (step 75): what is counted, with which labels, and that counting allocates nothing.</summary>
public sealed class WafMetersTests : IDisposable
{
    private readonly WafMeters _meters = new();
    private readonly MeterListener _listener = new();
    private readonly List<(string Instrument, double Value, Dictionary<string, object?> Tags)> _measurements = [];

    public WafMetersTests()
    {
        _listener.InstrumentPublished = (instrument, listener) =>
        {
            if (ReferenceEquals(instrument.Meter, _meters.Meter))
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        _listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) => Add(instrument, value, tags));
        _listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) => Add(instrument, value, tags));
        _listener.Start();
    }

    public void Dispose()
    {
        _listener.Dispose();
        _meters.Dispose();
    }

    private void Add(Instrument instrument, double value, ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        var copy = new Dictionary<string, object?>();
        foreach (var tag in tags)
        {
            copy[tag.Key] = tag.Value;
        }

        _measurements.Add((instrument.Name, value, copy));
    }

    private static RequestLogEntry Entry(RequestAction action, WafEventKind? kind = null, string? rule = null, string? detail = null, double? backendMs = null) =>
        new(DateTimeOffset.UtcNow, "81.82.83.84", "GET", "www.example.com", "/secret/path", "website", action, kind, rule, detail, null, 200, 1, backendMs);

    private void Record(RequestLogEntry entry)
    {
        var (kind, name) = TrafficClassifier.Classify(entry, failed: false);
        _meters.Record(entry, kind, name);
    }

    [Fact]
    public void A_forwarded_request_is_counted_by_outcome_kind_and_route_with_its_backend_time()
    {
        Record(Entry(RequestAction.Forwarded, backendMs: 25));

        var request = Assert.Single(_measurements, m => m.Instrument == "waf.requests");
        Assert.Equal(("good", "forwarded", "website"), ((string)request.Tags["outcome"]!, (string)request.Tags["kind"]!, (string)request.Tags["route"]!));
        var duration = Assert.Single(_measurements, m => m.Instrument == "waf.backend.duration");
        Assert.Equal(0.025, duration.Value, 6);
        Assert.DoesNotContain(_measurements, m => m.Instrument == "waf.blocks");
    }

    [Fact]
    public void A_block_is_counted_by_kind_and_reason_and_the_signature_only_when_asked()
    {
        var attack = Entry(RequestAction.Blocked, WafEventKind.AttackBlocked, "xss-script-tag", "CrossSiteScripting in Query 'q': <script>");
        Record(attack);
        var block = Assert.Single(_measurements, m => m.Instrument == "waf.blocks");
        Assert.Equal(("attack_blocked", "CrossSiteScripting"), ((string)block.Tags["kind"]!, (string)block.Tags["reason"]!));
        Assert.False(block.Tags.ContainsKey("signature"));

        _measurements.Clear();
        _meters.SignatureIds = true;
        Record(attack);
        Assert.Equal("xss-script-tag", Assert.Single(_measurements, m => m.Instrument == "waf.blocks").Tags["signature"]);
    }

    [Fact]
    public void Labels_never_carry_the_client_address_or_the_path()
    {
        Record(Entry(RequestAction.Blocked, WafEventKind.RuleBlocked, "no-admin"));
        Record(Entry(RequestAction.Forwarded, backendMs: 3));

        var values = _measurements.SelectMany(m => m.Tags.Values).Select(v => v?.ToString() ?? string.Empty).ToList();
        Assert.DoesNotContain(values, v => v.Contains("81.82.83.84", StringComparison.Ordinal) || v.Contains("/secret", StringComparison.Ordinal));
    }

    [Fact]
    public void Counting_a_forwarded_request_allocates_nothing_itself()
    {
        var entry = Entry(RequestAction.Forwarded, backendMs: 2);
        _listener.Dispose(); // measure the instruments alone, as an exporter's aggregation does not allocate per measurement either
        for (var i = 0; i < 100; i++)
        {
            Record(entry); // warm up
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 1000; i++)
        {
            Record(entry);
        }

        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }

    [Fact]
    public void Response_time_buckets_follow_the_admin_uis_bins()
    {
        Assert.Equal(LatencyHistogram.Bins / 3, WafMeters.DurationBuckets.Count);
        Assert.True(WafMeters.DurationBuckets.SequenceEqual(WafMeters.DurationBuckets.Order()));
        Assert.InRange(WafMeters.DurationBuckets[0], 0.0009, 0.001);
    }

    [Fact]
    public void A_block_is_counted_by_country_and_a_detection_only_match_by_reason()
    {
        var attack = Entry(RequestAction.Blocked, WafEventKind.AttackBlocked, "xss-script-tag", "CrossSiteScripting in Query 'q': <script>");
        var (kind, name) = TrafficClassifier.Classify(attack, failed: false);
        _meters.Record(attack, kind, name, "BE");
        _meters.Record(attack, kind, name, null);
        Assert.Equal(["BE", TrafficCounter.UnknownCountry],
            _measurements.Where(m => m.Instrument == "waf.blocks.by_country").Select(m => (string)m.Tags["country"]!));

        _measurements.Clear();
        Record(Entry(RequestAction.Forwarded, WafEventKind.AttackDetected, "sqli-union", "SqlInjection in Query 'q': union select"));
        var detection = Assert.Single(_measurements, m => m.Instrument == "waf.detections");
        Assert.Equal("SqlInjection", detection.Tags["reason"]);
        Assert.DoesNotContain(_measurements, m => m.Instrument is "waf.blocks" or "waf.blocks.by_country");
    }

    [Fact]
    public void A_forwarded_request_is_not_counted_by_country()
    {
        var entry = Entry(RequestAction.Forwarded);
        _meters.Record(entry, TrafficKind.Forwarded, string.Empty, "BE");
        Assert.DoesNotContain(_measurements, m => m.Instrument is "waf.blocks.by_country" or "waf.detections");
    }

    [Fact]
    public void A_failed_configuration_change_is_counted()
    {
        _meters.ConfigurationFailed();
        Assert.Equal(1, Assert.Single(_measurements, m => m.Instrument == "waf.configuration.failures").Value);
    }
}
