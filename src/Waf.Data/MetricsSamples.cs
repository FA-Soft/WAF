using Microsoft.Data.Sqlite;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Data;

/// <summary>
/// One sampled metric of the gateway (CPU, memory, queues …) in one minute: the samples' sum, number, lowest and
/// highest value. A gauge's value over a bucket is <see cref="Average"/>; a counter's samples are its increases, so
/// <see cref="Sum"/> is how much it grew in the bucket.
/// </summary>
/// <param name="BucketStart">Start of the minute, Unix seconds (UTC).</param>
/// <param name="Metric">The instrument, e.g. <c>dotnet.process.memory.working_set</c>.</param>
/// <param name="Series">The label kept (a GC generation, "cluster/destination"); empty for none.</param>
public sealed record GatewaySample(long BucketStart, string Metric, string Series, double Sum, long Count, double Min, double Max)
{
    /// <summary>Seconds between two samples.</summary>
    public const int IntervalSeconds = 15;

    /// <summary>A gauge's mean over the bucket.</summary>
    public double Average => Count > 0 ? Sum / Count : 0;

    /// <summary>A counter's increase per second over the time it was sampled in the bucket.</summary>
    public double PerSecond => Count > 0 ? Sum / (Count * (double)IntervalSeconds) : 0;
}

/// <summary>
/// The instruments kept in <c>GatewaySamples</c>: the gateway's own (<c>FASoft.Waf</c> meter) and the .NET runtime's
/// (<c>System.Runtime</c>). How a value is sampled follows from the instrument: a counter's increase, a gauge's value.
/// </summary>
public static class GatewayMetrics
{
    public const string CpuTime = "dotnet.process.cpu.time";
    public const string CpuCount = "dotnet.process.cpu.count";
    public const string WorkingSet = "dotnet.process.memory.working_set";
    public const string GcHeap = "dotnet.gc.last_collection.heap.size";
    public const string GcCollections = "dotnet.gc.collections";
    public const string GcPause = "dotnet.gc.pause.time";
    public const string Threads = "dotnet.thread_pool.thread.count";
    public const string ThreadQueue = "dotnet.thread_pool.queue.length";
    public const string MemoryLimit = "waf.memory.limit";
    public const string FailClosed = "waf.fail_closed";
    public const string ConnectionsOpen = "waf.connections.open";
    public const string ConnectionsRefused = "waf.connections.refused";
    public const string RequestLogQueue = "waf.request_log.queue";
    public const string RequestLogDropped = "waf.request_log.dropped";
    public const string TrafficCountsDropped = "waf.traffic_counts.dropped";
    public const string RateLimiterClients = "waf.rate_limiter.tracked_clients";
    public const string Bans = "waf.bans";
    public const string RouteSessions = "waf.route_sessions";
    public const string EventsSent = "waf.event_export.sent";
    public const string EventsDropped = "waf.event_export.dropped";
    public const string AlertsSent = "waf.alerts.sent";
    public const string AlertsDropped = "waf.alerts.dropped";
    public const string ConfigurationFailures = "waf.configuration.failures";
    public const string AcmeFailures = "waf.acme.failures";
    public const string BackendHealthy = "waf.backend.healthy";

    /// <summary>Every instrument sampled, with the labels that make its series (joined with "/"); the others are added up.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> All = new Dictionary<string, string[]>(StringComparer.Ordinal)
    {
        [CpuTime] = [], [CpuCount] = [], [WorkingSet] = [], [GcHeap] = [], [GcCollections] = ["gc.heap.generation"], [GcPause] = [],
        [Threads] = [], [ThreadQueue] = [], [MemoryLimit] = [], [FailClosed] = [], [ConnectionsOpen] = [], [ConnectionsRefused] = [],
        [RequestLogQueue] = [], [RequestLogDropped] = [], [TrafficCountsDropped] = [], [RateLimiterClients] = [], [Bans] = [],
        [RouteSessions] = [], [EventsSent] = [], [EventsDropped] = [], [AlertsSent] = [], [AlertsDropped] = [],
        [ConfigurationFailures] = [], [AcmeFailures] = [], [BackendHealthy] = ["cluster", "destination"],
    };
}

/// <summary>The gateway's own metrics over time, in <c>metrics.db</c> (built-in dashboards of the Performance page).</summary>
/// <remarks>
/// <c>GatewaySamples(Tier, BucketStart, Metric, Series, Sum, Count, Min, Max)</c>: written per minute (sampled every few
/// seconds), rolled up into the coarser tiers like the response times (sums of Sum and Count, lowest Min, highest
/// Max) and removed with the same retention.
/// </remarks>
public sealed partial class SqliteMetricsStore
{
    /// <summary>Adds the samples of finished minutes (a minute written twice adds up).</summary>
    public async Task WriteSamplesAsync(IReadOnlyCollection<GatewaySample> samples, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(samples);
        if (samples.Count == 0)
        {
            return;
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, "PRAGMA synchronous=NORMAL;", cancellationToken).ConfigureAwait(false);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO GatewaySamples (Tier, BucketStart, Metric, Series, Sum, Count, Min, Max)
            VALUES ($tier, $bucket, $metric, $series, $sum, $count, $min, $max)
            ON CONFLICT (Tier, BucketStart, Metric, Series) DO UPDATE SET
                Sum = Sum + excluded.Sum, Count = Count + excluded.Count, Min = MIN(Min, excluded.Min), Max = MAX(Max, excluded.Max)
            """;
        command.Parameters.AddWithValue("$tier", (int)MetricsTier.Minute);
        var bucket = command.Parameters.Add("$bucket", SqliteType.Integer);
        var metric = command.Parameters.Add("$metric", SqliteType.Text);
        var series = command.Parameters.Add("$series", SqliteType.Text);
        var sum = command.Parameters.Add("$sum", SqliteType.Real);
        var count = command.Parameters.Add("$count", SqliteType.Integer);
        var min = command.Parameters.Add("$min", SqliteType.Real);
        var max = command.Parameters.Add("$max", SqliteType.Real);
        await command.PrepareAsync(cancellationToken).ConfigureAwait(false);
        foreach (var sample in samples)
        {
            bucket.Value = MetricsBuckets.Start(MetricsTier.Minute, sample.BucketStart);
            metric.Value = sample.Metric;
            series.Value = sample.Series.Length <= TrafficClassifier.MaxDestinationLength ? sample.Series : sample.Series[..TrafficClassifier.MaxDestinationLength];
            sum.Value = sample.Sum;
            count.Value = sample.Count;
            min.Value = sample.Min;
            max.Value = sample.Max;
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The samples of <paramref name="metrics"/> in [<paramref name="from"/>, <paramref name="to"/>) per bucket of
    /// <paramref name="tier"/> (minute or coarser), finer rows of the newest part added into their bucket.
    /// </summary>
    public async Task<List<GatewaySample>> ReadSamplesAsync(
        DateTimeOffset from, DateTimeOffset to, MetricsTier tier, IReadOnlyCollection<string> metrics, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(metrics);
        tier = tier == MetricsTier.Second ? MetricsTier.Minute : tier;
        var result = new Dictionary<(long, string, string), GatewaySample>();
        if (metrics.Count == 0 || !File.Exists(DatabasePath))
        {
            return [];
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        var state = await ReadStateAsync(connection, cancellationToken).ConfigureAwait(false);
        var range = RangeSql(command, Segments(state, tier, MetricsTier.Minute, MetricsBuckets.Start(tier, from.ToUnixTimeSeconds()), EndSeconds(to)));
        var names = metrics.Select((m, i) =>
        {
            command.Parameters.AddWithValue("$m" + i.ToString(System.Globalization.CultureInfo.InvariantCulture), m);
            return "$m" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
        });
        command.CommandText = $"SELECT BucketStart, Metric, Series, Sum, Count, Min, Max FROM GatewaySamples WHERE {range} AND Metric IN ({string.Join(", ", names)})";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            var row = new GatewaySample(
                MetricsBuckets.Start(tier, reader.GetInt64(0)), reader.GetString(1), reader.GetString(2),
                reader.GetDouble(3), reader.GetInt64(4), reader.GetDouble(5), reader.GetDouble(6));
            var key = (row.BucketStart, row.Metric, row.Series);
            result[key] = result.TryGetValue(key, out var seen)
                ? seen with { Sum = seen.Sum + row.Sum, Count = seen.Count + row.Count, Min = Math.Min(seen.Min, row.Min), Max = Math.Max(seen.Max, row.Max) }
                : row;
        }

        return [.. result.Values.OrderBy(s => s.BucketStart)];
    }

    /// <summary>Rolls the samples up into a coarser tier.</summary>
    private static string SampleRollupSql(string bucket, string range) => $"""
        DELETE FROM GatewaySamples WHERE Tier = $tier AND {range};
        INSERT INTO GatewaySamples (Tier, BucketStart, Metric, Series, Sum, Count, Min, Max)
            SELECT $tier, {bucket}, Metric, Series, SUM(Sum), SUM(Count), MIN(Min), MAX(Max) FROM GatewaySamples
            WHERE Tier = $finer AND {range}
            GROUP BY {bucket}, Metric, Series;

        """;
}
