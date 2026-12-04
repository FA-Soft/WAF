using Microsoft.Data.Sqlite;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Data;

/// <summary>What <see cref="SqliteMetricsStore.ReadBreakdownAsync"/> splits the requests by, besides the bucket.</summary>
[Flags]
public enum TrafficGrouping
{
    None = 0,
    Kind = 1,
    Name = 2,
    Route = 4,
}

/// <summary>Requests of one bucket with one kind, name and route (empty or 0 for what was not grouped on).</summary>
public sealed record TrafficBreakdownRow(long Start, TrafficKind Kind, string Name, string Route, long Count);

public sealed partial class SqliteMetricsStore
{
    /// <summary>
    /// The requests of the query per bucket of its tier (minute or coarser), split by <paramref name="grouping"/>; the
    /// route and type filters apply, the source filters not. Only buckets with requests are returned.
    /// </summary>
    public async Task<List<TrafficBreakdownRow>> ReadBreakdownAsync(TrafficQuery query, TrafficGrouping grouping, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);

        var result = new Dictionary<(long, int, string, string), long>();
        if (!File.Exists(DatabasePath))
        {
            return [];
        }

        var plain = query with { Sources = null, Destinations = null, Networks = null, Countries = null };
        var tier = plain.Tier == MetricsTier.Second ? MetricsTier.Minute : plain.Tier;
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        var range = await RangeAsync(connection, command, plain, tier, MetricsTier.Second, cancellationToken).ConfigureAwait(false);
        var (_, where) = Filter(command, plain, range);
        var kind = grouping.HasFlag(TrafficGrouping.Kind) ? "Kind" : "0";
        var name = grouping.HasFlag(TrafficGrouping.Name) ? "Name" : "''";
        var route = grouping.HasFlag(TrafficGrouping.Route) ? "Route" : "''";
        var groups = string.Concat(new[] { kind, name, route }.Where(c => c is "Kind" or "Name" or "Route").Select(c => ", " + c));
        command.CommandText = $"SELECT BucketStart, {kind}, {name}, {route}, SUM(Count) FROM TrafficCounts WHERE {where} GROUP BY BucketStart{groups}";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            // Rows of a finer tier (the part not rolled up yet) count in the bucket that holds them.
            var key = (MetricsBuckets.Start(tier, reader.GetInt64(0)), reader.GetInt32(1), reader.GetString(2), reader.GetString(3));
            result[key] = result.GetValueOrDefault(key) + reader.GetInt64(4);
        }

        return [.. result.Select(r => new TrafficBreakdownRow(r.Key.Item1, (TrafficKind)r.Key.Item2, r.Key.Item3, r.Key.Item4, r.Value)).OrderBy(r => r.Start)];
    }
}
