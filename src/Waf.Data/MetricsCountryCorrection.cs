using System.Globalization;
using Microsoft.Data.Sqlite;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Data;

/// <summary>Corrections of the counts by country, for requests whose client's location became known later.</summary>
public sealed partial class SqliteMetricsStore
{
    /// <summary>
    /// Moves requests that were counted as <see cref="TrafficCounter.UnknownCountry"/> to the country they came from,
    /// once their client's location is known: in all requests by country, and for bad requests also as a source
    /// country. Returns how many requests were moved.
    /// </summary>
    /// <remarks>
    /// Each move goes to the finest tier that still holds its minute (the minutes themselves, or a coarser bucket after
    /// the minutes were removed). The coarser tiers made from it are rolled up again from that bucket on the next
    /// maintenance run, like a late count; a coarser tier that can no longer be made again (its finer rows are gone) gets
    /// the move directly. A move never takes more than the bucket counted as unknown, so a request that was counted with
    /// a country after all (an offline country file) or not at all is not moved twice.
    /// </remarks>
    public async Task<long> MoveFromUnknownCountryAsync(IReadOnlyList<CountryMove> moves, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(moves);
        if (moves.Count == 0 || !File.Exists(DatabasePath))
        {
            return 0;
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, "PRAGMA synchronous=NORMAL;", cancellationToken).ConfigureAwait(false);
        var state = await ReadStateAsync(connection, cancellationToken).ConfigureAwait(false);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        var reopen = new Dictionary<MetricsTier, long>();
        long moved = 0;
        foreach (var move in moves.Where(m => m.Count > 0 && TrafficCounter.IsCountryCode(m.Country)))
        {
            // The finest tier that still holds this minute.
            var tier = MetricsBuckets.Tiers.Where(t => t != MetricsTier.Second)
                .Cast<MetricsTier?>()
                .FirstOrDefault(t => MetricsBuckets.Start(t!.Value, move.Minute) >= state[t.Value].DeletedBefore);
            if (tier is not { } finest)
            {
                continue; // older than everything kept
            }

            var count = await MoveAsync(connection, transaction, finest, MetricsBuckets.Start(finest, move.Minute), move, move.Count, cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                continue;
            }

            moved += count;
            await SpreadAsync(connection, transaction, state, reopen, finest, move, count, cancellationToken).ConfigureAwait(false);
        }

        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = "UPDATE RollupState SET DoneUntil = $start WHERE Tier = $tier AND DoneUntil > $start";
            var tierParameter = command.Parameters.Add("$tier", SqliteType.Integer);
            var startParameter = command.Parameters.Add("$start", SqliteType.Integer);
            foreach (var (tier, start) in reopen)
            {
                tierParameter.Value = (int)tier;
                startParameter.Value = start;
                await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return moved;
    }

    /// <summary>
    /// The tiers made from <paramref name="finer"/>: rolled up again from the moved bucket when its finer rows are all
    /// still there, otherwise corrected directly (when the bucket was rolled up already).
    /// </summary>
    private static async Task SpreadAsync(
        SqliteConnection connection, SqliteTransaction transaction, Dictionary<MetricsTier, (long DoneUntil, long DeletedBefore)> state,
        Dictionary<MetricsTier, long> reopen, MetricsTier finer, CountryMove move, long count, CancellationToken cancellationToken)
    {
        foreach (var tier in MetricsBuckets.CoarserOf(finer))
        {
            var start = MetricsBuckets.Start(tier, move.Minute);
            if (start >= state[tier].DoneUntil)
            {
                continue; // not rolled up yet: the rollup takes the corrected rows
            }

            if (start >= MetricsBuckets.Ceiling(tier, state[finer].DeletedBefore))
            {
                Reopen(reopen, tier, start);
                foreach (var further in Further(tier))
                {
                    Reopen(reopen, further, MetricsBuckets.Start(further, move.Minute));
                }

                continue;
            }

            if (start >= state[tier].DeletedBefore)
            {
                await MoveAsync(connection, transaction, tier, start, move, count, cancellationToken).ConfigureAwait(false);
                await SpreadAsync(connection, transaction, state, reopen, tier, move, count, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Every tier made from <paramref name="tier"/>, directly or further up.</summary>
    private static IEnumerable<MetricsTier> Further(MetricsTier tier) =>
        MetricsBuckets.CoarserOf(tier).SelectMany(c => Further(c).Prepend(c));

    private static void Reopen(Dictionary<MetricsTier, long> reopen, MetricsTier tier, long start) =>
        reopen[tier] = reopen.TryGetValue(tier, out var current) ? Math.Min(current, start) : start;

    /// <summary>Moves at most <paramref name="wanted"/> requests of one bucket from unknown to the country; returns how many.</summary>
    private static async Task<long> MoveAsync(
        SqliteConnection connection, SqliteTransaction transaction, MetricsTier tier, long bucket, CountryMove move, long wanted, CancellationToken cancellationToken)
    {
        long available;
        await using (var read = connection.CreateCommand())
        {
            read.Transaction = transaction;
            read.CommandText = "SELECT Count FROM CountryTraffic WHERE Tier = $tier AND BucketStart = $bucket AND Country = $unknown AND Kind = $kind";
            read.Parameters.AddWithValue("$tier", (int)tier);
            read.Parameters.AddWithValue("$bucket", bucket);
            read.Parameters.AddWithValue("$unknown", TrafficCounter.UnknownCountry);
            read.Parameters.AddWithValue("$kind", (int)move.Kind);
            available = Convert.ToInt64(await read.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) ?? 0L, CultureInfo.InvariantCulture);
        }

        var count = Math.Min(available, wanted);
        if (count <= 0)
        {
            return 0;
        }

        var outcome = TrafficClassifier.OutcomeOf(move.Kind);
        var sql = $"""
            UPDATE CountryTraffic SET Count = Count - $count WHERE Tier = $tier AND BucketStart = $bucket AND Country = $unknown AND Kind = $kind;
            DELETE FROM CountryTraffic WHERE Tier = $tier AND BucketStart = $bucket AND Country = $unknown AND Kind = $kind AND Count <= 0;
            {InsertTopSql("CountryTraffic", "Country")};
            """;
        if (outcome == TrafficOutcome.Bad)
        {
            sql += InsertTopSql("CountryCounts", "Country") + ";";
        }

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.Parameters.AddWithValue("$tier", (int)tier);
        command.Parameters.AddWithValue("$bucket", bucket);
        command.Parameters.AddWithValue("$unknown", TrafficCounter.UnknownCountry);
        command.Parameters.AddWithValue("$kind", (int)move.Kind);
        command.Parameters.AddWithValue("$count", count);
        command.Parameters.AddWithValue("$value", move.Country);
        command.Parameters.AddWithValue("$outcome", (int)outcome);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return count;
    }
}
