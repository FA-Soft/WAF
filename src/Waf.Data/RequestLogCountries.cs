using Microsoft.Data.Sqlite;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Data;

/// <summary>A client address with request log entries whose country is not known.</summary>
/// <param name="Ip">The client address as logged.</param>
/// <param name="LastSeen">Its newest entry without a country.</param>
public sealed record UnlocatedClient(string Ip, DateTimeOffset LastSeen);

/// <summary>Requests of one minute and kind whose country became known later: counted as "unknown" in the traffic counts.</summary>
/// <param name="Minute">Start of the minute (Unix seconds).</param>
/// <param name="Kind">What the requests counted as.</param>
/// <param name="Country">The country they came from (ISO code).</param>
/// <param name="Count">How many.</param>
public sealed record CountryMove(long Minute, TrafficKind Kind, string Country, long Count);

/// <summary>
/// The countries of request log entries (<c>events.db</c>) that were logged before their client's location was known:
/// finds those clients, and fills in the country once it is looked up.
/// </summary>
public sealed class RequestLogCountries(StoragePaths paths)
{
    /// <summary>Entries updated per transaction, so a client with very many entries never holds the log's writer up long.</summary>
    internal const int BatchSize = 2_000;

    private string DatabasePath => Path.Combine(paths.DataDirectory, SqliteRequestLogStore.FileName);

    /// <summary>
    /// Client addresses with entries older than <paramref name="before"/> and no country, the most recently seen first;
    /// at most <paramref name="limit"/>. Empty when there is no request log.
    /// </summary>
    public async Task<IReadOnlyList<UnlocatedClient>> FindUnlocatedAsync(DateTimeOffset before, int limit, CancellationToken cancellationToken)
    {
        var result = new List<UnlocatedClient>();
        if (!File.Exists(DatabasePath))
        {
            return result;
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT ClientIp, MAX(TimestampMs) FROM RequestEvents
            WHERE Country IS NULL AND TimestampMs < $before
            GROUP BY ClientIp ORDER BY MAX(TimestampMs) DESC LIMIT $limit
            """;
        command.Parameters.AddWithValue("$before", before.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            result.Add(new UnlocatedClient(reader.GetString(0), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1))));
        }

        return result;
    }

    /// <summary>
    /// Sets <paramref name="country"/> on the entries of <paramref name="ip"/> older than <paramref name="before"/> that
    /// have none, and returns them per minute and kind, so the traffic counts can move them from "unknown" too. An IPv4
    /// address also matches its IPv4-mapped IPv6 form (<c>::ffff:203.0.113.7</c>), as a dual-stack listener logs it.
    /// </summary>
    public async Task<IReadOnlyList<CountryMove>> AssignAsync(string ip, string country, DateTimeOffset before, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(ip);
        ArgumentException.ThrowIfNullOrEmpty(country);
        var mapped = System.Net.IPAddress.TryParse(ip, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            ? "::ffff:" + ip
            : ip;
        var moves = new Dictionary<(long Minute, TrafficKind Kind), long>();
        if (!File.Exists(DatabasePath))
        {
            return [];
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        while (true)
        {
            await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            var ids = new List<long>();
            await using (var select = connection.CreateCommand())
            {
                select.Transaction = transaction;
                select.CommandText = """
                    SELECT Id, TimestampMs, Method, Host, Path, RouteName, Action, Event, RuleName, Detail, Destination, StatusCode
                    FROM RequestEvents WHERE ClientIp IN ($ip, $mapped) AND Country IS NULL AND TimestampMs < $before
                    ORDER BY Id LIMIT $limit
                    """;
                select.Parameters.AddWithValue("$ip", ip);
                select.Parameters.AddWithValue("$mapped", mapped);
                select.Parameters.AddWithValue("$before", before.ToUnixTimeMilliseconds());
                select.Parameters.AddWithValue("$limit", BatchSize);
                await using var reader = await select.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    ids.Add(reader.GetInt64(0));
                    if (ToEntry(reader, ip) is not { } entry)
                    {
                        continue;
                    }

                    var (kind, _) = TrafficClassifier.Classify(entry, failed: false);
                    var second = entry.Timestamp.ToUnixTimeSeconds();
                    var key = (second - (second % 60), kind);
                    moves[key] = moves.GetValueOrDefault(key) + 1;
                }
            }

            if (ids.Count == 0)
            {
                break;
            }

            await using (var update = connection.CreateCommand())
            {
                update.Transaction = transaction;
                update.CommandText = "UPDATE RequestEvents SET Country = $country WHERE Id = $id";
                update.Parameters.AddWithValue("$country", country);
                var id = update.Parameters.Add("$id", SqliteType.Integer);
                foreach (var value in ids)
                {
                    id.Value = value;
                    await update.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
                }
            }

            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
            if (ids.Count < BatchSize)
            {
                break;
            }
        }

        return [.. moves.Select(m => new CountryMove(m.Key.Minute, m.Key.Kind, country, m.Value)).OrderBy(m => m.Minute).ThenBy(m => m.Kind)];
    }

    /// <summary>The fields the traffic counts classify a request by; null for a row that cannot be read (an unknown action).</summary>
    private static RequestLogEntry? ToEntry(SqliteDataReader reader, string ip)
    {
        if (!Enum.TryParse<RequestAction>(reader.GetString(6), out var action))
        {
            return null;
        }

        WafEventKind? wafEvent = !reader.IsDBNull(7) && Enum.TryParse<WafEventKind>(reader.GetString(7), out var parsed) ? parsed : null;
        string? Text(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
        return new RequestLogEntry(
            DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1)), ip, reader.GetString(2), reader.GetString(3), reader.GetString(4),
            Text(5), action, wafEvent, Text(8), Text(9), Text(10), reader.GetInt32(11), 0);
    }

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadWrite,
            Cache = SqliteCacheMode.Private,
            DefaultTimeout = SqliteRequestLogStore.BusyTimeoutSeconds,
        }.ToString());
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        return connection;
    }
}
