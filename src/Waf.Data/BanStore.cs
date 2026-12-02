using Microsoft.Data.Sqlite;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Data;

/// <summary>
/// The bans (step 72), in <c>bans.db</c>: the running gateway writes every ban, so <c>wafctl bans</c> can list them and a
/// restart keeps them; <c>wafctl bans remove</c> marks a ban as lifted, and the gateway lifts it within seconds. The
/// gateway's memory is what is enforced; this file is its copy.
/// </summary>
public sealed class BanStore(StoragePaths paths)
{
    public const string FileName = "bans.db";

    private string ConnectionString => new SqliteConnectionStringBuilder
    {
        DataSource = Path.Combine(paths.DataDirectory, FileName),
        Mode = SqliteOpenMode.ReadWriteCreate,
        Cache = SqliteCacheMode.Private,
        DefaultTimeout = 5,
    }.ToString();

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(paths.DataDirectory);
        var connection = new SqliteConnection(ConnectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS Bans (
                Network TEXT NOT NULL PRIMARY KEY,
                SinceMs INTEGER NOT NULL,
                UntilMs INTEGER NOT NULL,
                Reason TEXT NOT NULL,
                Offence INTEGER NOT NULL,
                ByUser TEXT NULL,
                RemovedMs INTEGER NULL,
                RemovedBy TEXT NULL);
            """;
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return connection;
    }

    /// <summary>Stores a ban (replacing an earlier one of the same network).</summary>
    public async Task SaveAsync(Ban ban, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(ban);
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Bans (Network, SinceMs, UntilMs, Reason, Offence, ByUser, RemovedMs, RemovedBy)
            VALUES ($network, $since, $until, $reason, $offence, $by, NULL, NULL)
            ON CONFLICT(Network) DO UPDATE SET SinceMs = excluded.SinceMs, UntilMs = excluded.UntilMs, Reason = excluded.Reason,
                Offence = excluded.Offence, ByUser = excluded.ByUser,
                -- Writing the same ban again (it is written in the background too) keeps a lift; a newer ban replaces it.
                RemovedMs = CASE WHEN excluded.SinceMs > Bans.SinceMs THEN NULL ELSE Bans.RemovedMs END,
                RemovedBy = CASE WHEN excluded.SinceMs > Bans.SinceMs THEN NULL ELSE Bans.RemovedBy END;
            """;
        command.Parameters.AddWithValue("$network", ban.Network);
        command.Parameters.AddWithValue("$since", ban.Since.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$until", ban.Until.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$reason", ban.Reason.Length > 500 ? ban.Reason[..500] : ban.Reason);
        command.Parameters.AddWithValue("$offence", ban.Offence);
        command.Parameters.AddWithValue("$by", (object?)ban.By ?? DBNull.Value);
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Marks the ban of <paramref name="network"/> as lifted; false when it has none that is still running.</summary>
    public async Task<bool> MarkRemovedAsync(string network, string by, DateTimeOffset at, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE Bans SET RemovedMs = $at, RemovedBy = $by WHERE Network = $network AND RemovedMs IS NULL AND UntilMs > $at";
        command.Parameters.AddWithValue("$network", network);
        command.Parameters.AddWithValue("$by", by);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false) > 0;
    }

    /// <summary>The bans that have not ended and were not lifted.</summary>
    public async Task<IReadOnlyList<Ban>> GetActiveAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT Network, SinceMs, UntilMs, Reason, Offence, ByUser FROM Bans
            WHERE RemovedMs IS NULL AND UntilMs > $now ORDER BY SinceMs DESC
            """;
        command.Parameters.AddWithValue("$now", now.ToUnixTimeMilliseconds());
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        var bans = new List<Ban>();
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            bans.Add(new Ban(
                reader.GetString(0), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1)), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(2)),
                reader.GetString(3), reader.GetInt32(4), reader.IsDBNull(5) ? null : reader.GetString(5)));
        }

        return bans;
    }

    /// <summary>The networks whose ban was lifted after <paramref name="since"/> (by <c>wafctl</c> or the admin UI).</summary>
    public async Task<IReadOnlyList<(string Network, DateTimeOffset At)>> GetRemovedSinceAsync(DateTimeOffset since, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Network, RemovedMs FROM Bans WHERE RemovedMs > $since";
        command.Parameters.AddWithValue("$since", since.ToUnixTimeMilliseconds());
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        var removed = new List<(string, DateTimeOffset)>();
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            removed.Add((reader.GetString(0), DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1))));
        }

        return removed;
    }

    /// <summary>Deletes bans that ended or were lifted more than a day ago.</summary>
    public async Task DeleteOldAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM Bans WHERE UntilMs < $cutoff OR RemovedMs < $cutoff";
        command.Parameters.AddWithValue("$cutoff", (now - TimeSpan.FromDays(1)).ToUnixTimeMilliseconds());
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }
}
