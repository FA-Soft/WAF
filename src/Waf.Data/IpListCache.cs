using Microsoft.Data.Sqlite;

namespace FASoft.Waf.Data;

/// <summary>One downloaded IP list as <c>lists.db</c> keeps it.</summary>
/// <param name="Name">The subscription's name.</param>
/// <param name="Url">Where it was downloaded from (a list is downloaded again when the address changes).</param>
/// <param name="Text">The list as downloaded (the last good one); null when it was never downloaded.</param>
/// <param name="ETag">The server's ETag, for a conditional refresh.</param>
/// <param name="LastModified">The server's Last-Modified, for a conditional refresh.</param>
/// <param name="FetchedAt">When the last good list was downloaded (or confirmed unchanged).</param>
/// <param name="AttemptedAt">When it was last tried.</param>
/// <param name="LastError">Why the last attempt failed; null when it worked.</param>
public sealed record CachedIpList(
    string Name, string Url, string? Text, string? ETag, string? LastModified, DateTimeOffset? FetchedAt, DateTimeOffset? AttemptedAt, string? LastError);

/// <summary>
/// The downloaded IP lists (step 70), in <c>lists.db</c>: a cache, so a restart does not need the internet. Not in
/// backups (the lists are downloaded again); the subscriptions themselves are part of the configuration.
/// </summary>
public sealed class IpListCache(StoragePaths paths)
{
    public const string FileName = "lists.db";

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
            CREATE TABLE IF NOT EXISTS IpLists (
                Name TEXT NOT NULL PRIMARY KEY,
                Url TEXT NOT NULL,
                Text TEXT NULL,
                ETag TEXT NULL,
                LastModified TEXT NULL,
                FetchedAtMs INTEGER NULL,
                AttemptedAtMs INTEGER NULL,
                LastError TEXT NULL);
            """;
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        return connection;
    }

    /// <summary>Every cached list.</summary>
    public async Task<IReadOnlyList<CachedIpList>> GetAllAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Name, Url, Text, ETag, LastModified, FetchedAtMs, AttemptedAtMs, LastError FROM IpLists";
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        var lists = new List<CachedIpList>();
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            lists.Add(new CachedIpList(
                reader.GetString(0), reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3),
                reader.IsDBNull(4) ? null : reader.GetString(4),
                reader.IsDBNull(5) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5)),
                reader.IsDBNull(6) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(6)),
                reader.IsDBNull(7) ? null : reader.GetString(7)));
        }

        return lists;
    }

    /// <summary>Stores a list that was downloaded (or <c>text</c> null: confirmed unchanged, the stored text stays).</summary>
    public async Task SaveAsync(string name, string url, string? text, string? etag, string? lastModified, DateTimeOffset at, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO IpLists (Name, Url, Text, ETag, LastModified, FetchedAtMs, AttemptedAtMs, LastError)
            VALUES ($name, $url, $text, $etag, $modified, $at, $at, NULL)
            ON CONFLICT(Name) DO UPDATE SET
                Url = excluded.Url,
                Text = COALESCE(excluded.Text, IpLists.Text),
                ETag = COALESCE(excluded.ETag, IpLists.ETag),
                LastModified = COALESCE(excluded.LastModified, IpLists.LastModified),
                FetchedAtMs = excluded.FetchedAtMs,
                AttemptedAtMs = excluded.AttemptedAtMs,
                LastError = NULL;
            """;
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$url", url);
        command.Parameters.AddWithValue("$text", (object?)text ?? DBNull.Value);
        command.Parameters.AddWithValue("$etag", (object?)etag ?? DBNull.Value);
        command.Parameters.AddWithValue("$modified", (object?)lastModified ?? DBNull.Value);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Records a failed attempt; the last good list stays.</summary>
    public async Task RecordFailureAsync(string name, string url, string error, DateTimeOffset at, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO IpLists (Name, Url, AttemptedAtMs, LastError) VALUES ($name, $url, $at, $error)
            ON CONFLICT(Name) DO UPDATE SET AttemptedAtMs = excluded.AttemptedAtMs, LastError = excluded.LastError;
            """;
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$url", url);
        command.Parameters.AddWithValue("$error", error.Length > 1000 ? error[..1000] : error);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes lists that are no longer subscribed to.</summary>
    public async Task RemoveExceptAsync(IReadOnlyCollection<string> keep, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        foreach (var cached in await GetAllAsync(cancellationToken).ConfigureAwait(false))
        {
            if (!keep.Contains(cached.Name))
            {
                await using var command = connection.CreateCommand();
                command.CommandText = "DELETE FROM IpLists WHERE Name = $name";
                command.Parameters.AddWithValue("$name", cached.Name);
                await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
