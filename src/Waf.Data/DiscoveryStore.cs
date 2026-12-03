using System.Globalization;
using System.Text.Json;
using FASoft.Waf.Engine.Discovery;
using Microsoft.Data.Sqlite;

namespace FASoft.Waf.Data;

/// <summary>
/// <c>discovery.db</c>: the API inventory (step 82), one row per endpoint (route, method, template) with what was learned
/// as JSON: counts, names and types, never values. Separate from the other databases: written every few seconds by the
/// discovery writer, which keeps the inventory in memory; not part of the configuration or its backups. Plain SQL, like
/// <c>metrics.db</c>.
/// </summary>
public sealed class DiscoveryStore
{
    public const string FileName = "discovery.db";

    /// <summary>Schema version written to <c>PRAGMA user_version</c>. 1: endpoints (step 82).</summary>
    public const int SchemaVersion = 1;

    private const string CreateSql = """
        CREATE TABLE IF NOT EXISTS Endpoints (
            Route TEXT NOT NULL,
            Method TEXT NOT NULL,
            Template TEXT NOT NULL,
            LastSeen INTEGER NOT NULL,
            Data TEXT NOT NULL,
            PRIMARY KEY (Route, Method, Template)
        ) WITHOUT ROWID;
        """;

    private readonly string _connectionString;

    public DiscoveryStore(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        DatabasePath = databasePath;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            DefaultTimeout = 5,
        }.ToString();
    }

    public string DatabasePath { get; }

    /// <summary>The path from the host setting: empty means <c>discovery.db</c> in the data folder; a relative path is relative to it.</summary>
    public static string ResolvePath(StoragePaths paths, string? configured)
    {
        ArgumentNullException.ThrowIfNull(paths);
        return string.IsNullOrWhiteSpace(configured)
            ? Path.Combine(paths.DataDirectory, FileName)
            : Path.GetFullPath(configured, paths.DataDirectory);
    }

    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        if (Path.GetDirectoryName(DatabasePath) is { Length: > 0 } folder)
        {
            Directory.CreateDirectory(folder);
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        var version = Convert.ToInt32(await ScalarAsync(connection, "PRAGMA user_version", cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
        if (version > SchemaVersion)
        {
            throw new InvalidOperationException($"{DatabasePath} was made by a newer version of the gateway (schema {version}; this version knows {SchemaVersion}).");
        }

        if (version == 0)
        {
            await ExecuteAsync(connection, "PRAGMA auto_vacuum=INCREMENTAL;", cancellationToken).ConfigureAwait(false);
        }

        await ExecuteAsync(connection, "PRAGMA journal_mode=WAL;", cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, CreateSql, cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, $"PRAGMA user_version={SchemaVersion};", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Every stored endpoint, with its route; rows that cannot be read are skipped.</summary>
    public async Task<IReadOnlyList<(string Route, EndpointData Data)>> LoadAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Route, Method, Template, Data FROM Endpoints";
        var result = new List<(string, EndpointData)>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            try
            {
                if (JsonSerializer.Deserialize<EndpointData>(reader.GetString(3)) is { } data)
                {
                    data.Method = reader.GetString(1);
                    data.Template = reader.GetString(2);
                    result.Add((reader.GetString(0), data));
                }
            }
            catch (JsonException)
            {
                // A damaged row: learned again from new traffic.
            }
        }

        return result;
    }

    /// <summary>Writes the changed endpoints and removes the removed ones, in one transaction.</summary>
    public async Task WriteAsync(IReadOnlyList<(string Route, EndpointData Data)> changed, IReadOnlyList<EndpointKey> removed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changed);
        ArgumentNullException.ThrowIfNull(removed);
        if (changed.Count == 0 && removed.Count == 0)
        {
            return;
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, "PRAGMA synchronous=NORMAL;", cancellationToken).ConfigureAwait(false);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        if (removed.Count > 0)
        {
            await using var delete = connection.CreateCommand();
            delete.Transaction = transaction;
            delete.CommandText = "DELETE FROM Endpoints WHERE Route = $route AND Method = $method AND Template = $template";
            var route = delete.Parameters.Add("$route", SqliteType.Text);
            var method = delete.Parameters.Add("$method", SqliteType.Text);
            var template = delete.Parameters.Add("$template", SqliteType.Text);
            foreach (var key in removed)
            {
                (route.Value, method.Value, template.Value) = (key.Route, key.Method, key.Template);
                await delete.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        if (changed.Count > 0)
        {
            await using var upsert = connection.CreateCommand();
            upsert.Transaction = transaction;
            upsert.CommandText = """
                INSERT INTO Endpoints (Route, Method, Template, LastSeen, Data) VALUES ($route, $method, $template, $lastSeen, $data)
                ON CONFLICT (Route, Method, Template) DO UPDATE SET LastSeen = excluded.LastSeen, Data = excluded.Data
                """;
            var route = upsert.Parameters.Add("$route", SqliteType.Text);
            var method = upsert.Parameters.Add("$method", SqliteType.Text);
            var template = upsert.Parameters.Add("$template", SqliteType.Text);
            var lastSeen = upsert.Parameters.Add("$lastSeen", SqliteType.Integer);
            var data = upsert.Parameters.Add("$data", SqliteType.Text);
            foreach (var (name, endpoint) in changed)
            {
                (route.Value, method.Value, template.Value) = (name, endpoint.Method, endpoint.Template);
                lastSeen.Value = endpoint.LastSeen.ToUnixTimeSeconds();
                data.Value = JsonSerializer.Serialize(endpoint);
                await upsert.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The size of the database file in bytes (0 when it does not exist yet), for the inventory page.</summary>
    public long FileSize() => File.Exists(DatabasePath) ? new FileInfo(DatabasePath).Length : 0;

    private async Task<SqliteConnection> OpenAsync(CancellationToken cancellationToken)
    {
        var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        return connection;
    }

    private static async Task ExecuteAsync(SqliteConnection connection, string sql, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<object?> ScalarAsync(SqliteConnection connection, string sql, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
    }
}
