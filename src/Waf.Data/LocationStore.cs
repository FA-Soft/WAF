using System.Globalization;
using Microsoft.Data.Sqlite;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Data;

/// <summary>The result of a location lookup.</summary>
public enum LocationStatus
{
    /// <summary>The service knows the address: at least its country.</summary>
    Found = 0,

    /// <summary>The service answered, but knows nothing about the address.</summary>
    NotFound = 1,

    /// <summary>The lookup failed (no answer, an error); retried soon.</summary>
    Failed = 2,
}

/// <summary>A stored location of one client address.</summary>
/// <param name="Ip">The address, normalised (IPv4-mapped IPv6 as IPv4).</param>
/// <param name="Location">What the service answered; null when it failed.</param>
/// <param name="Status">Found, not found or failed.</param>
/// <param name="LookedUpAt">When it was looked up.</param>
/// <param name="LastSeenAt">When a request last came from the address (updated at most every few minutes).</param>
public sealed record StoredLocation(string Ip, ClientLocation? Location, LocationStatus Status, DateTimeOffset LookedUpAt, DateTimeOffset LastSeenAt);

/// <summary>
/// <c>locations.db</c>: the locations of client addresses (ip2location.io answers), one row per address, and the
/// number of lookups per day. A cache that can be rebuilt: not part of configuration versions or backups. Separate from
/// <c>metrics.db</c>, so rules on the location work also when the traffic counts are switched off. Plain SQL, like
/// <c>metrics.db</c>.
/// </summary>
public sealed class LocationStore
{
    /// <summary>File name in the data folder.</summary>
    public const string FileName = "locations.db";

    /// <summary>Schema version written to <c>PRAGMA user_version</c>.</summary>
    public const int SchemaVersion = 1;

    private const string CreateSql = """
        CREATE TABLE IF NOT EXISTS IpLocations (
            Ip TEXT NOT NULL PRIMARY KEY,
            CountryCode TEXT NULL,
            CountryName TEXT NULL,
            Region TEXT NULL,
            City TEXT NULL,
            Latitude REAL NULL,
            Longitude REAL NULL,
            ZipCode TEXT NULL,
            TimeZone TEXT NULL,
            Asn INTEGER NULL,
            AsName TEXT NULL,
            IsProxy INTEGER NOT NULL DEFAULT 0,
            Status INTEGER NOT NULL,
            LookedUpAt INTEGER NOT NULL,
            LastSeenAt INTEGER NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS IX_IpLocations_LastSeenAt ON IpLocations (LastSeenAt);
        CREATE TABLE IF NOT EXISTS LookupDays (
            Day INTEGER NOT NULL PRIMARY KEY,
            Count INTEGER NOT NULL
        ) WITHOUT ROWID;
        """;

    private readonly string _connectionString;

    public LocationStore(string databasePath)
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

    public static LocationStore Create(StoragePaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        return new LocationStore(Path.Combine(paths.DataDirectory, FileName));
    }

    /// <summary>Creates or upgrades the database.</summary>
    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        var folder = Path.GetDirectoryName(DatabasePath);
        if (!string.IsNullOrEmpty(folder))
        {
            Directory.CreateDirectory(folder);
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, "PRAGMA journal_mode=WAL;", cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, CreateSql, cancellationToken).ConfigureAwait(false);
        await ExecuteAsync(connection, $"PRAGMA user_version={SchemaVersion};", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The most recently seen addresses, at most <paramref name="limit"/> (to fill the memory cache at start).</summary>
    public async Task<IReadOnlyList<StoredLocation>> LoadRecentAsync(int limit, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM IpLocations ORDER BY LastSeenAt DESC LIMIT $limit";
        command.Parameters.AddWithValue("$limit", limit);
        var rows = new List<StoredLocation>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
        {
            rows.Add(Read(reader));
        }

        return rows;
    }

    /// <summary>The stored location of <paramref name="ip"/>; null when there is none.</summary>
    public async Task<StoredLocation?> GetAsync(string ip, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = $"SELECT {Columns} FROM IpLocations WHERE Ip = $ip";
        command.Parameters.AddWithValue("$ip", ip);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
        return await reader.ReadAsync(cancellationToken).ConfigureAwait(false) ? Read(reader) : null;
    }

    /// <summary>Stores (or replaces) a lookup result.</summary>
    public async Task SaveAsync(StoredLocation row, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(row);
        var location = row.Location;
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO IpLocations (Ip, CountryCode, CountryName, Region, City, Latitude, Longitude, ZipCode, TimeZone, Asn, AsName, IsProxy, Status, LookedUpAt, LastSeenAt)
            VALUES ($ip, $countryCode, $countryName, $region, $city, $latitude, $longitude, $zipCode, $timeZone, $asn, $asName, $isProxy, $status, $lookedUpAt, $lastSeenAt)
            ON CONFLICT (Ip) DO UPDATE SET
                CountryCode = excluded.CountryCode, CountryName = excluded.CountryName, Region = excluded.Region, City = excluded.City,
                Latitude = excluded.Latitude, Longitude = excluded.Longitude, ZipCode = excluded.ZipCode, TimeZone = excluded.TimeZone,
                Asn = excluded.Asn, AsName = excluded.AsName, IsProxy = excluded.IsProxy, Status = excluded.Status,
                LookedUpAt = excluded.LookedUpAt, LastSeenAt = MAX(IpLocations.LastSeenAt, excluded.LastSeenAt)
            """;
        command.Parameters.AddWithValue("$ip", row.Ip);
        command.Parameters.AddWithValue("$countryCode", (object?)location?.CountryCode ?? DBNull.Value);
        command.Parameters.AddWithValue("$countryName", (object?)location?.CountryName ?? DBNull.Value);
        command.Parameters.AddWithValue("$region", (object?)location?.Region ?? DBNull.Value);
        command.Parameters.AddWithValue("$city", (object?)location?.City ?? DBNull.Value);
        command.Parameters.AddWithValue("$latitude", (object?)location?.Latitude ?? DBNull.Value);
        command.Parameters.AddWithValue("$longitude", (object?)location?.Longitude ?? DBNull.Value);
        command.Parameters.AddWithValue("$zipCode", (object?)location?.ZipCode ?? DBNull.Value);
        command.Parameters.AddWithValue("$timeZone", (object?)location?.TimeZone ?? DBNull.Value);
        command.Parameters.AddWithValue("$asn", (object?)location?.Asn ?? DBNull.Value);
        command.Parameters.AddWithValue("$asName", (object?)location?.AsName ?? DBNull.Value);
        command.Parameters.AddWithValue("$isProxy", location?.IsProxy == true ? 1 : 0);
        command.Parameters.AddWithValue("$status", (int)row.Status);
        command.Parameters.AddWithValue("$lookedUpAt", row.LookedUpAt.ToUnixTimeSeconds());
        command.Parameters.AddWithValue("$lastSeenAt", row.LastSeenAt.ToUnixTimeSeconds());
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Records when addresses were last seen (only moves forward).</summary>
    public async Task TouchAsync(IReadOnlyCollection<(string Ip, DateTimeOffset SeenAt)> seen, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(seen);
        if (seen.Count == 0)
        {
            return;
        }

        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "UPDATE IpLocations SET LastSeenAt = MAX(LastSeenAt, $seen) WHERE Ip = $ip";
        var ip = command.Parameters.Add("$ip", SqliteType.Text);
        var at = command.Parameters.Add("$seen", SqliteType.Integer);
        foreach (var (address, seenAt) in seen)
        {
            ip.Value = address;
            at.Value = seenAt.ToUnixTimeSeconds();
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes the addresses no request came from since <paramref name="cutoff"/>; returns how many.</summary>
    public async Task<int> DeleteNotSeenSinceAsync(DateTimeOffset cutoff, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM IpLocations WHERE LastSeenAt < $cutoff; DELETE FROM LookupDays WHERE Day < $day;";
        command.Parameters.AddWithValue("$cutoff", cutoff.ToUnixTimeSeconds());
        command.Parameters.AddWithValue("$day", DayNumber(cutoff));
        return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Number of stored addresses.</summary>
    public async Task<long> CountAsync(CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM IpLocations";
        return Convert.ToInt64(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false), CultureInfo.InvariantCulture);
    }

    /// <summary>Lookups made on the UTC day of <paramref name="now"/> (kept across restarts, for the daily budget).</summary>
    public async Task<int> GetLookupsAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Count FROM LookupDays WHERE Day = $day";
        command.Parameters.AddWithValue("$day", DayNumber(now));
        return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) ?? 0, CultureInfo.InvariantCulture);
    }

    /// <summary>Counts one lookup on the UTC day of <paramref name="now"/>.</summary>
    public async Task AddLookupAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        await using var connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO LookupDays (Day, Count) VALUES ($day, 1) ON CONFLICT (Day) DO UPDATE SET Count = Count + 1";
        command.Parameters.AddWithValue("$day", DayNumber(now));
        await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
    }

    private static long DayNumber(DateTimeOffset moment) => moment.ToUnixTimeSeconds() / 86_400;

    private const string Columns =
        "Ip, CountryCode, CountryName, Region, City, Latitude, Longitude, ZipCode, TimeZone, Asn, AsName, IsProxy, Status, LookedUpAt, LastSeenAt";

    private static StoredLocation Read(SqliteDataReader reader)
    {
        string? Text(int i) => reader.IsDBNull(i) ? null : reader.GetString(i);
        double? Number(int i) => reader.IsDBNull(i) ? null : reader.GetDouble(i);
        var status = (LocationStatus)reader.GetInt32(12);
        var lookedUpAt = DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(13));
        var location = status == LocationStatus.Failed
            ? null
            : new ClientLocation(
                Text(1), Text(2), Text(3), Text(4), Number(5), Number(6), Text(7), Text(8),
                reader.IsDBNull(9) ? null : reader.GetInt64(9), Text(10), reader.GetInt64(11) != 0, LookedUpAt: lookedUpAt);
        return new StoredLocation(reader.GetString(0), location, status, lookedUpAt, DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(14)));
    }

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
}
