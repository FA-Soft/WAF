using System.Buffers.Binary;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.RateLimiting;
using FASoft.Waf.Proxy;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Keeps state across a restart (step 73), always off the request path:
/// <list type="bullet">
/// <item>the sign-in sessions of protected routes, in <c>identity.db</c> (when <c>KeepSignInsAcrossRestarts</c> is on):
/// changes are written every <see cref="SessionInterval"/>, a session's last request at most every 30 seconds;</item>
/// <item>the rate-limit counters, in <see cref="SnapshotFileName"/>: written every <see cref="SnapshotInterval"/> and at
/// shutdown, and taken over at start by the limits whose definition did not change.</item>
/// </list>
/// Both are restored when the gateway starts, before it serves requests. Anything unreadable is ignored with a warning: the
/// gateway then starts without it, as before. (Bans are kept by <see cref="BanService"/>.)
/// </summary>
internal sealed partial class StateKeeper : BackgroundService
{
    /// <summary>The rate-limit counters' file in the data folder.</summary>
    public const string SnapshotFileName = "ratelimits.bin";

    /// <summary>How often session changes are written.</summary>
    public static readonly TimeSpan SessionInterval = TimeSpan.FromSeconds(10);

    /// <summary>How often the rate-limit counters are written.</summary>
    public static readonly TimeSpan SnapshotInterval = TimeSpan.FromMinutes(1);

    private static readonly byte[] Magic = "WAFRL1"u8.ToArray();

    private readonly RouteAccessSessions _sessions;
    private readonly WafEngineHolder _engines;
    private readonly IServiceScopeFactory _scopes;
    private readonly string _snapshotPath;
    private readonly TimeProvider _time;
    private readonly ILogger<StateKeeper> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTimeOffset _lastSnapshot;

    public StateKeeper(
        RouteAccessSessions sessions, WafEngineHolder engines, IServiceScopeFactory scopes, StoragePaths paths, TimeProvider time, ILogger<StateKeeper> logger)
    {
        _sessions = sessions;
        _engines = engines;
        _scopes = scopes;
        _snapshotPath = Path.Combine(paths.DataDirectory, SnapshotFileName);
        _time = time;
        _logger = logger;
        _lastSnapshot = time.GetUtcNow();
    }

    /// <summary>The setting of the running configuration (on when it cannot be read).</summary>
    private bool KeepSessions => _engines.Current?.KeepsSignInsAcrossRestarts ?? true;

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        RestoreCounters();
        await RestoreSessionsAsync(cancellationToken).ConfigureAwait(false);
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        await SaveAsync(final: true, CancellationToken.None).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(SessionInterval, _time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                await SaveAsync(final: false, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // StopAsync writes the last state.
        }
    }

    /// <summary>Writes the session changes, and the counters when they are due (or <paramref name="final"/>).</summary>
    internal async Task SaveAsync(bool final, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await SaveSessionsAsync(final, cancellationToken).ConfigureAwait(false);
            if (final || _time.GetUtcNow() - _lastSnapshot >= SnapshotInterval)
            {
                _lastSnapshot = _time.GetUtcNow();
                SaveCounters();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    // -------------------------------------------------------------------------------------------------------------------
    // Sign-in sessions
    // -------------------------------------------------------------------------------------------------------------------

    private async Task RestoreSessionsAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = _scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AdminIdentityDbContext>();
            if (!KeepSessions)
            {
                _sessions.TrackChanges = false;
                await db.RouteSessions.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
                return;
            }

            var now = _time.GetUtcNow();
            var records = await db.RouteSessions.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
            var states = records.Select(ToState).ToList();
            var restored = _sessions.Restore(states);
            var expired = states.Where(s => s.IsExpired(now)).Select(s => s.Key).ToList();
            if (expired.Count > 0)
            {
                await db.RouteSessions.Where(s => expired.Contains(s.TokenHash)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            }

            _sessions.TrackChanges = true;
            LogSessionsRestored(_logger, restored);
        }
#pragma warning disable CA1031 // Never stops the gateway: it starts without the kept sessions, as before.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            _sessions.TrackChanges = KeepSessions;
            LogSessionsUnreadable(_logger, ex);
        }
    }

    private async Task SaveSessionsAsync(bool final, CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = _scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AdminIdentityDbContext>();
            if (!KeepSessions)
            {
                // Switched off: nothing is kept, and what was kept is deleted.
                if (_sessions.TrackChanges)
                {
                    _sessions.TrackChanges = false;
                    await db.RouteSessions.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
                }

                return;
            }

            if (!_sessions.TrackChanges)
            {
                // Switched (back) on: write every open session.
                _sessions.TrackChanges = true;
                _ = _sessions.TakeChanges();
                await db.RouteSessions.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
                await UpsertAsync(db, _sessions.Snapshot(), cancellationToken).ConfigureAwait(false);
                return;
            }

            var (changed, removed) = _sessions.TakeChanges();
            if (final)
            {
                changed = _sessions.Snapshot(); // the latest last request of every session
            }

            if (removed.Count > 0)
            {
                await db.RouteSessions.Where(s => removed.Contains(s.TokenHash)).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            }

            await UpsertAsync(db, changed, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The sessions in memory still apply; written again with the next change.
        catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogSessionsNotWritten(_logger, ex);
        }
    }

    private static async Task UpsertAsync(AdminIdentityDbContext db, IReadOnlyList<RouteSessionState> sessions, CancellationToken cancellationToken)
    {
        foreach (var batch in sessions.Chunk(500))
        {
            var keys = batch.Select(s => s.Key).ToList();
            var existing = await db.RouteSessions.Where(s => keys.Contains(s.TokenHash)).ToDictionaryAsync(s => s.TokenHash, cancellationToken).ConfigureAwait(false);
            foreach (var state in batch)
            {
                if (existing.TryGetValue(state.Key, out var record))
                {
                    record.LastSeenMs = state.LastSeen.ToUnixTimeMilliseconds();
                }
                else
                {
                    db.RouteSessions.Add(ToRecord(state));
                }
            }

            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static RouteSessionRecord ToRecord(RouteSessionState state) => new()
    {
        TokenHash = state.Key,
        Id = state.Id,
        Route = state.Route,
        UserId = state.UserId,
        SecurityStamp = state.SecurityStamp,
        SignedInMs = state.SignedIn.ToUnixTimeMilliseconds(),
        IdleSeconds = state.Idle is { } idle ? (int)idle.TotalSeconds : null,
        MaxOpenSeconds = state.MaxOpen is { } max ? (int)max.TotalSeconds : null,
        LastSeenMs = state.LastSeen.ToUnixTimeMilliseconds(),
    };

    private static RouteSessionState ToState(RouteSessionRecord record) => new(
        record.TokenHash, record.Id, record.Route, record.UserId, record.SecurityStamp,
        DateTimeOffset.FromUnixTimeMilliseconds(record.SignedInMs),
        record.IdleSeconds is { } idle ? TimeSpan.FromSeconds(idle) : null,
        record.MaxOpenSeconds is { } max ? TimeSpan.FromSeconds(max) : null,
        DateTimeOffset.FromUnixTimeMilliseconds(record.LastSeenMs));

    // -------------------------------------------------------------------------------------------------------------------
    // Rate-limit counters
    // -------------------------------------------------------------------------------------------------------------------

    private void RestoreCounters()
    {
        if (!File.Exists(_snapshotPath))
        {
            return;
        }

        try
        {
            var states = ReadSnapshot(File.ReadAllBytes(_snapshotPath));
            var imported = _engines.Current?.RateLimiter.Import(states) ?? 0;
            LogCountersRestored(_logger, imported, states.Count);
        }
#pragma warning disable CA1031 // A damaged file is ignored: the counters start empty, as before.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogSnapshotUnreadable(_logger, _snapshotPath, ex.Message);
        }
    }

    private void SaveCounters()
    {
        try
        {
            var limiter = _engines.Current?.RateLimiter;
            if (limiter is null || !limiter.HasLimits)
            {
                File.Delete(_snapshotPath);
                return;
            }

            WriteFileOwnerOnly(_snapshotPath, WriteSnapshot(limiter.Export()));
        }
#pragma warning disable CA1031 // Written again in a minute.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogSnapshotNotWritten(_logger, ex);
        }
    }

    /// <summary>The counters as bytes: a header, then one record per counter.</summary>
    internal static byte[] WriteSnapshot(IReadOnlyList<RateLimitCounterState> states)
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write(Magic);
            writer.Write(states.Count);
            Span<byte> client = stackalloc byte[16];
            foreach (var state in states)
            {
                writer.Write(state.Limit);
                BinaryPrimitives.WriteUInt128BigEndian(client, state.Client);
                writer.Write(client);
                writer.Write(state.Route is not null);
                if (state.Route is not null)
                {
                    writer.Write(state.Route);
                }

                writer.Write(state.Window);
                writer.Write(state.Current);
                writer.Write(state.Previous);
            }
        }

        return stream.ToArray();
    }

    /// <summary>Reads <see cref="WriteSnapshot"/>'s bytes.</summary>
    /// <exception cref="InvalidDataException">Not a snapshot, or damaged.</exception>
    internal static IReadOnlyList<RateLimitCounterState> ReadSnapshot(byte[] bytes)
    {
        try
        {
            using var reader = new BinaryReader(new MemoryStream(bytes), Encoding.UTF8);
            if (!reader.ReadBytes(Magic.Length).AsSpan().SequenceEqual(Magic))
            {
                throw new InvalidDataException("Not a rate-limit snapshot.");
            }

            var count = reader.ReadInt32();
            if (count is < 0 or > 10_000_000)
            {
                throw new InvalidDataException("The number of counters is not valid.");
            }

            var states = new List<RateLimitCounterState>(Math.Min(count, 100_000));
            for (var i = 0; i < count; i++)
            {
                var limit = reader.ReadString();
                var client = BinaryPrimitives.ReadUInt128BigEndian(reader.ReadBytes(16));
                var route = reader.ReadBoolean() ? reader.ReadString() : null;
                states.Add(new RateLimitCounterState(limit, client, route, reader.ReadInt64(), reader.ReadInt32(), reader.ReadInt32()));
            }

            if (reader.BaseStream.Position != reader.BaseStream.Length)
            {
                throw new InvalidDataException("The snapshot has data after its last counter.");
            }

            return states;
        }
        catch (Exception ex) when (ex is EndOfStreamException or ArgumentOutOfRangeException or FormatException or IOException)
        {
            throw new InvalidDataException("The snapshot is damaged.", ex);
        }
    }

    /// <summary>Writes the file whole (a new file moved over the old one), readable only by the service account.</summary>
    internal static void WriteFileOwnerOnly(string path, byte[] bytes)
    {
        var temporary = path + ".new";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var file = new FileStream(temporary, options))
        {
            file.Write(bytes);
            file.Flush(flushToDisk: true);
        }

        File.Move(temporary, path, overwrite: true);
    }

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    [LoggerMessage(EventId = 440, Level = LogLevel.Information, Message = "Kept {Count} sign-in sessions of protected routes across the restart.")]
    private static partial void LogSessionsRestored(ILogger logger, int count);

    [LoggerMessage(EventId = 441, Level = LogLevel.Warning, Message = "The kept sign-in sessions could not be read; visitors of protected routes sign in again.")]
    private static partial void LogSessionsUnreadable(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 442, Level = LogLevel.Warning, Message = "The sign-in sessions could not be written to identity.db; they still apply, and are written again later.")]
    private static partial void LogSessionsNotWritten(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 443, Level = LogLevel.Information, Message = "Kept {Imported} of {Stored} rate-limit counters across the restart (counters of changed limits start empty).")]
    private static partial void LogCountersRestored(ILogger logger, int imported, int stored);

    [LoggerMessage(EventId = 444, Level = LogLevel.Warning, Message = "The rate-limit counters in {Path} could not be read and are ignored: {Reason}")]
    private static partial void LogSnapshotUnreadable(ILogger logger, string path, string reason);

    [LoggerMessage(EventId = 445, Level = LogLevel.Warning, Message = "The rate-limit counters could not be written; they are written again in a minute.")]
    private static partial void LogSnapshotNotWritten(ILogger logger, Exception exception);
}
