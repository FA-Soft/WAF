using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>
/// A signature pack installed on this machine (step 69), in <c>config.db</c>. Machine-local like the AI and e-mail
/// settings: not part of configuration versions or exports. Rows are never changed except <see cref="IsActive"/>.
/// </summary>
public sealed class InstalledSignaturePack
{
    public const int MaxVersionLength = 50;

    public long Id { get; set; }

    /// <summary>The pack's version, e.g. <c>2026.12.1</c>.</summary>
    public string Version { get; set; } = string.Empty;

    /// <summary>When it was installed, as Unix time in milliseconds (UTC).</summary>
    public long InstalledAtMs { get; set; }

    /// <summary>Who installed it: an administrator, "wafctl" or "automatic update".</summary>
    public string InstalledBy { get; set; } = string.Empty;

    /// <summary>"update" (downloaded) or "import" (a file uploaded by an administrator).</summary>
    public string Source { get; set; } = string.Empty;

    /// <summary>The signed file exactly as received; its signature is checked again every time it is loaded.</summary>
    public string File { get; set; } = string.Empty;

    /// <summary>When each signature of the pack was first installed (id → Unix ms, JSON): the start of its test period.</summary>
    public string FirstInstalled { get; set; } = "{}";

    /// <summary>The pack in use; at most one row is active.</summary>
    public bool IsActive { get; set; }

    public DateTimeOffset InstalledAt => DateTimeOffset.FromUnixTimeMilliseconds(InstalledAtMs);

    /// <summary>When each signature was first installed.</summary>
    public IReadOnlyDictionary<string, DateTimeOffset> FirstInstalledTimes() =>
        (JsonSerializer.Deserialize<Dictionary<string, long>>(FirstInstalled) ?? [])
            .ToDictionary(p => p.Key, p => DateTimeOffset.FromUnixTimeMilliseconds(p.Value), StringComparer.Ordinal);
}

/// <summary>Reads and writes installed signature packs (step 69).</summary>
public sealed class SignaturePackStore(IDbContextFactory<ConfigDbContext> contexts, TimeProvider time)
{
    public static SignaturePackStore Create(StoragePaths paths, TimeProvider time)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new SignaturePackStore(new PooledDbContextFactory<ConfigDbContext>(options), time);
    }

    /// <summary>The active pack; null when none is installed (only the built-in signatures are used).</summary>
    public async Task<InstalledSignaturePack?> GetActiveAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.SignaturePacks.AsNoTracking().Where(p => p.IsActive).OrderByDescending(p => p.Id).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The id of the active pack (0 when none): a cheap check whether another process (wafctl) changed it.</summary>
    public async Task<long> GetActiveIdAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.SignaturePacks.Where(p => p.IsActive).Select(p => p.Id).OrderByDescending(id => id).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The installed packs, newest first (without their files).</summary>
    public async Task<IReadOnlyList<InstalledSignaturePack>> GetHistoryAsync(int take, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.SignaturePacks.AsNoTracking().OrderByDescending(p => p.Id).Take(take)
            .Select(p => new InstalledSignaturePack
            {
                Id = p.Id, Version = p.Version, InstalledAtMs = p.InstalledAtMs, InstalledBy = p.InstalledBy, Source = p.Source, IsActive = p.IsActive,
            })
            .ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Stores a verified pack and makes it the active one. Signatures that were in the active pack keep their first
    /// installation time; new ones start now.
    /// </summary>
    public async Task<InstalledSignaturePack> InstallAsync(
        string version, string file, IEnumerable<string> signatureIds, string source, string installedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signatureIds);

        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        var now = time.GetUtcNow();
        var previous = await db.SignaturePacks.Where(p => p.IsActive).ToListAsync(cancellationToken).ConfigureAwait(false);
        var known = previous.OrderByDescending(p => p.Id).FirstOrDefault()?.FirstInstalledTimes() ?? new Dictionary<string, DateTimeOffset>();
        var first = signatureIds.Distinct(StringComparer.Ordinal)
            .ToDictionary(id => id, id => (known.TryGetValue(id, out var at) ? at : now).ToUnixTimeMilliseconds(), StringComparer.Ordinal);

        foreach (var pack in previous)
        {
            pack.IsActive = false;
        }

        var installed = new InstalledSignaturePack
        {
            Version = version.Length > InstalledSignaturePack.MaxVersionLength ? version[..InstalledSignaturePack.MaxVersionLength] : version,
            InstalledAtMs = now.ToUnixTimeMilliseconds(),
            InstalledBy = installedBy,
            Source = source,
            File = file,
            FirstInstalled = JsonSerializer.Serialize(first),
            IsActive = true,
        };
        db.SignaturePacks.Add(installed);
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return installed;
    }

    /// <summary>
    /// Makes the pack installed before the active one active again ("return to the previous version"). Returns it, or
    /// null when there is none. With no active pack, nothing changes.
    /// </summary>
    public async Task<InstalledSignaturePack?> RollbackAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
        var active = await db.SignaturePacks.Where(p => p.IsActive).OrderByDescending(p => p.Id).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (active is null)
        {
            return null;
        }

        var previous = await db.SignaturePacks.Where(p => p.Id < active.Id).OrderByDescending(p => p.Id).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (previous is null)
        {
            return null;
        }

        await db.SignaturePacks.Where(p => p.IsActive).ExecuteUpdateAsync(u => u.SetProperty(p => p.IsActive, false), cancellationToken).ConfigureAwait(false);
        previous.IsActive = true;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        return previous;
    }

    /// <summary>Uses no pack at all (only the built-in signatures): when the active one can no longer be loaded.</summary>
    public async Task DeactivateAllAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.SignaturePacks.Where(p => p.IsActive).ExecuteUpdateAsync(u => u.SetProperty(p => p.IsActive, false), cancellationToken).ConfigureAwait(false);
    }
}
