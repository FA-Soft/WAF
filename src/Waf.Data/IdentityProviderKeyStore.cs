using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>
/// The discovery document and signing keys of an identity provider (step 80) as last read, a row in <c>config.db</c>:
/// a cache, so a restart without internet still checks tokens. Public data only: no secret is kept here.
/// </summary>
public sealed class IdentityProviderKeyCache
{
    /// <summary>The provider's name (the configuration's <c>IdentityProviders</c>).</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Where the discovery document was read from: a provider whose address changed is read again.</summary>
    public string DiscoveryAddress { get; set; } = string.Empty;

    /// <summary>The discovery document as read (the last good one); null when it was never read.</summary>
    public string? DiscoveryJson { get; set; }

    /// <summary>The JSON Web Key Set as read (the last good one).</summary>
    public string? KeysJson { get; set; }

    /// <summary>When the last good document and keys were read.</summary>
    public DateTime? FetchedAtUtc { get; set; }

    /// <summary>When they were last tried.</summary>
    public DateTime? AttemptedAtUtc { get; set; }

    /// <summary>Why the last attempt failed; null when it worked.</summary>
    public string? LastError { get; set; }
}

/// <summary>Reads and writes the <see cref="IdentityProviderKeyCache"/> rows.</summary>
public sealed class IdentityProviderKeyStore(IDbContextFactory<ConfigDbContext> contexts)
{
    /// <summary>The longest error kept.</summary>
    public const int MaxErrorLength = 1000;

    public static IdentityProviderKeyStore Create(StoragePaths paths)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new IdentityProviderKeyStore(new PooledDbContextFactory<ConfigDbContext>(options));
    }

    /// <summary>Every cached provider.</summary>
    public async Task<IReadOnlyList<IdentityProviderKeyCache>> GetAllAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.IdentityProviderKeys.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stores a document and key set that were read and found good.</summary>
    public async Task SaveAsync(string name, string discoveryAddress, string discoveryJson, string keysJson, DateTimeOffset at, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = await RowAsync(db, name, cancellationToken).ConfigureAwait(false);
        row.DiscoveryAddress = discoveryAddress;
        row.DiscoveryJson = discoveryJson;
        row.KeysJson = keysJson;
        row.FetchedAtUtc = at.UtcDateTime;
        row.AttemptedAtUtc = at.UtcDateTime;
        row.LastError = null;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Records a failed attempt; the last good document and keys stay.</summary>
    public async Task RecordFailureAsync(string name, string discoveryAddress, string error, DateTimeOffset at, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(error);
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = await RowAsync(db, name, cancellationToken).ConfigureAwait(false);
        if (row.DiscoveryAddress != discoveryAddress)
        {
            // Keys of another address are of no use for this provider.
            row.DiscoveryAddress = discoveryAddress;
            row.DiscoveryJson = null;
            row.KeysJson = null;
            row.FetchedAtUtc = null;
        }

        row.AttemptedAtUtc = at.UtcDateTime;
        row.LastError = error.Length > MaxErrorLength ? error[..MaxErrorLength] : error;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes the providers that are not in <paramref name="names"/>.</summary>
    public async Task RemoveExceptAsync(IReadOnlySet<string> names, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(names);
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var rows = await db.IdentityProviderKeys.ToListAsync(cancellationToken).ConfigureAwait(false);
        db.IdentityProviderKeys.RemoveRange(rows.Where(r => !names.Contains(r.Name)));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<IdentityProviderKeyCache> RowAsync(ConfigDbContext db, string name, CancellationToken cancellationToken)
    {
        var row = await db.IdentityProviderKeys.FirstOrDefaultAsync(r => r.Name == name, cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            row = new IdentityProviderKeyCache { Name = name };
            db.IdentityProviderKeys.Add(row);
        }

        return row;
    }
}
