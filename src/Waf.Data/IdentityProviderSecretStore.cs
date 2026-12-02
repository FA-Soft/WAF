using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>
/// The client secret of an identity provider (step 80.2), a row in <c>config.db</c>, encrypted. Not part of the
/// configuration: it is never in an export or a configuration version; a standby gets it over the replication channel.
/// </summary>
public sealed class IdentityProviderSecret
{
    /// <summary>The provider's name (the configuration's <c>IdentityProviders</c>).</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The client secret, encrypted.</summary>
    public byte[] ProtectedSecret { get; set; } = [];

    /// <summary>Its last four characters, so the page can show which secret is set.</summary>
    public string Hint { get; set; } = string.Empty;

    public DateTime UpdatedAtUtc { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;
}

/// <summary>Reads and writes the <see cref="IdentityProviderSecret"/> rows.</summary>
public sealed class IdentityProviderSecretStore(IDbContextFactory<ConfigDbContext> contexts, IApiKeyProtector protector, TimeProvider time)
{
    public const int MaxSecretLength = 1000;

    public static IdentityProviderSecretStore Create(StoragePaths paths, IApiKeyProtector protector, TimeProvider time)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new IdentityProviderSecretStore(new PooledDbContextFactory<ConfigDbContext>(options), protector, time);
    }

    /// <summary>The hint of each provider's secret, by name.</summary>
    public async Task<IReadOnlyDictionary<string, string>> HintsAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.IdentityProviderSecrets.AsNoTracking()
            .ToDictionaryAsync(s => s.Name, s => s.Hint, StringComparer.OrdinalIgnoreCase, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The decrypted secret of <paramref name="name"/>; null when none is set or it cannot be decrypted (other keys).</summary>
    public async Task<string?> GetAsync(string name, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = await db.IdentityProviderSecrets.AsNoTracking().FirstOrDefaultAsync(s => s.Name == name, cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            return null;
        }

        try
        {
            return Encoding.UTF8.GetString(protector.Unprotect(row.ProtectedSecret));
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    /// <summary>Sets (or with an empty <paramref name="secret"/> removes) the secret of <paramref name="name"/>.</summary>
    public async Task SetAsync(string name, string secret, string updatedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(secret);
        if (secret.Length > MaxSecretLength)
        {
            throw new ArgumentException($"The client secret is longer than {MaxSecretLength} characters.", nameof(secret));
        }

        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = await db.IdentityProviderSecrets.FirstOrDefaultAsync(s => s.Name == name, cancellationToken).ConfigureAwait(false);
        if (secret.Length == 0)
        {
            if (row is not null)
            {
                db.IdentityProviderSecrets.Remove(row);
            }
        }
        else
        {
            if (row is null)
            {
                row = new IdentityProviderSecret { Name = name };
                db.IdentityProviderSecrets.Add(row);
            }

            row.ProtectedSecret = protector.Protect(Encoding.UTF8.GetBytes(secret));
            row.Hint = secret.Length > 8 ? secret[^4..] : string.Empty;
            row.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
            row.UpdatedBy = updatedBy;
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Moves the secret to a provider's new name.</summary>
    public async Task RenameAsync(string from, string to, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = await db.IdentityProviderSecrets.AsNoTracking().FirstOrDefaultAsync(s => s.Name == from, cancellationToken).ConfigureAwait(false);
        if (row is null || string.Equals(from, to, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        await db.IdentityProviderSecrets.Where(s => s.Name == from).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        db.IdentityProviderSecrets.Add(new IdentityProviderSecret { Name = to, ProtectedSecret = row.ProtectedSecret, Hint = row.Hint, UpdatedAtUtc = row.UpdatedAtUtc, UpdatedBy = row.UpdatedBy });
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes the secrets of providers that are not in <paramref name="names"/>.</summary>
    public async Task RemoveExceptAsync(IReadOnlySet<string> names, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(names);
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var rows = await db.IdentityProviderSecrets.ToListAsync(cancellationToken).ConfigureAwait(false);
        db.IdentityProviderSecrets.RemoveRange(rows.Where(r => !names.Contains(r.Name)));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}
