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

    /// <summary>The day the secret expires at the provider (as the administrator entered it), midnight UTC; null: not known.</summary>
    public DateTime? ExpiresAtUtc { get; set; }

    /// <summary>
    /// The last expiry warning sent by e-mail: the number of days before the expiry (30, 14, 7, 1), 0 once expired; null:
    /// none yet. Reset when the secret or its expiry changes, so each warning goes out once.
    /// </summary>
    public int? WarnedDays { get; set; }
}

/// <summary>What the admin UI shows of a secret: never the secret itself.</summary>
/// <param name="Hint">Its last four characters (empty for a short secret).</param>
/// <param name="ExpiresAtUtc">When it expires, when known.</param>
public sealed record IdentityProviderSecretInfo(string Hint, DateTime? ExpiresAtUtc);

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

    /// <summary>The hint and expiry of each provider's secret, by name.</summary>
    public async Task<IReadOnlyDictionary<string, IdentityProviderSecretInfo>> InfoAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.IdentityProviderSecrets.AsNoTracking()
            .ToDictionaryAsync(s => s.Name, s => new IdentityProviderSecretInfo(s.Hint, s.ExpiresAtUtc), StringComparer.OrdinalIgnoreCase, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Every secret row with an expiry (for the warnings); the secret stays encrypted.</summary>
    public async Task<IReadOnlyList<IdentityProviderSecret>> ExpiringAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.IdentityProviderSecrets.AsNoTracking().Where(s => s.ExpiresAtUtc != null).ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sets the expiry of a secret that is set (null: not known); returns false when no secret is set.</summary>
    public async Task<bool> SetExpiryAsync(string name, DateOnly? expires, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = await db.IdentityProviderSecrets.FirstOrDefaultAsync(s => s.Name == name, cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            return false;
        }

        var value = expires?.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);
        if (row.ExpiresAtUtc != value)
        {
            row.ExpiresAtUtc = value;
            row.WarnedDays = null;
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }

        return true;
    }

    /// <summary>Records that the warning of <paramref name="days"/> before the expiry was sent.</summary>
    public async Task MarkWarnedAsync(string name, int days, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await db.IdentityProviderSecrets.Where(s => s.Name == name)
            .ExecuteUpdateAsync(set => set.SetProperty(s => s.WarnedDays, days), cancellationToken).ConfigureAwait(false);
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
            row.WarnedDays = null; // a new secret: its expiry is entered with it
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
        db.IdentityProviderSecrets.Add(new IdentityProviderSecret
        {
            Name = to, ProtectedSecret = row.ProtectedSecret, Hint = row.Hint, UpdatedAtUtc = row.UpdatedAtUtc, UpdatedBy = row.UpdatedBy,
            ExpiresAtUtc = row.ExpiresAtUtc, WarnedDays = row.WarnedDays,
        });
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
