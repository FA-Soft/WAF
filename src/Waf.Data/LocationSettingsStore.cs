using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>
/// The client location settings (one row in <c>config.db</c>): whether client addresses are looked up at
/// ip2location.io, the optional API key (encrypted) and the daily budget. Machine-local like the AI key: never part of
/// configuration versions, exports or backups. No row: off.
/// </summary>
public sealed class LocationSettings
{
    public const int SingletonId = 1;

    /// <summary>Lookups per day without an API key (the free limit of ip2location.io).</summary>
    public const int FreeDailyLimit = 1_000;

    /// <summary>Default daily budget with an API key: about 50,000 per month (the free plan).</summary>
    public const int DefaultDailyBudgetWithKey = 1_600;

    /// <summary>Highest daily budget that can be set.</summary>
    public const int MaxDailyBudget = 10_000_000;

    public int Id { get; set; } = SingletonId;

    /// <summary>Look up client addresses. Off until the admin switches it on: addresses are sent to a third party.</summary>
    public bool Enabled { get; set; }

    /// <summary>The API key, encrypted (<see cref="IApiKeyProtector"/>); empty without a key.</summary>
    public byte[] ProtectedApiKey { get; set; } = [];

    /// <summary>The last four characters of the key; empty without a key.</summary>
    public string KeyHint { get; set; } = string.Empty;

    /// <summary>Most lookups per UTC day.</summary>
    public int DailyBudget { get; set; } = FreeDailyLimit;

    public DateTime UpdatedAtUtc { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;
}

/// <summary>The client location settings without the key.</summary>
/// <param name="Enabled">Lookups are on.</param>
/// <param name="HasKey">An API key is stored.</param>
/// <param name="KeyHint">Last four characters of the key.</param>
/// <param name="DailyBudget">Most lookups per UTC day.</param>
/// <param name="UpdatedAtUtc">When they were saved; null when never.</param>
/// <param name="UpdatedBy">Who saved them.</param>
public sealed record LocationSettingsInfo(bool Enabled, bool HasKey, string KeyHint, int DailyBudget, DateTime? UpdatedAtUtc, string UpdatedBy)
{
    public static LocationSettingsInfo Off { get; } = new(false, false, string.Empty, LocationSettings.FreeDailyLimit, null, string.Empty);
}

/// <summary>Reads and writes <see cref="LocationSettings"/>.</summary>
public sealed class LocationSettingsStore(IDbContextFactory<ConfigDbContext> contexts, IApiKeyProtector protector, TimeProvider time)
{
    public static LocationSettingsStore Create(StoragePaths paths, IApiKeyProtector protector, TimeProvider time)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new LocationSettingsStore(new PooledDbContextFactory<ConfigDbContext>(options), protector, time);
    }

    public async Task<LocationSettingsInfo> GetAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var settings = await db.LocationSettings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == LocationSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        return settings is null
            ? LocationSettingsInfo.Off
            : new LocationSettingsInfo(settings.Enabled, settings.ProtectedApiKey.Length > 0, settings.KeyHint, settings.DailyBudget, settings.UpdatedAtUtc, settings.UpdatedBy);
    }

    /// <summary>The decrypted API key; null without one.</summary>
    public async Task<string?> GetKeyAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var settings = await db.LocationSettings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == LocationSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        return settings is null || settings.ProtectedApiKey.Length == 0
            ? null
            : System.Text.Encoding.UTF8.GetString(protector.Unprotect(settings.ProtectedApiKey));
    }

    /// <summary>
    /// Saves the settings. <paramref name="apiKey"/>: a new key (null keeps the stored one); <paramref name="removeKey"/>
    /// removes it.
    /// </summary>
    public async Task SaveAsync(bool enabled, int dailyBudget, string? apiKey, bool removeKey, string updatedBy, CancellationToken cancellationToken)
    {
        if (dailyBudget is < 1 or > LocationSettings.MaxDailyBudget)
        {
            throw new ArgumentOutOfRangeException(nameof(dailyBudget));
        }

        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var settings = await db.LocationSettings.FirstOrDefaultAsync(s => s.Id == LocationSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        if (settings is null)
        {
            settings = new LocationSettings();
            db.LocationSettings.Add(settings);
        }

        settings.Enabled = enabled;
        settings.DailyBudget = dailyBudget;
        if (removeKey)
        {
            settings.ProtectedApiKey = [];
            settings.KeyHint = string.Empty;
        }
        else if (!string.IsNullOrWhiteSpace(apiKey))
        {
            var key = apiKey.Trim();
            settings.ProtectedApiKey = protector.Protect(System.Text.Encoding.UTF8.GetBytes(key));
            settings.KeyHint = key.Length > 8 ? key[^4..] : string.Empty;
        }

        settings.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        settings.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}
