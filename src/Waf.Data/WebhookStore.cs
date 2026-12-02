using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>
/// A webhook that receives alerts (step 76.2), a row in <c>config.db</c>. The URL (Teams and Slack put their key in it)
/// and the signing secret are encrypted; only the URL's host is kept readable, for the page.
/// </summary>
public sealed class WebhookDestination
{
    public const int MaxWebhooks = 5;
    public const int MaxNameLength = 100;
    public const int MaxUrlLength = 2000;

    public int Id { get; set; }

    /// <summary>A name for the page and the audit log, e.g. "Teams: security channel".</summary>
    public string Name { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    /// <summary>The URL the alerts are posted to, encrypted.</summary>
    public byte[] ProtectedUrl { get; set; } = [];

    /// <summary>The host of the URL, for the page (the rest may hold a key).</summary>
    public string UrlHost { get; set; } = string.Empty;

    /// <summary><c>teams</c>, <c>slack</c> or <c>json</c>.</summary>
    public string Format { get; set; } = "json";

    /// <summary>The alert kinds it receives, comma-separated (<c>AlertKinds</c>).</summary>
    public string Alerts { get; set; } = string.Empty;

    /// <summary>The secret the messages are signed with (HMAC-SHA256), encrypted.</summary>
    public byte[] ProtectedSecret { get; set; } = [];

    public DateTime UpdatedAtUtc { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;

    public IReadOnlyList<string> AlertList => Alerts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

/// <summary>Reads and writes the <see cref="WebhookDestination"/> rows.</summary>
public sealed class WebhookStore(IDbContextFactory<ConfigDbContext> contexts, IApiKeyProtector protector, TimeProvider time)
{
    public static WebhookStore Create(StoragePaths paths, IApiKeyProtector protector, TimeProvider time)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new WebhookStore(new PooledDbContextFactory<ConfigDbContext>(options), protector, time);
    }

    /// <summary>A new signing secret: 32 random bytes, base64url.</summary>
    public static string NewSecret() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Every webhook, by id; URL and secret still encrypted.</summary>
    public async Task<IReadOnlyList<WebhookDestination>> ListAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.WebhookDestinations.AsNoTracking().OrderBy(w => w.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The decrypted URL and secret of <paramref name="webhook"/>.</summary>
    public (string Url, string Secret) Open(WebhookDestination webhook)
    {
        ArgumentNullException.ThrowIfNull(webhook);
        return (Encoding.UTF8.GetString(protector.Unprotect(webhook.ProtectedUrl)), Encoding.UTF8.GetString(protector.Unprotect(webhook.ProtectedSecret)));
    }

    /// <summary>
    /// Adds (<paramref name="values"/> with id 0, with a new secret) or changes a webhook. <paramref name="url"/>: a new URL
    /// (null keeps the stored one). Returns its id and, for a new webhook, the secret (shown once).
    /// </summary>
    public async Task<(int Id, string? Secret)> SaveAsync(WebhookDestination values, string? url, string updatedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(values);
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = values.Id == 0 ? null : await db.WebhookDestinations.FirstOrDefaultAsync(w => w.Id == values.Id, cancellationToken).ConfigureAwait(false);
        string? secret = null;
        if (row is null)
        {
            secret = NewSecret();
            row = new WebhookDestination { ProtectedSecret = protector.Protect(Encoding.UTF8.GetBytes(secret)) };
            db.WebhookDestinations.Add(row);
        }

        row.Name = values.Name;
        row.Enabled = values.Enabled;
        row.Format = values.Format;
        row.Alerts = values.Alerts;
        if (url is not null)
        {
            row.ProtectedUrl = protector.Protect(Encoding.UTF8.GetBytes(url));
            row.UrlHost = values.UrlHost;
        }

        row.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        row.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return (row.Id, secret);
    }

    /// <summary>Gives a webhook a new signing secret and returns it (shown once); null when there is no such webhook.</summary>
    public async Task<string?> NewSecretAsync(int id, string updatedBy, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = await db.WebhookDestinations.FirstOrDefaultAsync(w => w.Id == id, cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            return null;
        }

        var secret = NewSecret();
        row.ProtectedSecret = protector.Protect(Encoding.UTF8.GetBytes(secret));
        row.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        row.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return secret;
    }

    public async Task<bool> DeleteAsync(int id, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.WebhookDestinations.Where(w => w.Id == id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false) > 0;
    }
}
