using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>How the connection to the mail server is secured.</summary>
public enum MailSecurity
{
    /// <summary>Plain connection upgraded with STARTTLS (usually port 587). The default.</summary>
    StartTls,

    /// <summary>TLS from the start (usually port 465).</summary>
    Tls,

    /// <summary>No encryption: only for a mail relay on this machine or the local network.</summary>
    None,
}

/// <summary>
/// The e-mail settings (one row in <c>config.db</c>): the SMTP server, the account (password encrypted) and the
/// sender. Machine-local like the AI key: never part of configuration versions, exports, backups or the AI summary.
/// No row: e-mail is not set up.
/// </summary>
public sealed class MailSettings
{
    public const int SingletonId = 1;
    public const int MaxHostLength = 253;
    public const int MaxUserNameLength = 256;
    public const int MaxAddressLength = 254;
    public const int MaxNameLength = 100;
    public const int MaxBaseAddressLength = 300;

    public int Id { get; set; } = SingletonId;

    public string Host { get; set; } = string.Empty;

    public int Port { get; set; } = 587;

    public MailSecurity Security { get; set; } = MailSecurity.StartTls;

    /// <summary>The account on the mail server; empty: no sign-in.</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary>The password, encrypted (<see cref="IApiKeyProtector"/>); empty without one.</summary>
    public byte[] ProtectedPassword { get; set; } = [];

    /// <summary>The sender address ("From").</summary>
    public string FromAddress { get; set; } = string.Empty;

    /// <summary>The sender's name, e.g. "WAF Gateway".</summary>
    public string FromName { get; set; } = string.Empty;

    /// <summary>
    /// The public address of the admin UI used in links of e-mails, e.g. <c>https://admin.example.com</c>; empty: the
    /// registered remote admin address, else the address of the page the e-mail was sent from.
    /// </summary>
    public string BaseAddress { get; set; } = string.Empty;

    public DateTime UpdatedAtUtc { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;
}

/// <summary>The e-mail settings without the password.</summary>
public sealed record MailSettingsInfo(
    string Host, int Port, MailSecurity Security, string UserName, bool HasPassword, string FromAddress, string FromName, string BaseAddress,
    DateTime? UpdatedAtUtc, string UpdatedBy)
{
    public static MailSettingsInfo NotSetUp { get; } = new(string.Empty, 587, MailSecurity.StartTls, string.Empty, false, string.Empty, "WAF Gateway", string.Empty, null, string.Empty);

    /// <summary>Whether e-mail can be sent: a server and a sender.</summary>
    public bool IsSetUp => Host.Length > 0 && FromAddress.Length > 0;
}

/// <summary>Reads and writes <see cref="MailSettings"/>.</summary>
public sealed class MailSettingsStore(IDbContextFactory<ConfigDbContext> contexts, IApiKeyProtector protector, TimeProvider time)
{
    public static MailSettingsStore Create(StoragePaths paths, IApiKeyProtector protector, TimeProvider time)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new MailSettingsStore(new PooledDbContextFactory<ConfigDbContext>(options), protector, time);
    }

    /// <summary>Raised after the settings were saved, with the new settings.</summary>
    public event Action<MailSettingsInfo>? Saved;

    public async Task<MailSettingsInfo> GetAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var s = await db.MailSettings.AsNoTracking().FirstOrDefaultAsync(m => m.Id == MailSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        return s is null
            ? MailSettingsInfo.NotSetUp
            : new MailSettingsInfo(s.Host, s.Port, s.Security, s.UserName, s.ProtectedPassword.Length > 0, s.FromAddress, s.FromName, s.BaseAddress, s.UpdatedAtUtc, s.UpdatedBy);
    }

    /// <summary>The decrypted password; null without one.</summary>
    public async Task<string?> GetPasswordAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var s = await db.MailSettings.AsNoTracking().FirstOrDefaultAsync(m => m.Id == MailSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        return s is null || s.ProtectedPassword.Length == 0 ? null : System.Text.Encoding.UTF8.GetString(protector.Unprotect(s.ProtectedPassword));
    }

    /// <summary>
    /// Saves the settings (already checked by the caller). <paramref name="password"/>: a new password (null or empty
    /// keeps the stored one); <paramref name="removePassword"/> removes it.
    /// </summary>
    public async Task SaveAsync(
        string host, int port, MailSecurity security, string userName, string? password, bool removePassword,
        string fromAddress, string fromName, string baseAddress, string updatedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(host);
        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port));
        }

        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var s = await db.MailSettings.FirstOrDefaultAsync(m => m.Id == MailSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        if (s is null)
        {
            s = new MailSettings();
            db.MailSettings.Add(s);
        }

        s.Host = host.Trim();
        s.Port = port;
        s.Security = security;
        s.UserName = (userName ?? string.Empty).Trim();
        s.FromAddress = (fromAddress ?? string.Empty).Trim();
        s.FromName = (fromName ?? string.Empty).Trim();
        s.BaseAddress = (baseAddress ?? string.Empty).Trim().TrimEnd('/');
        if (removePassword)
        {
            s.ProtectedPassword = [];
        }
        else if (!string.IsNullOrEmpty(password))
        {
            s.ProtectedPassword = protector.Protect(System.Text.Encoding.UTF8.GetBytes(password));
        }

        s.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        s.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        Saved?.Invoke(new MailSettingsInfo(s.Host, s.Port, s.Security, s.UserName, s.ProtectedPassword.Length > 0, s.FromAddress, s.FromName, s.BaseAddress, s.UpdatedAtUtc, s.UpdatedBy));
    }
}
