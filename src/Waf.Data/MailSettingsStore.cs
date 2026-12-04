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

/// <summary>How e-mail is sent.</summary>
public enum MailProvider
{
    /// <summary>Through an SMTP server, with a user name and password (or none, for a local relay).</summary>
    Smtp,

    /// <summary>
    /// Through Microsoft 365 with an app registered in Microsoft Entra ID (Microsoft Graph, permission Mail.Send): the
    /// app signs in with its own client secret or certificate, so no user password and no two-factor sign-in are involved.
    /// </summary>
    Microsoft365,
}

/// <summary>
/// The e-mail settings (one row in <c>config.db</c>): the SMTP server and account, or the Microsoft 365 app (its secret
/// and certificate encrypted), and the sender. Machine-local like the AI key: never part of configuration versions,
/// exports, backups or the AI summary. No row: e-mail is not set up.
/// </summary>
public sealed class MailSettings
{
    public const int SingletonId = 1;
    public const int MaxHostLength = 253;
    public const int MaxUserNameLength = 256;
    public const int MaxAddressLength = 254;
    public const int MaxNameLength = 100;
    public const int MaxBaseAddressLength = 300;
    public const int MaxIdLength = 100;

    public int Id { get; set; } = SingletonId;

    public MailProvider Provider { get; set; } = MailProvider.Smtp;

    /// <summary>Microsoft 365: the directory (tenant) ID or a domain of the tenant, e.g. <c>contoso.onmicrosoft.com</c>.</summary>
    public string TenantId { get; set; } = string.Empty;

    /// <summary>Microsoft 365: the application (client) ID of the app registration.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Microsoft 365: the app's client secret, encrypted; empty without one.</summary>
    public byte[] ProtectedClientSecret { get; set; } = [];

    /// <summary>Microsoft 365: the day the client secret expires (as the administrator entered it), midnight UTC; null: not known.</summary>
    public DateTime? ClientSecretExpiresAtUtc { get; set; }

    /// <summary>Microsoft 365: the app's certificate with its private key (PKCS#12 without password), encrypted; empty without one.</summary>
    public byte[] ProtectedCertificate { get; set; } = [];

    /// <summary>The SHA-1 thumbprint of that certificate, as Entra ID shows it; empty without one.</summary>
    public string CertificateThumbprint { get; set; } = string.Empty;

    /// <summary>Until when that certificate is valid.</summary>
    public DateTime? CertificateNotAfterUtc { get; set; }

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

/// <summary>The e-mail settings without the password, the client secret and the certificate's key.</summary>
public sealed record MailSettingsInfo(
    string Host, int Port, MailSecurity Security, string UserName, bool HasPassword, string FromAddress, string FromName, string BaseAddress,
    DateTime? UpdatedAtUtc, string UpdatedBy)
{
    public static MailSettingsInfo NotSetUp { get; } = new(string.Empty, 587, MailSecurity.StartTls, string.Empty, false, string.Empty, "WAF Gateway", string.Empty, null, string.Empty);

    public MailProvider Provider { get; init; } = MailProvider.Smtp;

    public string TenantId { get; init; } = string.Empty;

    public string ClientId { get; init; } = string.Empty;

    public bool HasClientSecret { get; init; }

    /// <summary>When the client secret expires, when entered.</summary>
    public DateTime? ClientSecretExpiresAtUtc { get; init; }

    /// <summary>The app's certificate (its thumbprint); empty without one.</summary>
    public string CertificateThumbprint { get; init; } = string.Empty;

    public DateTime? CertificateNotAfterUtc { get; init; }

    public bool HasCertificate => CertificateThumbprint.Length > 0;

    /// <summary>
    /// Whether e-mail can be sent: a sender, and a server (SMTP) or the app with a secret or a certificate (Microsoft 365).
    /// </summary>
    public bool IsSetUp => FromAddress.Length > 0 && (Provider == MailProvider.Microsoft365
        ? TenantId.Length > 0 && ClientId.Length > 0 && (HasClientSecret || HasCertificate)
        : Host.Length > 0);

    /// <summary>Where e-mail goes through, for the page: "smtp.example.com:587" or "Microsoft 365 (app …)".</summary>
    public string Via => Provider == MailProvider.Microsoft365 ? $"Microsoft 365 ({ClientId})" : $"{Host}:{Port}";
}

/// <summary>What the E-mail settings page saves (secrets: a new value, or null to keep the stored one).</summary>
public sealed record MailSettingsInput(
    MailProvider Provider, string Host, int Port, MailSecurity Security, string UserName, string? Password, bool RemovePassword,
    string TenantId, string ClientId, string? ClientSecret, bool RemoveClientSecret,
    string FromAddress, string FromName, string BaseAddress, DateOnly? ClientSecretExpires = null);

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
        var s = await ReadAsync(cancellationToken).ConfigureAwait(false);
        return s is null ? MailSettingsInfo.NotSetUp : Info(s);
    }

    /// <summary>The decrypted password; null without one.</summary>
    public async Task<string?> GetPasswordAsync(CancellationToken cancellationToken) =>
        Text((await ReadAsync(cancellationToken).ConfigureAwait(false))?.ProtectedPassword);

    /// <summary>The decrypted client secret of the Microsoft 365 app; null without one.</summary>
    public async Task<string?> GetClientSecretAsync(CancellationToken cancellationToken) =>
        Text((await ReadAsync(cancellationToken).ConfigureAwait(false))?.ProtectedClientSecret);

    /// <summary>The Microsoft 365 app's certificate with its private key (PKCS#12, no password); null without one.</summary>
    public async Task<byte[]?> GetCertificateAsync(CancellationToken cancellationToken) =>
        (await ReadAsync(cancellationToken).ConfigureAwait(false)) is { ProtectedCertificate.Length: > 0 } s ? protector.Unprotect(s.ProtectedCertificate) : null;

    /// <summary>
    /// Saves the settings (already checked by the caller). A secret that is null or empty keeps the stored one; the
    /// Remove flags remove it. The certificate is kept (see <see cref="SaveCertificateAsync"/>).
    /// </summary>
    public async Task SaveAsync(MailSettingsInput input, string updatedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.Port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(input), "The port must be between 1 and 65535.");
        }

        await ChangeAsync(s =>
        {
            s.Provider = input.Provider;
            s.Host = (input.Host ?? string.Empty).Trim();
            s.Port = input.Port;
            s.Security = input.Security;
            s.UserName = (input.UserName ?? string.Empty).Trim();
            s.TenantId = (input.TenantId ?? string.Empty).Trim();
            s.ClientId = (input.ClientId ?? string.Empty).Trim();
            s.FromAddress = (input.FromAddress ?? string.Empty).Trim();
            s.FromName = (input.FromName ?? string.Empty).Trim();
            s.BaseAddress = (input.BaseAddress ?? string.Empty).Trim().TrimEnd('/');
            s.ProtectedPassword = Secret(s.ProtectedPassword, input.Password, input.RemovePassword);
            s.ProtectedClientSecret = Secret(s.ProtectedClientSecret, input.ClientSecret?.Trim(), input.RemoveClientSecret);
            s.ClientSecretExpiresAtUtc = s.ProtectedClientSecret.Length > 0 && input.ClientSecretExpires is { } day
                ? day.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc)
                : null;
        }, updatedBy, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stores the Microsoft 365 app's certificate (PKCS#12 with its private key, no password), encrypted.</summary>
    public Task SaveCertificateAsync(byte[] pkcs12, string thumbprint, DateTime notAfterUtc, string updatedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pkcs12);
        ArgumentException.ThrowIfNullOrEmpty(thumbprint);
        return ChangeAsync(s =>
        {
            s.ProtectedCertificate = protector.Protect(pkcs12);
            s.CertificateThumbprint = thumbprint;
            s.CertificateNotAfterUtc = notAfterUtc;
        }, updatedBy, cancellationToken);
    }

    /// <summary>Removes the Microsoft 365 app's certificate.</summary>
    public Task RemoveCertificateAsync(string updatedBy, CancellationToken cancellationToken) =>
        ChangeAsync(s =>
        {
            s.ProtectedCertificate = [];
            s.CertificateThumbprint = string.Empty;
            s.CertificateNotAfterUtc = null;
        }, updatedBy, cancellationToken);

    private async Task ChangeAsync(Action<MailSettings> change, string updatedBy, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var s = await db.MailSettings.FirstOrDefaultAsync(m => m.Id == MailSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        if (s is null)
        {
            s = new MailSettings();
            db.MailSettings.Add(s);
        }

        change(s);
        s.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        s.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        Saved?.Invoke(Info(s));
    }

    private async Task<MailSettings?> ReadAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.MailSettings.AsNoTracking().FirstOrDefaultAsync(m => m.Id == MailSettings.SingletonId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>A secret as stored: removed, replaced by a new value, or kept.</summary>
    private byte[] Secret(byte[] stored, string? value, bool remove) =>
        remove ? [] : string.IsNullOrEmpty(value) ? stored : protector.Protect(System.Text.Encoding.UTF8.GetBytes(value));

    private string? Text(byte[]? protectedValue) =>
        protectedValue is not { Length: > 0 } ? null : System.Text.Encoding.UTF8.GetString(protector.Unprotect(protectedValue));

    private static MailSettingsInfo Info(MailSettings s) =>
        new(s.Host, s.Port, s.Security, s.UserName, s.ProtectedPassword.Length > 0, s.FromAddress, s.FromName, s.BaseAddress, s.UpdatedAtUtc, s.UpdatedBy)
        {
            Provider = s.Provider,
            TenantId = s.TenantId,
            ClientId = s.ClientId,
            HasClientSecret = s.ProtectedClientSecret.Length > 0,
            ClientSecretExpiresAtUtc = s.ClientSecretExpiresAtUtc,
            CertificateThumbprint = s.CertificateThumbprint,
            CertificateNotAfterUtc = s.CertificateNotAfterUtc,
        };
}
