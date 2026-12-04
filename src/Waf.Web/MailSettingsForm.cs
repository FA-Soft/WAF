using System.ComponentModel.DataAnnotations;
using System.Net;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>Form model of the E-mail settings page.</summary>
internal sealed class MailFormModel : IValidatableObject
{
    public MailProvider Provider { get; set; } = MailProvider.Smtp;

    [StringLength(MailSettings.MaxHostLength, ErrorMessage = "That is too long for a server name.")]
    public string? Host { get; set; }

    [StringLength(MailSettings.MaxIdLength, ErrorMessage = "That is too long for a tenant.")]
    public string? TenantId { get; set; }

    [StringLength(MailSettings.MaxIdLength, ErrorMessage = "That is too long for an application ID.")]
    public string? ClientId { get; set; }

    /// <summary>A new client secret; empty keeps the stored one.</summary>
    [StringLength(512, ErrorMessage = "That is too long for a client secret.")]
    public string? ClientSecret { get; set; }

    public bool RemoveClientSecret { get; set; }

    /// <summary>When the client secret expires at Microsoft (optional), for the warnings.</summary>
    public DateOnly? ClientSecretExpires { get; set; }

    [Range(1, 65535, ErrorMessage = "Use a port between 1 and 65535, usually 587 (STARTTLS) or 465 (TLS).")]
    public int Port { get; set; } = 587;

    public MailSecurity Security { get; set; } = MailSecurity.StartTls;

    [StringLength(MailSettings.MaxUserNameLength, ErrorMessage = "That is too long for a user name.")]
    public string? UserName { get; set; }

    /// <summary>A new password; empty keeps the stored one.</summary>
    [StringLength(512, ErrorMessage = "That is too long for a password.")]
    public string? Password { get; set; }

    // Checkbox: an unticked box is not posted, so the default must be false.
    public bool RemovePassword { get; set; }

    [Required(ErrorMessage = "Enter the sender address.")]
    [StringLength(MailSettings.MaxAddressLength, ErrorMessage = "That is too long for an e-mail address.")]
    public string FromAddress { get; set; } = string.Empty;

    [StringLength(MailSettings.MaxNameLength, ErrorMessage = "Use at most 100 characters.")]
    public string? FromName { get; set; }

    [StringLength(MailSettings.MaxBaseAddressLength, ErrorMessage = "Use at most 300 characters.")]
    public string? BaseAddress { get; set; }

    public static MailFormModel From(MailSettingsInfo settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return new MailFormModel
        {
            Provider = settings.Provider,
            TenantId = settings.TenantId,
            ClientId = settings.ClientId,
            ClientSecretExpires = settings.ClientSecretExpiresAtUtc is { } expires ? DateOnly.FromDateTime(expires) : null,
            Host = settings.Host,
            Port = settings.Port,
            Security = settings.Security,
            UserName = settings.UserName,
            FromAddress = settings.FromAddress,
            FromName = settings.FromName,
            BaseAddress = settings.BaseAddress,
        };
    }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        var host = Host?.Trim() ?? string.Empty;
        if (Provider == MailProvider.Smtp && host.Length == 0)
        {
            yield return new ValidationResult("Enter the mail server, e.g. smtp.example.com.", [nameof(Host)]);
        }

        if (host.Length > 0 && (host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) || host.Contains('/', StringComparison.Ordinal)))
        {
            yield return new ValidationResult("Enter only the server name or address, e.g. smtp.example.com.", [nameof(Host)]);
        }

        if (Provider == MailProvider.Smtp && Security == MailSecurity.None && host.Length > 0 && !IsLocalRelay(host))
        {
            yield return new ValidationResult("Without encryption the password and the e-mails would cross the internet readable: only for a relay on this machine or the local network. Choose STARTTLS or TLS.", [nameof(Security)]);
        }

        if (Provider == MailProvider.Microsoft365)
        {
            var tenant = TenantId?.Trim() ?? string.Empty;
            if (tenant.Length == 0 || !tenant.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-'))
            {
                yield return new ValidationResult("Enter the directory (tenant) ID, or a domain of the tenant such as contoso.onmicrosoft.com.", [nameof(TenantId)]);
            }

            if (!Guid.TryParse(ClientId?.Trim(), out _))
            {
                yield return new ValidationResult("Enter the application (client) ID of the app registration: a value like 1b2c3d4e-0000-4f5a-9b8c-123456789abc.", [nameof(ClientId)]);
            }

            if ((ClientSecret ?? string.Empty).Any(char.IsControl))
            {
                yield return new ValidationResult("Write the client secret on one line.", [nameof(ClientSecret)]);
            }
        }

        if (!string.IsNullOrWhiteSpace(FromAddress) && !UserInvitations.IsValidEmail(FromAddress))
        {
            yield return new ValidationResult("Enter a valid e-mail address.", [nameof(FromAddress)]);
        }

        if (FromName is { } name && name.Any(char.IsControl))
        {
            yield return new ValidationResult("Write the name on one line.", [nameof(FromName)]);
        }

        if (!string.IsNullOrWhiteSpace(BaseAddress)
            && (!Uri.TryCreate(BaseAddress.Trim(), UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http") || uri.Query.Length > 0 || uri.Fragment.Length > 0))
        {
            yield return new ValidationResult("Enter an address such as https://admin.example.com, or leave it empty.", [nameof(BaseAddress)]);
        }

        if ((UserName ?? string.Empty).Any(char.IsControl) || (Password ?? string.Empty).Any(c => c is '\r' or '\n'))
        {
            yield return new ValidationResult("Write the user name and the password on one line.", [nameof(UserName)]);
        }
    }

    /// <summary>A mail relay on this machine or the local network: <c>localhost</c> or a local address.</summary>
    public static bool IsLocalRelay(string host) =>
        string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
        || (IPAddress.TryParse(host.Trim('[', ']'), out var address) && LocalAddress.IsLocal(address));
}

/// <summary>Form model of "send a test e-mail".</summary>
internal sealed class MailTestFormModel
{
    [Required(ErrorMessage = "Enter an e-mail address.")]
    [StringLength(254, ErrorMessage = "That is too long for an e-mail address.")]
    public string To { get; set; } = string.Empty;
}
