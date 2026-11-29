using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>Form model of "invite a user".</summary>
internal sealed class InviteFormModel
{
    [Required(ErrorMessage = "Enter a user name.")]
    [StringLength(UserInvitations.MaxUserNameLength, ErrorMessage = "Use at most 64 characters.")]
    public string UserName { get; set; } = string.Empty;

    [Required(ErrorMessage = "Enter an e-mail address.")]
    [StringLength(254, ErrorMessage = "That is too long for an e-mail address.")]
    public string Email { get; set; } = string.Empty;

    public string Language { get; set; } = string.Empty;

    public bool Administrator { get; set; }
}

/// <summary>Form model of renaming a user, or changing the e-mail address of an invited one.</summary>
internal sealed class UserDetailsFormModel
{
    [Required(ErrorMessage = "Enter a user name.")]
    [StringLength(UserInvitations.MaxUserNameLength, ErrorMessage = "Use at most 64 characters.")]
    public string UserName { get; set; } = string.Empty;

    [StringLength(254, ErrorMessage = "That is too long for an e-mail address.")]
    public string? Email { get; set; }
}

/// <summary>Form model of a team's name and description.</summary>
internal sealed class TeamFormModel
{
    [Required(ErrorMessage = "Enter a name for the team.")]
    [StringLength(Team.MaxNameLength, ErrorMessage = "Use at most 64 characters.")]
    public string Name { get; set; } = string.Empty;

    [StringLength(Team.MaxDescriptionLength, ErrorMessage = "Use at most 300 characters.")]
    public string? Description { get; set; }

    public bool Administrator { get; set; }
}

/// <summary>Recording changes of users and teams in the audit log, refusals too.</summary>
public static class DirectoryAudit
{
    /// <summary>
    /// Writes the change to the audit log: <paramref name="action"/> when it was made, "directory.refused" when it was
    /// refused. Returns the result, so a page can go on with it.
    /// </summary>
    public static async Task<DirectoryResult> RecordAsync(
        AuditLogStore audit, HttpContext? context, DirectoryResult result, string action, string summary)
    {
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(result);

        if (result.Succeeded)
        {
            await audit.RecordAsync(AuditCategory.Security, action, AdminActor.From(context), summary).ConfigureAwait(false);
        }
        else
        {
            await audit.RecordAsync(AuditCategory.Security, AuditActions.DirectoryRefused, AdminActor.From(context), $"Refused: {summary}", result.Error).ConfigureAwait(false);
        }

        return result;
    }

    /// <summary>
    /// The address people sign in at, for the e-mail: the address of the E-mail settings, else the registered remote
    /// admin address, else this request's.
    /// </summary>
    public static async Task<string> SignInAddressAsync(AdminAccessStore access, MailSettingsStore? mail, HttpContext? context)
    {
        ArgumentNullException.ThrowIfNull(access);

        if (mail is not null && (await mail.GetAsync(CancellationToken.None).ConfigureAwait(false)).BaseAddress is { Length: > 0 } configured)
        {
            return configured.TrimEnd('/') + AdminIdentity.LoginPath;
        }

        var registered = (await access.GetAsync().ConfigureAwait(false)).RemoteUrl;
        if (!string.IsNullOrWhiteSpace(registered))
        {
            return registered.TrimEnd('/') + AdminIdentity.LoginPath;
        }

        return context is null ? AdminIdentity.LoginPath : $"{context.Request.Scheme}://{context.Request.Host}{AdminIdentity.LoginPath}";
    }
}
