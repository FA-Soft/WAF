using System.Globalization;
using System.Net.Mail;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using FASoft.Waf.Core;
using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>An e-mail to send.</summary>
public sealed record MailMessage(string To, string Subject, string Body);

/// <summary>
/// Sends e-mail. The gateway has no e-mail settings yet, so nothing is sent until an implementation that is set up
/// replaces <see cref="UnconfiguredMailSender"/>; users cannot be invited before.
/// </summary>
public interface IMailSender
{
    /// <summary>Whether e-mail can be sent.</summary>
    bool IsConfigured { get; }

    /// <summary>Sends the message; throws when it cannot be sent.</summary>
    Task SendAsync(MailMessage message, CancellationToken cancellationToken);
}

/// <summary>The sender while no e-mail is set up: not configured.</summary>
public sealed class UnconfiguredMailSender : IMailSender
{
    public bool IsConfigured => false;

    public Task SendAsync(MailMessage message, CancellationToken cancellationToken) =>
        throw new InvalidOperationException("E-mail is not set up.");
}

/// <summary>The outcome of inviting a user.</summary>
public sealed record InviteResult(bool Succeeded, string? Error = null, string? UserId = null);

/// <summary>
/// Inviting users: a new account gets a random one-time password that only goes into an e-mail to its owner; nobody
/// sees it, not even the administrator. With it the user signs in once and must then choose a password and set up
/// two-factor sign-in (the welcome page).
/// </summary>
public sealed class UserInvitations(
    UserManager<IdentityUser> users, AdminDirectory directory, IMailSender mail, TimeProvider time)
{
    /// <summary>How long a one-time password works.</summary>
    public static readonly TimeSpan Validity = TimeSpan.FromHours(72);

    /// <summary>Length of the one-time password.</summary>
    public const int PasswordLength = 20;

    public const int MaxUserNameLength = 64;

    private const string Alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    /// <summary>Whether invitations can be sent: e-mail is set up.</summary>
    public bool CanInvite => mail.IsConfigured;

    /// <summary>Creates the account and sends the invitation. Nothing is left behind when the e-mail cannot be sent.</summary>
    /// <param name="signInAddress">The address to sign in at, for the e-mail.</param>
    public async Task<InviteResult> InviteAsync(
        string userName, string email, string language, bool administrator, IReadOnlyCollection<Guid> teams, string invitedBy, string signInAddress,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(teams);

        if (!mail.IsConfigured)
        {
            return new InviteResult(false, "E-mail is not set up yet, so users cannot be invited. Set up e-mail first.");
        }

        var name = (userName ?? string.Empty).Trim();
        if (name.Length == 0 || name.Length > MaxUserNameLength || name.Any(char.IsControl))
        {
            return new InviteResult(false, "Enter a user name of at most 64 characters.");
        }

        if (!IsValidEmail(email))
        {
            return new InviteResult(false, "Enter a valid e-mail address.");
        }

        if (await users.FindByNameAsync(name).ConfigureAwait(false) is not null)
        {
            return new InviteResult(false, "A user with that name already exists.");
        }

        var password = NewPassword();
        var user = new IdentityUser(name) { Email = email.Trim() };
        var created = await users.CreateAsync(user, password).ConfigureAwait(false);
        if (!created.Succeeded)
        {
            return new InviteResult(false, string.Join(' ', created.Errors.Select(e => e.Description)));
        }

        try
        {
            await directory.SaveInviteAsync(user.Id, time.GetUtcNow().UtcDateTime + Validity, language, invitedBy, cancellationToken).ConfigureAwait(false);
            if (administrator)
            {
                await directory.SetUserAdministratorAsync(user.Id, true, cancellationToken).ConfigureAwait(false);
            }

            foreach (var team in teams)
            {
                await directory.AddMemberAsync(team, user.Id, cancellationToken).ConfigureAwait(false);
            }

            await mail.SendAsync(Compose(user, password, language, invitedBy, signInAddress), cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Whatever goes wrong: do not leave an account whose password nobody received.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            await directory.DeleteUserAsync(user.Id, CancellationToken.None).ConfigureAwait(false);
            return new InviteResult(false, Text.F("The invitation could not be sent: {0}", ex.Message));
        }

        return new InviteResult(true, UserId: user.Id);
    }

    /// <summary>
    /// Sends a new one-time password: the old one stops working. Used for "send the invitation again" and for "reset
    /// the password" of another user; the user has to choose a password and (once) set up two-factor sign-in again.
    /// </summary>
    public async Task<InviteResult> ResendAsync(string userId, string invitedBy, string signInAddress, CancellationToken cancellationToken = default)
    {
        if (!mail.IsConfigured)
        {
            return new InviteResult(false, "E-mail is not set up yet, so users cannot be invited. Set up e-mail first.");
        }

        var user = await users.FindByIdAsync(userId).ConfigureAwait(false);
        if (user is null)
        {
            return new InviteResult(false, "That user does not exist.");
        }

        if (string.IsNullOrWhiteSpace(user.Email))
        {
            return new InviteResult(false, "That user has no e-mail address.");
        }

        var previous = await directory.GetInviteAsync(userId, cancellationToken).ConfigureAwait(false);
        var language = previous?.Language ?? CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
        var password = NewPassword();
        var oldHash = user.PasswordHash;
        user.PasswordHash = users.PasswordHasher.HashPassword(user, password);
        var updated = await users.UpdateAsync(user).ConfigureAwait(false);
        if (!updated.Succeeded)
        {
            return new InviteResult(false, string.Join(' ', updated.Errors.Select(e => e.Description)));
        }

        await users.SetLockoutEndDateAsync(user, null).ConfigureAwait(false);
        await users.ResetAccessFailedCountAsync(user).ConfigureAwait(false);
        await users.UpdateSecurityStampAsync(user).ConfigureAwait(false); // ends their sessions
        await directory.SaveInviteAsync(userId, time.GetUtcNow().UtcDateTime + Validity, language, invitedBy, cancellationToken).ConfigureAwait(false);
        try
        {
            await mail.SendAsync(Compose(user, password, language, invitedBy, signInAddress), cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The old password stays valid when nothing was sent.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            user.PasswordHash = oldHash;
            await users.UpdateAsync(user).ConfigureAwait(false);
            if (previous is not null)
            {
                await directory.SaveInviteAsync(userId, previous.ExpiresAtUtc, previous.Language, previous.InvitedBy, CancellationToken.None).ConfigureAwait(false);
                if (previous.CompletedAtUtc is not null)
                {
                    await directory.CompleteInviteAsync(userId, CancellationToken.None).ConfigureAwait(false);
                }
            }

            return new InviteResult(false, Text.F("The invitation could not be sent: {0}", ex.Message));
        }

        return new InviteResult(true, UserId: userId);
    }

    /// <summary>A random password of <see cref="PasswordLength"/> characters without look-alikes (no 0, O, 1, l, I).</summary>
    public static string NewPassword() => RandomNumberGenerator.GetString(Alphabet, PasswordLength);

    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > 254 || email.Any(char.IsControl))
        {
            return false;
        }

        return MailAddress.TryCreate(email.Trim(), out var address) && string.Equals(address.Address, email.Trim(), StringComparison.Ordinal);
    }

    /// <summary>The e-mail, in the language of the invitation.</summary>
    internal static MailMessage Compose(IdentityUser user, string password, string? language, string invitedBy, string signInAddress)
    {
        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(Languages.IsSupported(language) ? language! : Languages.English);
            var subject = Text.T("You are invited to {0}", ProductInfo.Name);
            var body = string.Join(
                Environment.NewLine + Environment.NewLine,
                Text.T("{0} invited you to {1}.", invitedBy, ProductInfo.Name),
                Text.T("Address: {0}", signInAddress),
                Text.T("User name: {0}", user.UserName),
                Text.T("One-time password: {0}", password),
                Text.T("Sign in with these, then choose your own password and set up two-factor sign-in with an authenticator app on your phone. The one-time password works for {0} hours and only until you have chosen your own.", (int)Validity.TotalHours),
                Text.T("If you did not expect this e-mail, ignore it: nobody can use the account without the one-time password."));
            return new MailMessage(user.Email!, subject, body);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }
}
