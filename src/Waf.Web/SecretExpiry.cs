using System.Globalization;
using FASoft.Waf.Core;

namespace FASoft.Waf.Web;

/// <summary>
/// When the client secret of an identity provider expires (step 80.2): the warnings before that day, on the dashboard
/// and by e-mail to the WAF Administrators.
/// </summary>
public static class SecretExpiry
{
    /// <summary>From this many days before the expiry the dashboard shows a notice.</summary>
    public const int NoticeDays = 30;

    /// <summary>The e-mail warnings: this many days before the expiry, and 0 once it has expired.</summary>
    public static IReadOnlyList<int> WarningDays { get; } = [30, 14, 7, 1, 0];

    /// <summary>Whole days from <paramref name="now"/> to the expiry day (negative once it has passed).</summary>
    public static int DaysLeft(DateTime expiresAtUtc, DateTimeOffset now) =>
        (int)Math.Floor((DateOnly.FromDateTime(expiresAtUtc).ToDateTime(TimeOnly.MinValue) - now.UtcDateTime.Date).TotalDays);

    /// <summary>
    /// The warning that is due: the smallest step of <see cref="WarningDays"/> that has been reached and was not sent
    /// yet (<paramref name="warnedDays"/>: the last one sent); null when none is due.
    /// </summary>
    public static int? DueWarning(DateTime expiresAtUtc, int? warnedDays, DateTimeOffset now)
    {
        var left = DaysLeft(expiresAtUtc, now);
        int? due = null;
        foreach (var step in WarningDays)
        {
            if (left <= step)
            {
                due = step; // the list is in descending order: the last match is the smallest step reached
            }
        }

        return due is { } d && (warnedDays is not { } sent || d < sent) ? d : null;
    }

    /// <summary>The e-mail of a warning, in English (it goes to every administrator).</summary>
    public static MailMessage Mail(string to, string gateway, string provider, DateTime expiresAtUtc, DateTimeOffset now, string? adminAddress)
    {
        var day = expiresAtUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var left = DaysLeft(expiresAtUtc, now);
        var when = left switch
        {
            < 0 => $"expired on {day}",
            0 => $"expires today ({day})",
            1 => $"expires tomorrow ({day})",
            _ => $"expires in {left} days, on {day}",
        };
        var effect = left < 0
            ? "Visitors of the routes that sign in through this provider cannot sign in any more until a new secret is entered."
            : "When it has expired, visitors of the routes that sign in through this provider can no longer sign in.";
        var page = adminAddress is { Length: > 0 } address ? $"{address.TrimEnd('/')}/identity-providers" : "the Identity providers page of the admin UI";
        return new MailMessage(
            to,
            $"[{ProductInfo.Name} {gateway}] The client secret of identity provider '{provider}' {when}",
            $"""
            The client secret of identity provider '{provider}' on {ProductInfo.Name} {gateway} {when}.

            {effect}

            What to do:
            1. At the provider, create a new client secret for the gateway's app registration (Microsoft Entra ID: App registrations, the app, Certificates & secrets, New client secret).
            2. Enter it, with its expiry date, on {page}.
            3. Delete the old secret at the provider.

            You get this message because you are a WAF Administrator. The dashboard shows the same notice.
            """);
    }
}
