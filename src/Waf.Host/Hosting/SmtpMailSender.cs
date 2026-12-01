using System.Net.Sockets;

using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using FASoft.Waf.Data;
using FASoft.Waf.Web;
using MailMessage = FASoft.Waf.Web.MailMessage;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Sends e-mail as the E-mail settings say: through an SMTP server (MailKit: STARTTLS, TLS from the start, or only for a
/// local relay no encryption), or through Microsoft 365 as an app (<see cref="MicrosoftGraphMail"/>). One message per
/// call, to one address, with a time-out, one retry when the connection failed, and at most <see cref="MaxPerHour"/>
/// messages per hour, so the feature cannot be used to send floods.
/// </summary>
/// <remarks>
/// The errors it throws are plain-language and never contain the password or secret. Each message is logged with its
/// receiver and subject, never its body (it may hold a one-time password).
/// </remarks>
internal sealed partial class SmtpMailSender(MailSettingsStore store, TimeProvider time, ILogger<SmtpMailSender> logger, MicrosoftGraphMail graph) : IMailSender, IHostedService
{
    /// <summary>The most messages per hour.</summary>
    public const int MaxPerHour = 30;

    /// <summary>How long one attempt may take (connecting, signing in and sending).</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private readonly Queue<DateTimeOffset> _sent = new();
    private readonly Lock _lock = new();
    private volatile MailSettingsInfo _settings = MailSettingsInfo.NotSetUp;

    public bool IsConfigured => _settings.IsSetUp;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        store.Saved += settings => _settings = settings;
        try
        {
            _settings = await store.GetAsync(cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // No settings yet (or no table yet): not set up; saving them later sets them.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogSettingsUnreadable(logger, ex);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public async Task SendAsync(MailMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(message);

        var settings = _settings;
        if (!settings.IsSetUp)
        {
            throw new InvalidOperationException("E-mail is not set up.");
        }

        // One receiver, one line each: nothing can add headers or receivers.
        if (!UserInvitations.IsValidEmail(message.To) || message.Subject.Any(char.IsControl))
        {
            throw new InvalidOperationException("The receiver or the subject is not valid.");
        }

        TakeOne();
        if (settings.Provider == MailProvider.Microsoft365)
        {
            await SendWithMicrosoft365Async(settings, message, cancellationToken).ConfigureAwait(false);
            return;
        }

        var mime = new MimeMessage();
        mime.From.Add(new MailboxAddress(settings.FromName.Length == 0 ? settings.FromAddress : settings.FromName, settings.FromAddress));
        mime.To.Add(MailboxAddress.Parse(message.To));
        mime.Subject = message.Subject;
        mime.Body = new TextPart("plain") { Text = message.Body };

        var password = settings.HasPassword ? await store.GetPasswordAsync(cancellationToken).ConfigureAwait(false) : null;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await SendOnceAsync(settings, password, mime, cancellationToken).ConfigureAwait(false);
                LogSent(logger, message.To, message.Subject);
                return;
            }
            catch (Exception ex) when (attempt == 1 && IsTemporary(ex) && !cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), time, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                var reason = Describe(ex, settings);
                LogFailed(logger, message.To, message.Subject, reason);
                throw new InvalidOperationException(reason, ex);
            }
        }
    }

    private async Task SendWithMicrosoft365Async(MailSettingsInfo settings, MailMessage message, CancellationToken cancellationToken)
    {
        var secret = settings.HasClientSecret ? await store.GetClientSecretAsync(cancellationToken).ConfigureAwait(false) : null;
        var certificate = settings.HasCertificate ? await store.GetCertificateAsync(cancellationToken).ConfigureAwait(false) : null;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(Timeout);
                await graph.SendAsync(settings, secret, certificate, message.To, message.Subject, message.Body, timeout.Token).ConfigureAwait(false);
                LogSent(logger, message.To, message.Subject);
                return;
            }
            catch (MailServiceException ex) when (attempt == 1 && ex.Temporary && !cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), time, cancellationToken).ConfigureAwait(false);
            }
            catch (MailServiceException ex)
            {
                LogFailed(logger, message.To, message.Subject, ex.Message);
                throw new InvalidOperationException(ex.Message, ex);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                const string Reason = "Microsoft 365 did not answer in time.";
                LogFailed(logger, message.To, message.Subject, Reason);
                throw new InvalidOperationException(Reason, ex);
            }
            catch (System.Security.Cryptography.CryptographicException ex)
            {
                const string Reason = "The app's certificate could not be used: upload it again, or make a new one.";
                LogFailed(logger, message.To, message.Subject, Reason);
                throw new InvalidOperationException(Reason, ex);
            }
        }
    }

    private static async Task SendOnceAsync(MailSettingsInfo settings, string? password, MimeMessage mime, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        using var client = new SmtpClient { Timeout = (int)Timeout.TotalMilliseconds };
        var options = settings.Security switch
        {
            MailSecurity.Tls => SecureSocketOptions.SslOnConnect,
            MailSecurity.None => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };
        await client.ConnectAsync(settings.Host, settings.Port, options, timeout.Token).ConfigureAwait(false);
        if (settings.UserName.Length > 0)
        {
            await client.AuthenticateAsync(settings.UserName, password ?? string.Empty, timeout.Token).ConfigureAwait(false);
        }

        await client.SendAsync(mime, timeout.Token).ConfigureAwait(false);
        await client.DisconnectAsync(quit: true, timeout.Token).ConfigureAwait(false);
    }

    /// <summary>Counts a message against the hourly limit; throws when it is reached.</summary>
    private void TakeOne()
    {
        var now = time.GetUtcNow();
        lock (_lock)
        {
            while (_sent.Count > 0 && now - _sent.Peek() >= TimeSpan.FromHours(1))
            {
                _sent.Dequeue();
            }

            if (_sent.Count >= MaxPerHour)
            {
                throw new InvalidOperationException($"No more than {MaxPerHour} e-mails per hour are sent. Try again later.");
            }

            _sent.Enqueue(now);
        }
    }

    private static bool IsTemporary(Exception ex) =>
        ex is SocketException or IOException or ServiceNotConnectedException or SmtpProtocolException
        || (ex is SmtpCommandException command && (int)command.StatusCode is >= 400 and < 500);

    /// <summary>What went wrong, in plain words (never with the password).</summary>
    private static string Describe(Exception ex, MailSettingsInfo settings) => ex switch
    {
        MailKit.Security.AuthenticationException when IsMicrosoft365(settings.Host) =>
            "Microsoft 365 refused the user name or password. Sign-in with a password over SMTP is usually switched off there (and does not work with two-factor sign-in): choose \"Microsoft 365 with an app\" as the way of sending.",
        MailKit.Security.AuthenticationException => "The mail server refused the user name or password.",
        SslHandshakeException => $"The secure connection to {settings.Host}:{settings.Port} failed: the server's certificate or the security setting (STARTTLS or TLS) does not match.",
        SocketException socket => $"Could not connect to {settings.Host}:{settings.Port}: {socket.Message}",
        OperationCanceledException => $"The mail server {settings.Host}:{settings.Port} did not answer in time.",
        SmtpCommandException command => $"The mail server refused the message: {command.Message}",
        NotSupportedException => "The mail server does not support the chosen security; try STARTTLS on port 587 or TLS on port 465.",
        _ => ex.Message,
    };

    /// <summary>Microsoft 365's SMTP servers (smtp.office365.com, the tenant's mail.protection.outlook.com and the like).</summary>
    internal static bool IsMicrosoft365(string host) =>
        host.EndsWith("office365.com", StringComparison.OrdinalIgnoreCase) || host.EndsWith("outlook.com", StringComparison.OrdinalIgnoreCase);

    [LoggerMessage(EventId = 640, Level = LogLevel.Information, Message = "E-mail sent to {To}: {Subject}")]
    private static partial void LogSent(ILogger logger, string to, string subject);

    [LoggerMessage(EventId = 641, Level = LogLevel.Warning, Message = "E-mail to {To} ({Subject}) was not sent: {Reason}")]
    private static partial void LogFailed(ILogger logger, string to, string subject, string reason);

    [LoggerMessage(EventId = 642, Level = LogLevel.Warning, Message = "The e-mail settings could not be read; e-mail is off until they are saved again.")]
    private static partial void LogSettingsUnreadable(ILogger logger, Exception exception);
}
