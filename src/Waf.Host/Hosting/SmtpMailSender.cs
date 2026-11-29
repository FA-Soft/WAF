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
/// Sends e-mail through the SMTP server of the E-mail settings (MailKit): STARTTLS, TLS from the start, or (only for a
/// local relay) no encryption. One message per call, to one address, with a time-out, one retry when the connection
/// failed, and at most <see cref="MaxPerHour"/> messages per hour, so the feature cannot be used to send floods.
/// </summary>
/// <remarks>
/// The errors it throws are plain-language and never contain the password. Each message is logged with its receiver
/// and subject, never its body (it may hold a one-time password).
/// </remarks>
internal sealed partial class SmtpMailSender(MailSettingsStore store, TimeProvider time, ILogger<SmtpMailSender> logger) : IMailSender, IHostedService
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
        MailKit.Security.AuthenticationException => "The mail server refused the user name or password.",
        SslHandshakeException => $"The secure connection to {settings.Host}:{settings.Port} failed: the server's certificate or the security setting (STARTTLS or TLS) does not match.",
        SocketException socket => $"Could not connect to {settings.Host}:{settings.Port}: {socket.Message}",
        OperationCanceledException => $"The mail server {settings.Host}:{settings.Port} did not answer in time.",
        SmtpCommandException command => $"The mail server refused the message: {command.Message}",
        NotSupportedException => "The mail server does not support the chosen security; try STARTTLS on port 587 or TLS on port 465.",
        _ => ex.Message,
    };

    [LoggerMessage(EventId = 640, Level = LogLevel.Information, Message = "E-mail sent to {To}: {Subject}")]
    private static partial void LogSent(ILogger logger, string to, string subject);

    [LoggerMessage(EventId = 641, Level = LogLevel.Warning, Message = "E-mail to {To} ({Subject}) was not sent: {Reason}")]
    private static partial void LogFailed(ILogger logger, string to, string subject, string reason);

    [LoggerMessage(EventId = 642, Level = LogLevel.Warning, Message = "The e-mail settings could not be read; e-mail is off until they are saved again.")]
    private static partial void LogSettingsUnreadable(ILogger logger, Exception exception);
}
