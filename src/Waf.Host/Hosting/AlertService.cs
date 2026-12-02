using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Core;
using FASoft.Waf.Core.Tls;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Alerts to webhooks (step 76.2): Microsoft Teams, Slack or plain JSON, signed with HMAC-SHA256. Raises each alert once
/// per change: the WAF fail-closed and back; a certificate within 14 days of its end, expired, or not renewed by Let's
/// Encrypt; unusual traffic starting and ending; an admin sign-in from a new address and a lockout (the audit log); the
/// high-availability pair out of sync for 5 minutes and back. Only the active gateway sends: a standby keeps quiet.
/// </summary>
internal sealed partial class AlertService : BackgroundService, IAlertWebhooks
{
    /// <summary>A certificate this close to its end is reported.</summary>
    public const int CertificateDays = 14;

    private const int AuditPage = 200;

    /// <summary>A Let's Encrypt failure for a host is reported at most once in this period.</summary>
    private static readonly TimeSpan AcmeRepeat = TimeSpan.FromHours(24);

    private readonly WebhookStore _store;
    private readonly AuditLogStore _audit;
    private readonly IServiceProvider _services;
    private readonly TimeProvider _time;
    private readonly ILogger<AlertService> _logger;
    private readonly ILogger<WebhookSender> _senderLogger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly AvailabilityWatch _availability;
    private readonly HttpClient _http;
    private readonly HashSet<string> _certificatesReported = [];
    private readonly Dictionary<string, DateTimeOffset> _acmeReported = [];
    private readonly Lock _acmeLock = new();

    private volatile WebhookSender[] _senders = [];
    private long _retiredSent;
    private long _retiredDropped;
    private long? _auditCursor;
    private Dictionary<long, TrafficAlert>? _traffic;
    private bool _pairAlert;

    public AlertService(
        WebhookStore store, AuditLogStore audit, WafEngineHolder engines, IServiceProvider services, IConfiguration configuration, TimeProvider time,
        ILogger<AlertService> logger, ILogger<WebhookSender> senderLogger)
    {
        _store = store;
        _audit = audit;
        _services = services;
        _time = time;
        _logger = logger;
        _senderLogger = senderLogger;
        GatewayName = configuration["Gateway:HighAvailability:NodeName"] is { Length: > 0 } name ? name : Environment.MachineName;
        _availability = new AvailabilityWatch(engines, time, (available, reason) => Raise(available
            ? new Alert(AlertKinds.FailClosed, SecurityEvent.WafAvailable, AlertSeverity.Resolved, "The WAF is available again",
                "Public traffic is judged and forwarded again.", time.GetUtcNow(), [])
            : new Alert(AlertKinds.FailClosed, SecurityEvent.WafUnavailable, AlertSeverity.Critical, "The WAF is unavailable",
                "Every public request is refused (fail-closed) until the WAF works again. Check the dashboard and the service log.",
                time.GetUtcNow(), reason is null ? [] : [new("Reason", reason)])));
        _http = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        })
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"WAF-Gateway/{ProductInfo.Version}");
    }

    /// <summary>This gateway's name in the alerts: the high-availability node name or the machine name.</summary>
    public string GatewayName { get; }

    /// <summary>Alerts delivered since the start (a metric).</summary>
    public long Sent => Interlocked.Read(ref _retiredSent) + _senders.Sum(s => s.Sent);

    /// <summary>Alerts given up since the start (a metric).</summary>
    public long Dropped => Interlocked.Read(ref _retiredDropped) + _senders.Sum(s => s.Dropped);

    /// <summary>Queues an alert for every webhook that wants its kind; nothing on a standby.</summary>
    public void Raise(Alert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (_services.GetService<IHighAvailability>()?.Status.Role == HaRole.Standby)
        {
            return;
        }

        foreach (var sender in _senders)
        {
            if (sender.Wants(alert.Kind))
            {
                sender.TryEnqueue(alert);
            }
        }
    }

    /// <summary>Let's Encrypt could not obtain or renew the certificate of <paramref name="host"/> (from the ACME service).</summary>
    public void CertificateFailed(string host, string problem)
    {
        var now = _time.GetUtcNow();
        lock (_acmeLock)
        {
            if (_acmeReported.TryGetValue(host, out var last) && now - last < AcmeRepeat)
            {
                return;
            }

            _acmeReported[host] = now;
        }

        Raise(new Alert(AlertKinds.Certificate, "certificate.renewal-failed", AlertSeverity.Warning,
            $"Let's Encrypt could not get a certificate for {host}",
            "The gateway tries again later. Check that the host name points to this gateway and that port 80 is reachable; the Certificates page shows the details.",
            now, [new("Host", host), new("Problem", problem)]));
    }

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            await ApplyAsync(cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Alerts never stop the gateway; the page shows the problem.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogApplyFailed(_logger, ex);
        }

        _availability.Start();
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        foreach (var sender in Interlocked.Exchange(ref _senders, []))
        {
            await sender.DisposeAsync().ConfigureAwait(false);
        }
    }

    public override void Dispose()
    {
        _gate.Dispose();
        _http.Dispose();
        base.Dispose();
    }

    public Task<IReadOnlyList<WebhookDestination>> ListAsync(CancellationToken cancellationToken) => _store.ListAsync(cancellationToken);

    public WebhookStatus? Status(int id) => _senders.FirstOrDefault(s => s.Settings.Id == id)?.Status;

    public async Task<WebhookSaveResult> SaveAsync(WebhookInput input, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(actor);
        var existing = await _store.ListAsync(cancellationToken).ConfigureAwait(false);
        var problems = Check(input, existing);
        if (problems.Count > 0)
        {
            return new(0, null, problems);
        }

        var url = input.Url.Trim();
        var values = new WebhookDestination
        {
            Id = input.Id,
            Name = input.Name.Trim(),
            Enabled = input.Enabled,
            Format = input.Format,
            Alerts = string.Join(',', AlertKinds.All.Where(input.Alerts.Contains)),
            UrlHost = url.Length == 0 ? string.Empty : new Uri(url).Host,
        };
        var (id, secret) = await _store.SaveAsync(values, url.Length == 0 ? null : url, actor.UserName, cancellationToken).ConfigureAwait(false);
        await _audit.RecordAsync(AuditCategory.Security, input.Id == 0 ? "webhook.added" : "webhook.changed", actor,
            $"Alert webhook '{values.Name}' {(input.Id == 0 ? "added" : "changed")}: {values.Format} {(url.Length == 0 ? "(URL kept)" : "to " + values.UrlHost)}, alerts {values.Alerts}{(values.Enabled ? string.Empty : ", switched off")}.",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        await ApplyAsync(cancellationToken).ConfigureAwait(false);
        return new(id, secret, []);
    }

    public async Task<string?> NewSecretAsync(int id, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var secret = await _store.NewSecretAsync(id, actor.UserName, cancellationToken).ConfigureAwait(false);
        if (secret is not null)
        {
            var name = (await _store.ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(w => w.Id == id)?.Name;
            await _audit.RecordAsync(AuditCategory.Security, "webhook.secret", actor, $"Alert webhook '{name}': a new signing secret was made; the previous one no longer signs.",
                cancellationToken: cancellationToken).ConfigureAwait(false);
            await ApplyAsync(cancellationToken).ConfigureAwait(false);
        }

        return secret;
    }

    public async Task<bool> DeleteAsync(int id, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var webhook = (await _store.ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(w => w.Id == id);
        if (webhook is null || !await _store.DeleteAsync(id, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        await _audit.RecordAsync(AuditCategory.Security, "webhook.deleted", actor, $"Alert webhook '{webhook.Name}' ({webhook.UrlHost}) deleted.",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        await ApplyAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    public async Task<EventExportTestResult> TestAsync(int id, CancellationToken cancellationToken)
    {
        var webhook = (await _store.ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(w => w.Id == id);
        if (webhook is null)
        {
            return new(false, Text.N("This webhook no longer exists."));
        }

        var (url, secret) = _store.Open(webhook);
        await using var sender = new WebhookSender(webhook, url, secret, _http, GatewayName, _time, _senderLogger);
        return await sender.TestAsync(
            new Alert("test", "alert.test", AlertSeverity.Info, "Test alert from the WAF gateway", "If you can read this, alerts of this gateway arrive here.",
                _time.GetUtcNow(), [new("Webhook", webhook.Name)]),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Applies the stored settings again (the standby of a pair received new ones).</summary>
    internal Task ReloadAsync(CancellationToken cancellationToken) => ApplyAsync(cancellationToken);

    /// <summary>The problems of <paramref name="input"/>; empty when it can be saved.</summary>
    internal static List<string> Check(WebhookInput input, IReadOnlyList<WebhookDestination> existing)
    {
        var problems = new List<string>();
        if (input.Id == 0 && existing.Count >= WebhookDestination.MaxWebhooks)
        {
            problems.Add(Text.F("At most {0} webhooks.", WebhookDestination.MaxWebhooks));
        }
        else if (input.Id != 0 && existing.All(w => w.Id != input.Id))
        {
            problems.Add(Text.N("This webhook no longer exists."));
        }

        var name = input.Name.Trim();
        if (name.Length == 0 || name.Length > WebhookDestination.MaxNameLength)
        {
            problems.Add(Text.N("Give the webhook a name of at most 100 characters."));
        }
        else if (existing.Any(w => w.Id != input.Id && string.Equals(w.Name, name, StringComparison.OrdinalIgnoreCase)))
        {
            problems.Add(Text.F("There is a webhook named '{0}' already.", name));
        }

        var url = input.Url.Trim();
        if (url.Length == 0 ? input.Id == 0 : !IsAllowedUrl(url))
        {
            problems.Add(Text.N("Enter the webhook's URL, starting with https:// (http:// only for this machine)."));
        }

        if (input.Format is not ("teams" or "slack" or "json"))
        {
            problems.Add(Text.N("Choose Microsoft Teams, Slack or JSON."));
        }

        if (input.Alerts.Count == 0 || input.Alerts.Any(a => !AlertKinds.All.Contains(a)))
        {
            problems.Add(Text.N("Choose at least one kind of alert."));
        }

        return problems;
    }

    /// <summary>An https:// URL, or http:// to this machine (a local relay or a test); no user name or password in it.</summary>
    internal static bool IsAllowedUrl(string url) =>
        url.Length <= WebhookDestination.MaxUrlLength
        && Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && uri.UserInfo.Length == 0
        && (uri.Scheme == Uri.UriSchemeHttps
            || (uri.Scheme == Uri.UriSchemeHttp && (uri.IsLoopback || (IPAddress.TryParse(uri.Host.Trim('[', ']'), out var address) && IPAddress.IsLoopback(address)))));

    /// <summary>Runs every check now (the background loop does them every few seconds; tests call this).</summary>
    internal async Task CheckNowAsync(CancellationToken cancellationToken)
    {
        _availability.Check();
        await ReadAuditAsync(cancellationToken).ConfigureAwait(false);
        await CheckTrafficAsync(cancellationToken).ConfigureAwait(false);
        CheckPair();
        CheckCertificates(_services.GetService<ICertificateManager>()?.Statuses ?? []);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1), _time);
        var tick = 0;
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                tick++;
                try
                {
                    _availability.Check();
                    if (tick % 2 == 0)
                    {
                        await ReadAuditAsync(stoppingToken).ConfigureAwait(false);
                    }

                    if (tick % 15 == 0)
                    {
                        await CheckTrafficAsync(stoppingToken).ConfigureAwait(false);
                        CheckPair();
                    }

                    if (tick % 60 == 0)
                    {
                        CheckCertificates(_services.GetService<ICertificateManager>()?.Statuses ?? []);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    LogCheckFailed(_logger, ex);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    /// <summary>Sign-ins from an address the account never used before, and lockouts.</summary>
    private async Task ReadAuditAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_senders.Length == 0 || _auditCursor is not { } cursor)
            {
                return;
            }

            for (var pages = 0; pages < 10; pages++)
            {
                var entries = await _audit.ReadAfterAsync(cursor, AuditPage, cancellationToken).ConfigureAwait(false);
                foreach (var entry in entries)
                {
                    cursor = entry.Id;
                    if (entry.Source.EndsWith(HighAvailabilityService.CopiedSourceSuffix, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var time = new DateTimeOffset(DateTime.SpecifyKind(entry.TimestampUtc, DateTimeKind.Utc));
                    if (entry.Action == AuditActions.LockedOut)
                    {
                        Raise(new Alert(AlertKinds.SignIn, entry.Action, AlertSeverity.Warning, $"Account {entry.UserName} is locked out",
                            $"{entry.Summary} Someone may be guessing its password.", time,
                            [new("Account", entry.UserName), new("Address", entry.ClientIp ?? "?")]));
                    }
                    else if (entry.Action is AuditActions.SignedIn or AuditActions.SignedInWithRecoveryCode && entry.ClientIp is { Length: > 0 } ip
                        && !await _audit.HasSignedInFromAsync(entry.UserName, ip, entry.Id, cancellationToken).ConfigureAwait(false))
                    {
                        Raise(new Alert(AlertKinds.SignIn, "signin.new-address", AlertSeverity.Info, $"{entry.UserName} signed in from a new address",
                            $"{entry.UserName} signed in to the admin UI from {ip}, an address this account did not use before. If it was not them, end their sessions and change the password.",
                            time, [new("Account", entry.UserName), new("Address", ip), new("Through", entry.Source)]));
                    }
                }

                _auditCursor = cursor;
                if (entries.Count < AuditPage)
                {
                    return;
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Unusual traffic: a notice of the traffic counts starting and ending.</summary>
    private async Task CheckTrafficAsync(CancellationToken cancellationToken)
    {
        if (_services.GetService<ITrafficAlerts>() is not { Enabled: true } alerts)
        {
            return;
        }

        var running = (await alerts.RunningAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(a => a.Id);
        if (_traffic is not { } known)
        {
            _traffic = running; // the notices running at the start were reported before
            return;
        }

        foreach (var (id, notice) in running.Where(r => !known.ContainsKey(r.Key)))
        {
            var mostly = notice.Kind is { } kind ? (notice.Name is { Length: > 0 } name ? $"{kind} ({name})" : kind.ToString()) : null;
            List<KeyValuePair<string, string>> facts =
            [
                new("Now", string.Create(CultureInfo.InvariantCulture, $"{notice.Peak:0.#} per second")),
                new("Usual", string.Create(CultureInfo.InvariantCulture, $"{notice.Usual:0.#} per second")),
            ];
            if (mostly is not null)
            {
                facts.Add(new("Mostly", mostly));
            }

            if (notice.Network is { Length: > 0 } network)
            {
                facts.Add(new("Network", network));
            }

            Raise(new Alert(AlertKinds.Traffic, "traffic.unusual", AlertSeverity.Warning, $"Unusual {Metric(notice.Metric)} traffic",
                string.Create(CultureInfo.InvariantCulture, $"{Metric(notice.Metric)} traffic is far above the usual level for this hour of the week ({notice.Peak:0.#} requests per second, usually {notice.Usual:0.#}). The Performance page shows what it is."),
                notice.Start, facts));
        }

        foreach (var (_, notice) in known.Where(k => !running.ContainsKey(k.Key)))
        {
            Raise(new Alert(AlertKinds.Traffic, "traffic.normal", AlertSeverity.Resolved, $"{Metric(notice.Metric)} traffic is back to normal",
                "The unusual traffic has ended.", _time.GetUtcNow(), []));
        }

        _traffic = running;
    }

    private static string Metric(AlertMetric metric) => metric switch
    {
        AlertMetric.Bad => "Bad",
        AlertMetric.Failed => "Failed",
        _ => "Total",
    };

    /// <summary>The high-availability pair out of sync or out of contact for more than 5 minutes, and back.</summary>
    private void CheckPair()
    {
        if (_services.GetService<IHighAvailability>()?.Status is not { IsPaired: true } pair || pair.Role == HaRole.Standby)
        {
            _pairAlert = false;
            return;
        }

        if (pair.Alert && !_pairAlert)
        {
            _pairAlert = true;
            Raise(new Alert(AlertKinds.HighAvailability, "ha.out-of-sync", AlertSeverity.Warning, "The high-availability pair is out of sync",
                $"{pair.NodeName} and {pair.Peer!.Name} have been out of sync or out of contact for more than 5 minutes: the standby may not be able to take over with the current configuration.",
                _time.GetUtcNow(), pair.LastError is { } error ? [new("Problem", error)] : []));
        }
        else if (!pair.Alert && _pairAlert)
        {
            _pairAlert = false;
            Raise(new Alert(AlertKinds.HighAvailability, "ha.in-sync", AlertSeverity.Resolved, "The high-availability pair is in sync again",
                $"{pair.NodeName} and {pair.Peer!.Name} are in contact and in sync again.", _time.GetUtcNow(), []));
        }
    }

    /// <summary>Certificates within 14 days of their end, or expired: once per certificate (and once more when it expires).</summary>
    internal void CheckCertificates(IReadOnlyList<CertificateStatus> statuses)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        foreach (var status in statuses)
        {
            if (status.DaysLeft(now) is not { } days || days > CertificateDays)
            {
                continue;
            }

            var expired = days < 0;
            if (!_certificatesReported.Add($"{status.HostName}|{status.Thumbprint}|{expired}"))
            {
                continue;
            }

            var end = status.NotAfterUtc!.Value.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
            var renewal = status.Source == FASoft.Waf.Core.Configuration.CertificateSource.LetsEncrypt
                ? "Let's Encrypt should have renewed it already: check the Certificates page."
                : "Upload a new certificate on the Certificates page.";
            Raise(expired
                ? new Alert(AlertKinds.Certificate, "certificate.expired", AlertSeverity.Critical, $"The certificate for {status.HostName} has expired",
                    $"Browsers refuse the site since {end}. {renewal}", _time.GetUtcNow(), [new("Host", status.HostName), new("Expired", end)])
                : new Alert(AlertKinds.Certificate, "certificate.expiring", AlertSeverity.Warning,
                    string.Create(CultureInfo.InvariantCulture, $"The certificate for {status.HostName} expires in {days} days"),
                    $"After {end} browsers refuse the site. {renewal}", _time.GetUtcNow(),
                    [new("Host", status.HostName), new("Expires", end), new("Days left", days.ToString(CultureInfo.InvariantCulture))]));
        }
    }

    private async Task ApplyAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var senders = new List<WebhookSender>();
            foreach (var webhook in (await _store.ListAsync(cancellationToken).ConfigureAwait(false)).Where(w => w.Enabled))
            {
                try
                {
                    var (url, secret) = _store.Open(webhook);
                    senders.Add(new WebhookSender(webhook, url, secret, _http, GatewayName, _time, _senderLogger));
                }
                catch (CryptographicException ex)
                {
                    LogUnreadable(_logger, webhook.Name, ex);
                }
            }

            // The audit log counts from now on: from the newest entry when the first webhook becomes active.
            if (senders.Count == 0)
            {
                _auditCursor = null;
            }
            else if (_auditCursor is null)
            {
                _auditCursor = await _audit.LastIdAsync(cancellationToken).ConfigureAwait(false);
            }

            foreach (var old in Interlocked.Exchange(ref _senders, [.. senders]))
            {
                await old.DisposeAsync().ConfigureAwait(false);
                Interlocked.Add(ref _retiredSent, old.Sent);
                Interlocked.Add(ref _retiredDropped, old.Dropped);
            }

            LogApplied(_logger, senders.Count);
        }
        finally
        {
            _gate.Release();
        }
    }

    [LoggerMessage(EventId = 487, Level = LogLevel.Information, Message = "Alerts: {Count} webhook(s) active.")]
    private static partial void LogApplied(ILogger logger, int count);

    [LoggerMessage(EventId = 488, Level = LogLevel.Error, Message = "Alerts: the webhook settings could not be applied.")]
    private static partial void LogApplyFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 489, Level = LogLevel.Warning, Message = "Alerts: a check failed; trying again.")]
    private static partial void LogCheckFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 490, Level = LogLevel.Warning, Message = "Alert webhook {Webhook}: its URL or secret could not be decrypted (other Data Protection keys); it is not used.")]
    private static partial void LogUnreadable(ILogger logger, string webhook, Exception exception);
}
