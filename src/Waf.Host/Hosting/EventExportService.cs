using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Web;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// The event export (step 76, part 1): sends the gateway's events to syslog servers and SIEMs, as JSON or CEF, over UDP,
/// TCP or TLS. Requests are handed over by <see cref="Offer"/> on the request path (a filter check and a queue write);
/// the security events come from the audit log (read every two seconds, so sign-ins, configuration changes and
/// <c>wafctl</c> are all in it) and from the WAF becoming unavailable or available again. Settings apply at once.
/// </summary>
internal sealed partial class EventExportService : BackgroundService, IEventExport, IEventExportAdmin
{
    /// <summary>Events that wait per destination before new ones are dropped (<c>Gateway:EventExport:QueueCapacity</c>).</summary>
    public const int DefaultQueueCapacity = 10_000;

    private const int AuditPage = 200;

    /// <summary>How long the WAF may be unavailable after the start before that is reported (the first configuration loading).</summary>
    private static readonly TimeSpan StartGrace = TimeSpan.FromSeconds(30);

    private readonly EventExportStore _store;
    private readonly AuditLogStore _audit;
    private readonly WafEngineHolder _engines;
    private readonly IServiceProvider _services;
    private readonly TimeProvider _time;
    private readonly ILogger<EventExportService> _logger;
    private readonly ILogger<SyslogSender> _senderLogger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly int _capacity;
    private readonly DateTimeOffset _started;

    private volatile SyslogSender[] _senders = [];
    private long _version;
    private long _retiredDropped;
    private long _retiredSent;
    private long? _auditCursor;
    private bool? _available;
    private readonly Lock _availabilityLock = new();

    public EventExportService(
        EventExportStore store, AuditLogStore audit, WafEngineHolder engines, IServiceProvider services, IConfiguration configuration, long initialVersion,
        TimeProvider time, ILogger<EventExportService> logger, ILogger<SyslogSender> senderLogger)
    {
        _store = store;
        _audit = audit;
        _engines = engines;
        _services = services;
        _time = time;
        _logger = logger;
        _senderLogger = senderLogger;
        _version = initialVersion;
        _capacity = Math.Max(10, configuration.GetValue("Gateway:EventExport:QueueCapacity", DefaultQueueCapacity));
        GatewayName = configuration["Gateway:HighAvailability:NodeName"] is { Length: > 0 } name ? name : Environment.MachineName;
        _started = time.GetUtcNow();
    }

    /// <summary>This gateway's name in the messages (the syslog HOSTNAME): the high-availability node name or the machine name.</summary>
    public string GatewayName { get; }

    /// <summary>Events dropped by every destination since the start (a metric).</summary>
    public long Dropped => Interlocked.Read(ref _retiredDropped) + _senders.Sum(s => s.Dropped);

    /// <summary>Messages sent by every destination since the start (a metric).</summary>
    public long Sent => Interlocked.Read(ref _retiredSent) + _senders.Sum(s => s.Sent);

    public void Offer(RequestLogEntry entry)
    {
        var senders = _senders;
        for (var i = 0; i < senders.Length; i++)
        {
            if (ExportFilters.Accepts(senders[i].Filter, entry))
            {
                senders[i].TryEnqueue(new ExportItem(entry, null));
            }
        }
    }

    /// <summary>Queues a security event for every destination.</summary>
    public void Publish(SecurityEvent security)
    {
        foreach (var sender in _senders)
        {
            sender.TryEnqueue(new ExportItem(null, security));
        }
    }

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        if (_services.GetService(typeof(GatewayConfigurationService)) is GatewayConfigurationService configurations)
        {
            configurations.Activated += version => Interlocked.Exchange(ref _version, version.Version);
        }

        // At once, so an outage shorter than the check every second is reported too.
        _engines.AvailabilityChanged += available => WatchAvailability(available);

        try
        {
            await ApplyAsync(cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The export never stops the gateway; the page shows the problem.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogApplyFailed(_logger, ex);
        }

        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
        var senders = Interlocked.Exchange(ref _senders, []);
        foreach (var sender in senders)
        {
            await sender.DisposeAsync().ConfigureAwait(false);
        }
    }

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    public Task<IReadOnlyList<EventExportDestination>> ListAsync(CancellationToken cancellationToken) => _store.ListAsync(cancellationToken);

    public EventExportStatus? Status(int id) => _senders.FirstOrDefault(s => s.Settings.Id == id)?.Status;

    public async Task<(int Id, IReadOnlyList<string> Problems)> SaveAsync(EventExportInput input, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(actor);
        var existing = await _store.ListAsync(cancellationToken).ConfigureAwait(false);
        var problems = Check(input, existing);
        (byte[] Pkcs12, string Thumbprint, DateTime NotAfterUtc)? certificate = null;
        if (input.ClientPfx is { Length: > 0 } pfx && !input.RemoveClientCertificate)
        {
            var (loaded, problem) = ClientCertificate(pfx, input.ClientPfxPassword, _time.GetUtcNow());
            if (problem is not null)
            {
                problems.Add(problem);
            }

            certificate = loaded;
        }

        if (problems.Count > 0)
        {
            return (input.Id, problems);
        }

        var values = new EventExportDestination
        {
            Id = input.Id,
            Name = input.Name.Trim(),
            Enabled = input.Enabled,
            Host = input.Host.Trim(),
            Port = input.Port,
            Transport = input.Transport,
            Framing = input.Framing,
            Format = input.Format,
            Filter = input.Filter,
            TrustedCaPem = input.Transport == "tls" ? input.TrustedCaPem.Trim() : string.Empty,
        };
        var id = await _store.SaveAsync(values, certificate, input.RemoveClientCertificate || input.Transport != "tls", actor.UserName, cancellationToken)
            .ConfigureAwait(false);
        await _audit.RecordAsync(AuditCategory.Security, input.Id == 0 ? "export.added" : "export.changed", actor,
            string.Create(CultureInfo.InvariantCulture,
                $"Event export '{values.Name}' {(input.Id == 0 ? "added" : "changed")}: {values.Transport.ToUpperInvariant()} to {values.Host}:{values.Port}, {values.Format.ToUpperInvariant()}, {values.Filter}{(values.Enabled ? string.Empty : ", switched off")}."),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        await ApplyAsync(cancellationToken).ConfigureAwait(false);
        return (id, []);
    }

    public async Task<bool> DeleteAsync(int id, AuditActor actor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var destination = (await _store.ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(d => d.Id == id);
        if (destination is null || !await _store.DeleteAsync(id, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        await _audit.RecordAsync(AuditCategory.Security, "export.deleted", actor, $"Event export '{destination.Name}' ({destination.Host}:{destination.Port}) deleted.",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        await ApplyAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    public async Task<EventExportTestResult> TestAsync(int id, CancellationToken cancellationToken)
    {
        var destination = (await _store.ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(d => d.Id == id);
        if (destination is null)
        {
            return new(false, Text.N("This destination no longer exists."));
        }

        // A sender of its own, without a queue loop to speak of, so the test never mixes with the queued events.
        await using var sender = new SyslogSender(destination, _store.ClientCertificate(destination), 1, GatewayName, () => Interlocked.Read(ref _version), _time, _senderLogger);
        return await sender.TestAsync(
            new SecurityEvent(_time.GetUtcNow(), SecurityEvent.Test, SecurityEvent.GatewayCategory, null, null, "Test event from the Event export page."),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Applies the stored settings again (the standby of a pair received new ones).</summary>
    internal Task ReloadAsync(CancellationToken cancellationToken) => ApplyAsync(cancellationToken);

    /// <summary>The problems of <paramref name="input"/>; empty when it can be saved.</summary>
    internal static List<string> Check(EventExportInput input, IReadOnlyList<EventExportDestination> existing)
    {
        var problems = new List<string>();
        if (input.Id == 0 && existing.Count >= EventExportDestination.MaxDestinations)
        {
            problems.Add(Text.F("At most {0} destinations.", EventExportDestination.MaxDestinations));
        }
        else if (input.Id != 0 && existing.All(d => d.Id != input.Id))
        {
            problems.Add(Text.N("This destination no longer exists."));
        }

        var name = input.Name.Trim();
        if (name.Length == 0 || name.Length > EventExportDestination.MaxNameLength)
        {
            problems.Add(Text.N("Give the destination a name of at most 100 characters."));
        }
        else if (existing.Any(d => d.Id != input.Id && string.Equals(d.Name, name, StringComparison.OrdinalIgnoreCase)))
        {
            problems.Add(Text.F("There is a destination named '{0}' already.", name));
        }

        var host = input.Host.Trim();
        if (host.Length == 0 || host.Length > EventExportDestination.MaxHostLength || Uri.CheckHostName(host) == UriHostNameType.Unknown)
        {
            problems.Add(Text.N("Enter the host name or address of the syslog server, without http:// or a port."));
        }

        if (input.Port is < 1 or > 65535)
        {
            problems.Add(Text.N("Use a port from 1 to 65535."));
        }

        if (input.Transport is not ("udp" or "tcp" or "tls"))
        {
            problems.Add(Text.N("Choose UDP, TCP or TLS."));
        }

        if (input.Framing is not ("octet" or "newline"))
        {
            problems.Add(Text.N("Choose octet counting or one message per line."));
        }

        if (input.Format is not ("json" or "cef"))
        {
            problems.Add(Text.N("Choose JSON or CEF."));
        }

        if (input.Filter is not ("security" or "blocked" or "all"))
        {
            problems.Add(Text.N("Choose what to send."));
        }

        if (input.Transport == "tls" && input.TrustedCaPem.Trim() is { Length: > 0 } pem)
        {
            if (pem.Length > EventExportDestination.MaxTrustedCaLength)
            {
                problems.Add(Text.N("The CA certificate is too long (at most 16 KB)."));
            }
            else
            {
                using var ca = SyslogSender.TrustedCa(pem);
                if (ca is null)
                {
                    problems.Add(Text.N("The CA certificate could not be read: paste it in PEM form, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----."));
                }
            }
        }

        return problems;
    }

    /// <summary>
    /// A client certificate from a PFX file: with its private key (RSA or ECDSA), not expired. Stored without a password
    /// (the store encrypts it).
    /// </summary>
    internal static ((byte[] Pkcs12, string Thumbprint, DateTime NotAfterUtc)? Certificate, string? Problem) ClientCertificate(
        byte[] pfx, string? password, DateTimeOffset now)
    {
        if (pfx.Length > 64 * 1024)
        {
            return (null, Text.N("Choose a PFX file of at most 64 KB."));
        }

        try
        {
            using var certificate = X509CertificateLoader.LoadPkcs12(pfx, string.IsNullOrEmpty(password) ? null : password,
                X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
            if (!certificate.HasPrivateKey)
            {
                return (null, Text.N("The file has no private key: export the client certificate with its private key."));
            }

            if (certificate.NotAfter.ToUniversalTime() <= now.UtcDateTime)
            {
                return (null, Text.N("The certificate has expired."));
            }

            return ((certificate.Export(X509ContentType.Pkcs12), certificate.Thumbprint, certificate.NotAfter.ToUniversalTime()), null);
        }
        catch (CryptographicException)
        {
            return (null, Text.N("The PFX file could not be read: check the file and its password."));
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1), _time);
        var tick = 0;
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    WatchAvailability();
                    if (++tick % 2 == 0)
                    {
                        await ReadAuditAsync(stoppingToken).ConfigureAwait(false);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    LogTickFailed(_logger, ex);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Shutting down.
        }
    }

    /// <summary>
    /// Reports the WAF becoming unavailable (fail-closed) or available again, once per change: from the engine holder's
    /// event, and checked every second (for a WAF that is unavailable from the start).
    /// </summary>
    internal void WatchAvailability(bool? changedTo = null)
    {
        lock (_availabilityLock)
        {
            ReportAvailability(changedTo ?? _engines.Current is not null);
        }
    }

    private void ReportAvailability(bool available)
    {
        if (_available is null)
        {
            // The first loading: report only an unavailable WAF that stays so for a while.
            if (available)
            {
                _available = true;
                return;
            }

            if (_time.GetUtcNow() - _started < StartGrace)
            {
                return;
            }
        }
        else if (_available == available)
        {
            return;
        }

        _available = available;
        Publish(available
            ? new SecurityEvent(_time.GetUtcNow(), SecurityEvent.WafAvailable, SecurityEvent.GatewayCategory, null, null, "The WAF is available again; public traffic is judged and forwarded.")
            : new SecurityEvent(_time.GetUtcNow(), SecurityEvent.WafUnavailable, SecurityEvent.GatewayCategory, null, null,
                $"The WAF is unavailable: every public request is refused (fail-closed). {_engines.UnavailableReason}".Trim()));
    }

    /// <summary>
    /// Sends the new entries of the audit log, except the copies of a high-availability primary's. The cursor is set when
    /// the first destination becomes active (in <see cref="ApplyAsync"/>), so nothing older is sent.
    /// </summary>
    internal async Task ReadAuditAsync(CancellationToken cancellationToken)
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
                    if (!entry.Source.EndsWith(HighAvailabilityService.CopiedSourceSuffix, StringComparison.Ordinal))
                    {
                        Publish(new SecurityEvent(new DateTimeOffset(DateTime.SpecifyKind(entry.TimestampUtc, DateTimeKind.Utc)), entry.Action,
                            entry.Category.ToString(), entry.UserName.Length == 0 ? null : entry.UserName, entry.ClientIp, entry.Summary));
                    }

                    cursor = entry.Id;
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

    private async Task ApplyAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var destinations = await _store.ListAsync(cancellationToken).ConfigureAwait(false);
            var senders = new List<SyslogSender>();
            foreach (var destination in destinations.Where(d => d.Enabled))
            {
                byte[]? pfx = null;
                try
                {
                    pfx = _store.ClientCertificate(destination);
                }
                catch (CryptographicException ex)
                {
                    LogCertificateUnreadable(_logger, destination.Name, ex);
                }

                senders.Add(new SyslogSender(destination, pfx, _capacity, GatewayName, () => Interlocked.Read(ref _version), _time, _senderLogger));
            }

            // The audit log is sent from now on: from the newest entry when the first destination becomes active.
            if (senders.Count == 0)
            {
                _auditCursor = null;
            }
            else if (_auditCursor is null)
            {
                _auditCursor = await _audit.LastIdAsync(cancellationToken).ConfigureAwait(false);
            }

            var old = Interlocked.Exchange(ref _senders, [.. senders]);
            foreach (var sender in old)
            {
                await sender.DisposeAsync().ConfigureAwait(false);
                Interlocked.Add(ref _retiredDropped, sender.Dropped);
                Interlocked.Add(ref _retiredSent, sender.Sent);
            }

            LogApplied(_logger, senders.Count);
        }
        finally
        {
            _gate.Release();
        }
    }

    [LoggerMessage(EventId = 482, Level = LogLevel.Information, Message = "Event export: {Count} destination(s) active.")]
    private static partial void LogApplied(ILogger logger, int count);

    [LoggerMessage(EventId = 483, Level = LogLevel.Error, Message = "Event export: the settings could not be applied.")]
    private static partial void LogApplyFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 484, Level = LogLevel.Warning, Message = "Event export: reading the audit log or the WAF state failed; trying again.")]
    private static partial void LogTickFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 485, Level = LogLevel.Warning, Message = "Event export to {Destination}: the client certificate could not be decrypted (other Data Protection keys); connecting without it.")]
    private static partial void LogCertificateUnreadable(ILogger logger, string destination, Exception exception);
}
