using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>
/// A syslog server or SIEM that receives the gateway's events (step 76), a row in <c>config.db</c>. The client
/// certificate (PKCS#12 with its key) is encrypted; the trusted CA is public and stored as PEM.
/// </summary>
public sealed class EventExportDestination
{
    public const int MaxDestinations = 5;
    public const int MaxNameLength = 100;
    public const int MaxHostLength = 253;
    public const int MaxTrustedCaLength = 16 * 1024;

    public int Id { get; set; }

    /// <summary>A name for the page and the audit log, e.g. "Graylog".</summary>
    public string Name { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    /// <summary>Host name or address of the server.</summary>
    public string Host { get; set; } = string.Empty;

    public int Port { get; set; } = 514;

    /// <summary><c>udp</c>, <c>tcp</c> or <c>tls</c>.</summary>
    public string Transport { get; set; } = "udp";

    /// <summary>TCP and TLS: <c>octet</c> (octet counting, RFC 6587 / 5425) or <c>newline</c> (one message per line).</summary>
    public string Framing { get; set; } = "octet";

    /// <summary><c>json</c> or <c>cef</c>.</summary>
    public string Format { get; set; } = "json";

    /// <summary><c>security</c>, <c>blocked</c> or <c>all</c> (see <c>ExportFilter</c>).</summary>
    public string Filter { get; set; } = "blocked";

    /// <summary>TLS: the CA certificate (PEM) that signed the server's certificate; empty: the system's trusted CAs.</summary>
    public string TrustedCaPem { get; set; } = string.Empty;

    /// <summary>TLS: the client certificate with its key (PKCS#12, no password), encrypted; empty: none.</summary>
    public byte[] ProtectedClientCertificate { get; set; } = [];

    /// <summary>The client certificate's SHA-1 thumbprint, for the page; empty without one.</summary>
    public string ClientCertificateThumbprint { get; set; } = string.Empty;

    /// <summary>Until when the client certificate is valid.</summary>
    public DateTime? ClientCertificateNotAfterUtc { get; set; }

    public DateTime UpdatedAtUtc { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;
}

/// <summary>Reads and writes the <see cref="EventExportDestination"/> rows.</summary>
public sealed class EventExportStore(IDbContextFactory<ConfigDbContext> contexts, IApiKeyProtector protector, TimeProvider time)
{
    public static EventExportStore Create(StoragePaths paths, IApiKeyProtector protector, TimeProvider time)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new EventExportStore(new PooledDbContextFactory<ConfigDbContext>(options), protector, time);
    }

    /// <summary>Every destination, by id; their client certificates still encrypted.</summary>
    public async Task<IReadOnlyList<EventExportDestination>> ListAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.EventExportDestinations.AsNoTracking().OrderBy(d => d.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The decrypted client certificate (PKCS#12) of <paramref name="destination"/>; null without one.</summary>
    public byte[]? ClientCertificate(EventExportDestination destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        return destination.ProtectedClientCertificate.Length == 0 ? null : protector.Unprotect(destination.ProtectedClientCertificate);
    }

    /// <summary>
    /// Adds (<paramref name="values"/> with id 0) or changes a destination. <paramref name="clientCertificate"/>: a new
    /// certificate (null keeps the stored one); <paramref name="removeClientCertificate"/> removes it. Returns its id.
    /// </summary>
    public async Task<int> SaveAsync(
        EventExportDestination values, (byte[] Pkcs12, string Thumbprint, DateTime NotAfterUtc)? clientCertificate, bool removeClientCertificate,
        string updatedBy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(values);
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var row = values.Id == 0 ? null : await db.EventExportDestinations.FirstOrDefaultAsync(d => d.Id == values.Id, cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            row = new EventExportDestination();
            db.EventExportDestinations.Add(row);
        }

        row.Name = values.Name;
        row.Enabled = values.Enabled;
        row.Host = values.Host;
        row.Port = values.Port;
        row.Transport = values.Transport;
        row.Framing = values.Framing;
        row.Format = values.Format;
        row.Filter = values.Filter;
        row.TrustedCaPem = values.TrustedCaPem;
        if (removeClientCertificate)
        {
            row.ProtectedClientCertificate = [];
            row.ClientCertificateThumbprint = string.Empty;
            row.ClientCertificateNotAfterUtc = null;
        }
        else if (clientCertificate is { } certificate)
        {
            row.ProtectedClientCertificate = protector.Protect(certificate.Pkcs12);
            row.ClientCertificateThumbprint = certificate.Thumbprint;
            row.ClientCertificateNotAfterUtc = certificate.NotAfterUtc;
        }

        row.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        row.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return row.Id;
    }

    /// <summary>Removes a destination; false when there is none with <paramref name="id"/>.</summary>
    public async Task<bool> DeleteAsync(int id, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        return await db.EventExportDestinations.Where(d => d.Id == id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false) > 0;
    }
}
