using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace FASoft.Waf.Data;

/// <summary>
/// The monitoring settings (step 75), one row in <c>config.db</c>: the Prometheus endpoint on its own port and the
/// OpenTelemetry (OTLP) export. The scrape token is stored as a SHA-256 hash only (it is shown once when made); the OTLP
/// headers (they often hold an API key) are encrypted.
/// </summary>
public sealed class MonitoringSettings
{
    public const int SingletonId = 1;
    public const int MaxEndpointLength = 300;

    public int Id { get; set; } = SingletonId;

    /// <summary>The port of the metrics endpoint for other machines; 0: only on the admin listener (127.0.0.1).</summary>
    public int Port { get; set; }

    /// <summary>Addresses and ranges that may use that port, one per line; empty: any.</summary>
    public string AllowedNetworks { get; set; } = string.Empty;

    /// <summary>SHA-256 (hex) of the bearer token the port needs; empty: no token made yet (the port refuses everyone).</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>Also label attack blocks with the signature id (more series).</summary>
    public bool SignatureIds { get; set; }

    /// <summary>The OTLP endpoint, e.g. <c>https://otlp.example.com:4318</c>; empty: no export.</summary>
    public string OtlpEndpoint { get; set; } = string.Empty;

    /// <summary><c>grpc</c> or <c>http</c> (http/protobuf).</summary>
    public string OtlpProtocol { get; set; } = "http";

    /// <summary>The OTLP headers (<c>name=value</c>, comma-separated), encrypted.</summary>
    public byte[] ProtectedOtlpHeaders { get; set; } = [];

    /// <summary>How often metrics are exported, in seconds.</summary>
    public int OtlpIntervalSeconds { get; set; } = 60;

    /// <summary>The address of the Grafana with the gateway's dashboards (step 83), e.g. <c>https://grafana.example.com</c>; empty: none.</summary>
    public string GrafanaUrl { get; set; } = string.Empty;

    public DateTime UpdatedAtUtc { get; set; }

    public string UpdatedBy { get; set; } = string.Empty;

    /// <summary>The addresses and ranges of <see cref="AllowedNetworks"/>.</summary>
    public IReadOnlyList<string> AllowedNetworkList =>
        AllowedNetworks.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

/// <summary>What the monitoring settings say, with the OTLP headers decrypted (for the exporter, never shown again).</summary>
/// <param name="Settings">The row (its <see cref="MonitoringSettings.ProtectedOtlpHeaders"/> still encrypted).</param>
/// <param name="OtlpHeaders">The decrypted headers; empty without any.</param>
public sealed record MonitoringConfiguration(MonitoringSettings Settings, string OtlpHeaders);

/// <summary>Reads and writes <see cref="MonitoringSettings"/>.</summary>
public sealed class MonitoringSettingsStore(IDbContextFactory<ConfigDbContext> contexts, IApiKeyProtector protector, TimeProvider time)
{
    public static MonitoringSettingsStore Create(StoragePaths paths, IApiKeyProtector protector, TimeProvider time)
    {
        var options = new DbContextOptionsBuilder<ConfigDbContext>()
            .UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths))
            .Options;
        return new MonitoringSettingsStore(new PooledDbContextFactory<ConfigDbContext>(options), protector, time);
    }

    /// <summary>The settings (the defaults when none were saved).</summary>
    public async Task<MonitoringConfiguration> GetAsync(CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var settings = await db.MonitoringSettings.AsNoTracking().FirstOrDefaultAsync(s => s.Id == MonitoringSettings.SingletonId, cancellationToken).ConfigureAwait(false)
            ?? new MonitoringSettings();
        var headers = settings.ProtectedOtlpHeaders.Length == 0 ? string.Empty : Encoding.UTF8.GetString(protector.Unprotect(settings.ProtectedOtlpHeaders));
        return new MonitoringConfiguration(settings, headers);
    }

    /// <summary>
    /// Saves the settings; <paramref name="otlpHeaders"/>: new headers (null keeps the stored ones, empty removes them).
    /// </summary>
    public async Task SaveAsync(
        int port, string allowedNetworks, bool signatureIds, string otlpEndpoint, string otlpProtocol, string? otlpHeaders, int otlpIntervalSeconds,
        string grafanaUrl, string updatedBy, CancellationToken cancellationToken)
    {
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var settings = await RowAsync(db, cancellationToken).ConfigureAwait(false);
        settings.Port = port;
        settings.AllowedNetworks = allowedNetworks;
        settings.SignatureIds = signatureIds;
        settings.OtlpEndpoint = otlpEndpoint;
        settings.OtlpProtocol = otlpProtocol;
        settings.OtlpIntervalSeconds = otlpIntervalSeconds;
        settings.GrafanaUrl = grafanaUrl;
        if (otlpHeaders is not null)
        {
            settings.ProtectedOtlpHeaders = otlpHeaders.Length == 0 ? [] : protector.Protect(Encoding.UTF8.GetBytes(otlpHeaders));
        }

        settings.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        settings.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Makes a new bearer token for the metrics port and keeps only its hash; returns the token (shown once).</summary>
    public async Task<string> NewTokenAsync(string updatedBy, CancellationToken cancellationToken)
    {
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        await using var db = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var settings = await RowAsync(db, cancellationToken).ConfigureAwait(false);
        settings.TokenHash = HashToken(token);
        settings.UpdatedAtUtc = time.GetUtcNow().UtcDateTime;
        settings.UpdatedBy = updatedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return token;
    }

    /// <summary>SHA-256 (hex) of a token.</summary>
    public static string HashToken(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token ?? string.Empty)));

    private static async Task<MonitoringSettings> RowAsync(ConfigDbContext db, CancellationToken cancellationToken)
    {
        var settings = await db.MonitoringSettings.FirstOrDefaultAsync(s => s.Id == MonitoringSettings.SingletonId, cancellationToken).ConfigureAwait(false);
        if (settings is null)
        {
            settings = new MonitoringSettings();
            db.MonitoringSettings.Add(settings);
        }

        return settings;
    }
}
