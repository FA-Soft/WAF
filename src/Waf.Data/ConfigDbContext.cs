using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace FASoft.Waf.Data;

/// <summary>
/// A stored version of the complete gateway configuration. Versions are never changed after they are
/// written; every change adds a new version.
/// </summary>
public sealed class ConfigurationVersion
{
    /// <summary>Version number, increasing.</summary>
    public long Id { get; set; }

    /// <summary>When the version was stored (UTC).</summary>
    public DateTime CreatedAtUtc { get; set; }

    /// <summary>Who stored it, e.g. a user name or "appsettings import".</summary>
    public string Author { get; set; } = string.Empty;

    /// <summary>Optional description of the change.</summary>
    public string? Comment { get; set; }

    /// <summary>Configuration schema version of <see cref="Json"/>.</summary>
    public int SchemaVersion { get; set; }

    /// <summary>The complete configuration as canonical JSON (see <c>GatewayConfigurationJson</c>).</summary>
    public string Json { get; set; } = string.Empty;

    /// <summary>SHA-256 of <see cref="Json"/> (hex), to detect unchanged configurations cheaply.</summary>
    public string Sha256 { get; set; } = string.Empty;
}

/// <summary>EF Core context for <c>config.db</c>.</summary>
public sealed class ConfigDbContext(DbContextOptions<ConfigDbContext> options) : DbContext(options)
{
    public DbSet<ConfigurationVersion> ConfigurationVersions => Set<ConfigurationVersion>();

    public DbSet<ConfigurationState> ConfigurationState => Set<ConfigurationState>();

    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();

    public DbSet<StoredCertificate> StoredCertificates => Set<StoredCertificate>();

    public DbSet<AcmeAccount> AcmeAccounts => Set<AcmeAccount>();

    public DbSet<AiSettings> AiSettings => Set<AiSettings>();

    public DbSet<AiProposal> AiProposals => Set<AiProposal>();

    public DbSet<LocationSettings> LocationSettings => Set<LocationSettings>();

    /// <summary>The monitoring settings: metrics port and OpenTelemetry export (step 75).</summary>
    public DbSet<MonitoringSettings> MonitoringSettings => Set<MonitoringSettings>();

    /// <summary>The syslog servers and SIEMs that receive the gateway's events (step 76).</summary>
    public DbSet<EventExportDestination> EventExportDestinations => Set<EventExportDestination>();

    /// <summary>The webhooks that receive alerts (step 76.2).</summary>
    public DbSet<WebhookDestination> WebhookDestinations => Set<WebhookDestination>();

    /// <summary>The discovery documents and signing keys of the identity providers, as last read (step 80).</summary>
    public DbSet<IdentityProviderKeyCache> IdentityProviderKeys => Set<IdentityProviderKeyCache>();

    /// <summary>The client secrets of the identity providers, encrypted (step 80.2).</summary>
    public DbSet<IdentityProviderSecret> IdentityProviderSecrets => Set<IdentityProviderSecret>();

    /// <summary>The e-mail settings (one row).</summary>
    public DbSet<MailSettings> MailSettings => Set<MailSettings>();

    /// <summary>Installed signature packs (step 69).</summary>
    public DbSet<InstalledSignaturePack> SignaturePacks => Set<InstalledSignaturePack>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);

        modelBuilder.Entity<ConfigurationVersion>(entity =>
        {
            entity.ToTable("ConfigurationVersions");
            entity.HasKey(v => v.Id);
            entity.Property(v => v.Id).ValueGeneratedOnAdd();
            entity.Property(v => v.CreatedAtUtc).IsRequired();
            entity.Property(v => v.Author).IsRequired().HasMaxLength(200);
            entity.Property(v => v.Comment).HasMaxLength(2000);
            entity.Property(v => v.Json).IsRequired();
            entity.Property(v => v.Sha256).IsRequired().HasMaxLength(64).IsFixedLength();
            entity.HasIndex(v => v.CreatedAtUtc);
        });

        modelBuilder.Entity<ConfigurationState>(entity =>
        {
            entity.ToTable("ConfigurationState");
            entity.HasKey(s => s.Id);
            entity.Property(s => s.Id).ValueGeneratedNever();
            entity.Property(s => s.AppSettingsFingerprint).HasMaxLength(64);
            entity.HasOne<ConfigurationVersion>()
                .WithMany()
                .HasForeignKey(s => s.LastKnownGoodVersionId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        // No foreign key to the version: versions are replaced by a backup restore, the audit log is not.
        modelBuilder.Entity<AuditEntry>(entity =>
        {
            entity.ToTable("AuditEntries");
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Id).ValueGeneratedOnAdd();
            entity.Property(e => e.TimestampUtc).IsRequired();
            entity.Property(e => e.Category).IsRequired().HasConversion<string>().HasMaxLength(32);
            entity.Property(e => e.Action).IsRequired().HasMaxLength(AuditEntry.MaxActionLength);
            entity.Property(e => e.UserName).IsRequired().HasMaxLength(AuditEntry.MaxUserNameLength);
            entity.Property(e => e.ClientIp).HasMaxLength(AuditEntry.MaxClientIpLength);
            entity.Property(e => e.Source).IsRequired().HasMaxLength(AuditEntry.MaxSourceLength);
            entity.Property(e => e.Summary).IsRequired().HasMaxLength(AuditEntry.MaxSummaryLength);
            entity.Property(e => e.Details).HasMaxLength(AuditEntry.MaxDetailsLength);
            entity.HasIndex(e => e.TimestampUtc);
            entity.HasIndex(e => e.ConfigurationVersionId);
        });

        modelBuilder.Entity<StoredCertificate>(entity =>
        {
            entity.ToTable("StoredCertificates");
            entity.HasKey(c => c.Thumbprint);
            entity.Property(c => c.Thumbprint).HasMaxLength(64).IsFixedLength();
            entity.Property(c => c.Subject).IsRequired().HasMaxLength(1000);
            entity.Property(c => c.Issuer).IsRequired().HasMaxLength(1000);
            entity.Property(c => c.DnsNames).IsRequired();
            entity.Property(c => c.ProtectedPfx).IsRequired();
            entity.Property(c => c.UploadedBy).IsRequired().HasMaxLength(256);
            entity.Property(c => c.AcmeHostName).HasMaxLength(253);
            entity.Property(c => c.AcmeDirectory).HasMaxLength(500);
            entity.HasIndex(c => c.AcmeHostName);
            entity.Ignore(c => c.DnsNameList);
            entity.Ignore(c => c.IsAcme);
        });

        modelBuilder.Entity<AiSettings>(entity =>
        {
            entity.ToTable("AiSettings");
            entity.HasKey(s => s.Id);
            entity.Property(s => s.Id).ValueGeneratedNever();
            entity.Property(s => s.Provider).IsRequired().HasMaxLength(50);
            entity.Property(s => s.ProtectedApiKey).IsRequired();
            entity.Property(s => s.KeyHint).IsRequired().HasMaxLength(8);
            entity.Property(s => s.UpdatedBy).IsRequired().HasMaxLength(256);
        });

        modelBuilder.Entity<InstalledSignaturePack>(entity =>
        {
            entity.ToTable("SignaturePacks");
            entity.HasKey(p => p.Id);
            entity.Property(p => p.Id).ValueGeneratedOnAdd();
            entity.Property(p => p.Version).IsRequired().HasMaxLength(InstalledSignaturePack.MaxVersionLength);
            entity.Property(p => p.InstalledBy).IsRequired().HasMaxLength(AuditEntry.MaxUserNameLength);
            entity.Property(p => p.Source).IsRequired().HasMaxLength(16);
            entity.Property(p => p.File).IsRequired();
            entity.Property(p => p.FirstInstalled).IsRequired();
            entity.Ignore(p => p.InstalledAt);
            entity.HasIndex(p => p.IsActive);
        });

        modelBuilder.Entity<MailSettings>(entity =>
        {
            entity.ToTable("MailSettings");
            entity.HasKey(m => m.Id);
            entity.Property(m => m.Id).ValueGeneratedNever();
            entity.Property(m => m.Host).IsRequired().HasMaxLength(FASoft.Waf.Data.MailSettings.MaxHostLength);
            entity.Property(m => m.Security).IsRequired().HasConversion<string>().HasMaxLength(16);
            entity.Property(m => m.UserName).IsRequired().HasMaxLength(FASoft.Waf.Data.MailSettings.MaxUserNameLength);
            entity.Property(m => m.ProtectedPassword).IsRequired();
            entity.Property(m => m.FromAddress).IsRequired().HasMaxLength(FASoft.Waf.Data.MailSettings.MaxAddressLength);
            entity.Property(m => m.FromName).IsRequired().HasMaxLength(FASoft.Waf.Data.MailSettings.MaxNameLength);
            entity.Property(m => m.BaseAddress).IsRequired().HasMaxLength(FASoft.Waf.Data.MailSettings.MaxBaseAddressLength);
            entity.Property(m => m.Provider).IsRequired().HasConversion<string>().HasMaxLength(16).HasDefaultValue(MailProvider.Smtp);
            entity.Property(m => m.TenantId).IsRequired().HasMaxLength(FASoft.Waf.Data.MailSettings.MaxIdLength).HasDefaultValue(string.Empty);
            entity.Property(m => m.ClientId).IsRequired().HasMaxLength(FASoft.Waf.Data.MailSettings.MaxIdLength).HasDefaultValue(string.Empty);
            entity.Property(m => m.ProtectedClientSecret).IsRequired().HasDefaultValue(Array.Empty<byte>());
            entity.Property(m => m.ProtectedCertificate).IsRequired().HasDefaultValue(Array.Empty<byte>());
            entity.Property(m => m.CertificateThumbprint).IsRequired().HasMaxLength(64).HasDefaultValue(string.Empty);
            entity.Property(m => m.UpdatedBy).IsRequired().HasMaxLength(256);
        });

        modelBuilder.Entity<LocationSettings>(entity =>
        {
            entity.ToTable("LocationSettings");
            entity.HasKey(s => s.Id);
            entity.Property(s => s.Id).ValueGeneratedNever();
            entity.Property(s => s.ProtectedApiKey).IsRequired();
            entity.Property(s => s.KeyHint).IsRequired().HasMaxLength(8);
            entity.Property(s => s.UpdatedBy).IsRequired().HasMaxLength(256);
        });

        modelBuilder.Entity<MonitoringSettings>(entity =>
        {
            entity.ToTable("MonitoringSettings");
            entity.HasKey(s => s.Id);
            entity.Property(s => s.Id).ValueGeneratedNever();
            entity.Property(s => s.AllowedNetworks).IsRequired();
            entity.Property(s => s.TokenHash).IsRequired().HasMaxLength(64);
            entity.Property(s => s.OtlpEndpoint).IsRequired().HasMaxLength(FASoft.Waf.Data.MonitoringSettings.MaxEndpointLength);
            entity.Property(s => s.OtlpProtocol).IsRequired().HasMaxLength(8);
            entity.Property(s => s.ProtectedOtlpHeaders).IsRequired();
            entity.Property(s => s.GrafanaUrl).IsRequired().HasMaxLength(FASoft.Waf.Data.MonitoringSettings.MaxEndpointLength).HasDefaultValue(string.Empty);
            entity.Property(s => s.UpdatedBy).IsRequired().HasMaxLength(256);
        });

        modelBuilder.Entity<EventExportDestination>(entity =>
        {
            entity.ToTable("EventExportDestinations");
            entity.HasKey(d => d.Id);
            entity.Property(d => d.Id).ValueGeneratedOnAdd();
            entity.Property(d => d.Name).IsRequired().HasMaxLength(EventExportDestination.MaxNameLength);
            entity.Property(d => d.Host).IsRequired().HasMaxLength(EventExportDestination.MaxHostLength);
            entity.Property(d => d.Transport).IsRequired().HasMaxLength(8);
            entity.Property(d => d.Framing).IsRequired().HasMaxLength(8);
            entity.Property(d => d.Format).IsRequired().HasMaxLength(8);
            entity.Property(d => d.Filter).IsRequired().HasMaxLength(16);
            entity.Property(d => d.TrustedCaPem).IsRequired().HasMaxLength(EventExportDestination.MaxTrustedCaLength);
            entity.Property(d => d.ProtectedClientCertificate).IsRequired();
            entity.Property(d => d.ClientCertificateThumbprint).IsRequired().HasMaxLength(64);
            entity.Property(d => d.UpdatedBy).IsRequired().HasMaxLength(256);
        });

        modelBuilder.Entity<IdentityProviderKeyCache>(entity =>
        {
            entity.ToTable("IdentityProviderKeys");
            entity.HasKey(k => k.Name);
            entity.Property(k => k.Name).HasMaxLength(64).UseCollation("NOCASE");
            entity.Property(k => k.DiscoveryAddress).IsRequired().HasMaxLength(500);
            entity.Property(k => k.LastError).HasMaxLength(IdentityProviderKeyStore.MaxErrorLength);
        });

        modelBuilder.Entity<IdentityProviderSecret>(entity =>
        {
            entity.ToTable("IdentityProviderSecrets");
            entity.HasKey(s => s.Name);
            entity.Property(s => s.Name).HasMaxLength(64).UseCollation("NOCASE");
            entity.Property(s => s.ProtectedSecret).IsRequired();
            entity.Property(s => s.Hint).IsRequired().HasMaxLength(8);
            entity.Property(s => s.UpdatedBy).IsRequired().HasMaxLength(256);
        });

        modelBuilder.Entity<WebhookDestination>(entity =>
        {
            entity.ToTable("WebhookDestinations");
            entity.HasKey(w => w.Id);
            entity.Property(w => w.Id).ValueGeneratedOnAdd();
            entity.Property(w => w.Name).IsRequired().HasMaxLength(WebhookDestination.MaxNameLength);
            entity.Property(w => w.ProtectedUrl).IsRequired();
            entity.Property(w => w.UrlHost).IsRequired().HasMaxLength(253);
            entity.Property(w => w.Format).IsRequired().HasMaxLength(8);
            entity.Property(w => w.Alerts).IsRequired().HasMaxLength(200);
            entity.Property(w => w.ProtectedSecret).IsRequired();
            entity.Property(w => w.UpdatedBy).IsRequired().HasMaxLength(256);
            entity.Ignore(w => w.AlertList);
        });

        modelBuilder.Entity<AiProposal>(entity =>
        {
            entity.ToTable("AiProposals");
            entity.HasKey(p => p.Id);
            entity.Property(p => p.Id).ValueGeneratedOnAdd();
            entity.Property(p => p.UserName).IsRequired().HasMaxLength(256);
            entity.Property(p => p.Prompt).IsRequired().HasMaxLength(4000);
            entity.Property(p => p.Summary).IsRequired().HasMaxLength(4000);
            entity.Property(p => p.Status).HasConversion<string>().HasMaxLength(20);
            entity.Property(p => p.DecidedBy).HasMaxLength(256);
            entity.Property(p => p.Model).IsRequired().HasMaxLength(100);
            entity.Ignore(p => p.ErrorList);
        });

        modelBuilder.Entity<AcmeAccount>(entity =>
        {
            entity.ToTable("AcmeAccounts");
            entity.HasKey(a => a.DirectoryUrl);
            entity.Property(a => a.DirectoryUrl).HasMaxLength(500);
            entity.Property(a => a.AccountUrl).IsRequired().HasMaxLength(500);
            entity.Property(a => a.Email).IsRequired().HasMaxLength(320);
            entity.Property(a => a.ProtectedKey).IsRequired();
        });
    }
}

/// <summary>
/// Single-row table (<see cref="SingletonId"/>) pointing to the last-known-good version: the version that
/// was most recently activated successfully. Only validated configurations are ever activated, so it is
/// also the active version.
/// </summary>
public sealed class ConfigurationState
{
    /// <summary>The id of the only row.</summary>
    public const int SingletonId = 1;

    public int Id { get; set; } = SingletonId;

    /// <summary>Version that was last activated successfully; null before the first activation.</summary>
    public long? LastKnownGoodVersionId { get; set; }

    /// <summary>When it was activated (UTC).</summary>
    public DateTime? ActivatedAtUtc { get; set; }

    /// <summary>
    /// Fingerprint of the appsettings Gateway section when it was last imported or dismissed. The database is
    /// the source of truth; a different fingerprint means appsettings was edited since and is not applied.
    /// </summary>
    public string? AppSettingsFingerprint { get; set; }

    /// <summary>
    /// Notices about a change of behaviour in an update, shown on the dashboard until an administrator dismisses them:
    /// their ids (<see cref="UpgradeNotices"/>), separated by commas. A migration adds an id to existing installations
    /// only, so a new installation never shows it.
    /// </summary>
    public string? PendingNotices { get; set; }
}

/// <summary>The notices of <see cref="ConfigurationState.PendingNotices"/>.</summary>
public static class UpgradeNotices
{
    /// <summary>Attack detection inspects every request header and every cookie for every category (step 61).</summary>
    public const string AllHeadersInspected = "all-headers-inspected";

    /// <summary>
    /// Request bodies are not inspected (body inspection was off by default before step 63): shown while the running
    /// configuration keeps it off, with a link to the preset that switches it on.
    /// </summary>
    public const string BodyInspectionOff = "body-inspection-off";

    /// <summary>
    /// The attack checks of steps 64, 65 and 84 (JNDI, template injection, NoSQL, header injection, XXE, deserialization,
    /// SSRF, remote file inclusion, LDAP, mail and server-side include injection) only log on
    /// an installation from before: shown while one of them is in "log only" mode, with a link to switch them to blocking.
    /// </summary>
    public const string NewChecksLogOnly = "new-checks-log-only";
}

/// <summary>Used by <c>dotnet ef</c> to create migrations; not used at runtime.</summary>
internal sealed class ConfigDbContextDesignTimeFactory : IDesignTimeDbContextFactory<ConfigDbContext>
{
    public ConfigDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<ConfigDbContext>().UseSqlite("Data Source=design-time.db").Options);
}
