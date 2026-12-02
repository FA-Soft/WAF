using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;

namespace FASoft.Waf.Host.Hosting;

/// <summary>
/// Everything a standby needs to take over that is not configuration (step 74, part 2): certificates with their keys,
/// the ACME account, the users and teams of <c>identity.db</c> (password hashes, two-factor keys and recovery codes,
/// invitations, remote access), the e-mail, AI, location and monitoring settings, the event export destinations and the
/// alert webhooks, and the client secrets of the identity providers. Secrets travel unencrypted inside the
/// mutual-TLS channel only: the primary decrypts them with its Data Protection keys and the standby encrypts them with
/// its own.
/// </summary>
/// <remarks>
/// The entity classes themselves are sent; in a bundle their <c>Protected…</c> fields hold the plain secret.
/// </remarks>
internal sealed record HaSecretBundle(
    List<StoredCertificate> Certificates,
    List<AcmeAccount> AcmeAccounts,
    MailSettings? Mail,
    AiSettings? Ai,
    LocationSettings? Location,
    HaIdentity Identity,
    MonitoringSettings? Monitoring = null,
    List<EventExportDestination>? EventExport = null,
    List<WebhookDestination>? Webhooks = null,
    List<IdentityProviderSecret>? IdentityProviderSecrets = null);

/// <summary>The rows of <c>identity.db</c> that are copied (not the login history and not the route sign-in sessions).</summary>
internal sealed record HaIdentity(
    List<IdentityUser> Users,
    List<IdentityRole> Roles,
    List<IdentityUserRole<string>> UserRoles,
    List<IdentityUserClaim<string>> UserClaims,
    List<IdentityUserLogin<string>> UserLogins,
    List<IdentityUserToken<string>> UserTokens,
    List<IdentityRoleClaim<string>> RoleClaims,
    List<Team> Teams,
    List<TeamMember> TeamMembers,
    List<TeamRole> TeamRoles,
    List<UserInvite> UserInvites,
    List<AdminAccess> AdminAccess);

/// <summary>Builds a <see cref="HaSecretBundle"/> on the primary and applies it on the standby.</summary>
internal sealed class HaSecrets(
    StoragePaths paths, IServiceScopeFactory scopes, ICertificateProtector certificates, IApiKeyProtector keys, CertificateService serving)
{
    private readonly IDbContextFactory<ConfigDbContext> contexts = Factory(paths);

    /// <summary>A factory for <c>config.db</c> of <paramref name="paths"/> (the stores make their own the same way).</summary>
    internal static IDbContextFactory<ConfigDbContext> Factory(StoragePaths paths) =>
        new Microsoft.EntityFrameworkCore.Infrastructure.PooledDbContextFactory<ConfigDbContext>(
            new DbContextOptionsBuilder<ConfigDbContext>().UseSqlite(DataServiceCollectionExtensions.ConnectionString(paths)).Options);

    private static readonly JsonSerializerOptions Options = new();

    /// <summary>The bundle as JSON, and its SHA-256 (hex), so the standby only applies a changed one.</summary>
    public async Task<(string Json, string Hash)> BuildAsync(CancellationToken cancellationToken)
    {
        await using var config = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        var certificateRows = await config.StoredCertificates.AsNoTracking().OrderBy(c => c.Thumbprint).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var row in certificateRows)
        {
            row.ProtectedPfx = certificates.Unprotect(row.ProtectedPfx);
        }

        var accounts = await config.AcmeAccounts.AsNoTracking().OrderBy(a => a.DirectoryUrl).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var account in accounts)
        {
            account.ProtectedKey = certificates.Unprotect(account.ProtectedKey);
        }

        var mail = await config.MailSettings.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (mail is not null)
        {
            mail.ProtectedPassword = Open(keys, mail.ProtectedPassword);
            mail.ProtectedClientSecret = Open(keys, mail.ProtectedClientSecret);
            mail.ProtectedCertificate = Open(keys, mail.ProtectedCertificate);
        }

        var ai = await config.AiSettings.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (ai is not null)
        {
            ai.ProtectedApiKey = Open(keys, ai.ProtectedApiKey);
        }

        var location = await config.LocationSettings.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (location is not null)
        {
            location.ProtectedApiKey = Open(keys, location.ProtectedApiKey);
        }

        var monitoring = await config.MonitoringSettings.AsNoTracking().FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (monitoring is not null)
        {
            monitoring.ProtectedOtlpHeaders = Open(keys, monitoring.ProtectedOtlpHeaders);
        }

        var export = await config.EventExportDestinations.AsNoTracking().OrderBy(d => d.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var destination in export)
        {
            destination.ProtectedClientCertificate = Open(keys, destination.ProtectedClientCertificate);
        }

        var webhooks = await config.WebhookDestinations.AsNoTracking().OrderBy(w => w.Id).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var webhook in webhooks)
        {
            webhook.ProtectedUrl = Open(keys, webhook.ProtectedUrl);
            webhook.ProtectedSecret = Open(keys, webhook.ProtectedSecret);
        }

        var providerSecrets = await config.IdentityProviderSecrets.AsNoTracking().OrderBy(s => s.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        foreach (var secret in providerSecrets)
        {
            secret.ProtectedSecret = Open(keys, secret.ProtectedSecret);
        }

        await using var scope = scopes.CreateAsyncScope();
        var identity = scope.ServiceProvider.GetRequiredService<AdminIdentityDbContext>();
        var bundle = new HaSecretBundle(certificateRows, accounts, mail, ai, location, new HaIdentity(
            await identity.Users.AsNoTracking().OrderBy(u => u.Id).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.Roles.AsNoTracking().OrderBy(r => r.Id).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.UserRoles.AsNoTracking().OrderBy(r => r.UserId).ThenBy(r => r.RoleId).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.UserClaims.AsNoTracking().OrderBy(c => c.Id).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.UserLogins.AsNoTracking().OrderBy(l => l.LoginProvider).ThenBy(l => l.ProviderKey).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.UserTokens.AsNoTracking().OrderBy(t => t.UserId).ThenBy(t => t.LoginProvider).ThenBy(t => t.Name).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.RoleClaims.AsNoTracking().OrderBy(c => c.Id).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.Teams.AsNoTracking().OrderBy(t => t.Id).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.TeamMembers.AsNoTracking().OrderBy(m => m.TeamId).ThenBy(m => m.UserId).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.TeamRoles.AsNoTracking().OrderBy(r => r.TeamId).ThenBy(r => r.RoleId).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.UserInvites.AsNoTracking().OrderBy(i => i.UserId).ToListAsync(cancellationToken).ConfigureAwait(false),
            await identity.AdminAccessSettings.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false)), monitoring, export, webhooks, providerSecrets);

        var json = JsonSerializer.Serialize(bundle, Options);
        return (json, Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(json))));
    }

    /// <summary>Replaces this gateway's copies with the primary's, its secrets encrypted with this gateway's keys.</summary>
    /// <exception cref="JsonException">Not a bundle.</exception>
    public async Task ApplyAsync(string json, CancellationToken cancellationToken)
    {
        var bundle = JsonSerializer.Deserialize<HaSecretBundle>(json, Options) ?? throw new JsonException("Empty bundle.");

        await using (var config = await contexts.CreateDbContextAsync(cancellationToken).ConfigureAwait(false))
        {
            await using var transaction = await config.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            await config.StoredCertificates.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.AcmeAccounts.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.MailSettings.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.AiSettings.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.LocationSettings.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.MonitoringSettings.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.EventExportDestinations.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.WebhookDestinations.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await config.IdentityProviderSecrets.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);

            foreach (var row in bundle.Certificates)
            {
                row.ProtectedPfx = certificates.Protect(row.ProtectedPfx);
                config.StoredCertificates.Add(row);
            }

            foreach (var account in bundle.AcmeAccounts)
            {
                account.ProtectedKey = certificates.Protect(account.ProtectedKey);
                config.AcmeAccounts.Add(account);
            }

            if (bundle.Mail is { } mail)
            {
                mail.ProtectedPassword = Close(keys, mail.ProtectedPassword);
                mail.ProtectedClientSecret = Close(keys, mail.ProtectedClientSecret);
                mail.ProtectedCertificate = Close(keys, mail.ProtectedCertificate);
                config.MailSettings.Add(mail);
            }

            if (bundle.Ai is { } ai)
            {
                ai.ProtectedApiKey = Close(keys, ai.ProtectedApiKey);
                config.AiSettings.Add(ai);
            }

            if (bundle.Location is { } location)
            {
                location.ProtectedApiKey = Close(keys, location.ProtectedApiKey);
                config.LocationSettings.Add(location);
            }

            if (bundle.Monitoring is { } monitoring)
            {
                monitoring.ProtectedOtlpHeaders = Close(keys, monitoring.ProtectedOtlpHeaders);
                config.MonitoringSettings.Add(monitoring);
            }

            foreach (var destination in bundle.EventExport ?? [])
            {
                destination.ProtectedClientCertificate = Close(keys, destination.ProtectedClientCertificate);
                config.EventExportDestinations.Add(destination);
            }

            foreach (var webhook in bundle.Webhooks ?? [])
            {
                webhook.ProtectedUrl = Close(keys, webhook.ProtectedUrl);
                webhook.ProtectedSecret = Close(keys, webhook.ProtectedSecret);
                config.WebhookDestinations.Add(webhook);
            }

            foreach (var secret in bundle.IdentityProviderSecrets ?? [])
            {
                secret.ProtectedSecret = Close(keys, secret.ProtectedSecret);
                config.IdentityProviderSecrets.Add(secret);
            }

            await config.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        }

        await using (var scope = scopes.CreateAsyncScope())
        {
            var identity = scope.ServiceProvider.GetRequiredService<AdminIdentityDbContext>();
            var copy = bundle.Identity;
            await using var transaction = await identity.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

            // Children first; the login history and the route sign-in sessions stay as they are.
            await identity.TeamMembers.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.TeamRoles.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.UserInvites.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.UserRoles.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.UserClaims.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.UserLogins.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.UserTokens.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.RoleClaims.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.Teams.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.Users.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.Roles.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await identity.AdminAccessSettings.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);

            identity.Users.AddRange(copy.Users);
            identity.Roles.AddRange(copy.Roles);
            identity.Teams.AddRange(copy.Teams);
            identity.AdminAccessSettings.AddRange(copy.AdminAccess);
            await identity.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

            identity.UserRoles.AddRange(copy.UserRoles);
            identity.UserClaims.AddRange(copy.UserClaims);
            identity.UserLogins.AddRange(copy.UserLogins);
            identity.UserTokens.AddRange(copy.UserTokens);
            identity.RoleClaims.AddRange(copy.RoleClaims);
            identity.TeamMembers.AddRange(copy.TeamMembers);
            identity.TeamRoles.AddRange(copy.TeamRoles);
            identity.UserInvites.AddRange(copy.UserInvites);
            await identity.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
        }

        // The certificates are served from memory: take the new ones in now; the monitoring and export settings too.
        await serving.ReloadAsync(cancellationToken).ConfigureAwait(false);
        await using var services = scopes.CreateAsyncScope();
        if (services.ServiceProvider.GetService<MonitoringService>() is { } monitoringService)
        {
            await monitoringService.ReloadAsync(cancellationToken).ConfigureAwait(false);
        }

        if (services.ServiceProvider.GetService<EventExportService>() is { } exportService)
        {
            await exportService.ReloadAsync(cancellationToken).ConfigureAwait(false);
        }

        if (services.ServiceProvider.GetService<AlertService>() is { } alertService)
        {
            await alertService.ReloadAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static byte[] Open(IApiKeyProtector protector, byte[] value) => value.Length == 0 ? value : protector.Unprotect(value);

    private static byte[] Close(IApiKeyProtector protector, byte[] value) => value.Length == 0 ? value : protector.Protect(value);
}
