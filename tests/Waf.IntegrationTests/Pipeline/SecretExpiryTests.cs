using System.Net;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Step 80.2: the expiry date of an identity provider's client secret, on the dashboard and by e-mail.</summary>
public sealed class SecretExpiryTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly Gateway _gateway = new();

    public ValueTask InitializeAsync() => _gateway.InitializeAsync();

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class CapturingMailSender : IMailSender
    {
        public List<MailMessage> Sent { get; } = [];

        public bool IsConfigured => true;

        public Task SendAsync(MailMessage message, CancellationToken cancellationToken)
        {
            lock (Sent)
            {
                Sent.Add(message);
            }

            return Task.CompletedTask;
        }
    }

    private sealed class Gateway : AdminGateway
    {
        public CapturingMailSender Mail { get; } = new();

        protected override IEnumerable<string> ExtraArgs => new RouteArgs().Add("intranet", [("http", A.Port)], hosts: ["intranet.example.com"]).ToArray();

        protected override void ConfigureServices(IServiceCollection services)
        {
            base.ConfigureServices(services);
            services.AddSingleton<IMailSender>(Mail);
        }

        public IdentityProviderSecretStore Secrets => App.Services.GetRequiredService<IdentityProviderSecretStore>();

        /// <summary>The test admin's e-mail address, set in the database (through the account API it would renew the security stamp and end the session).</summary>
        public async Task SetAdminEmailAsync()
        {
            await using var scope = App.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AdminIdentityDbContext>();
            var admin = db.Users.Single(u => u.UserName == "admin");
            admin.Email = "admin@example.com";
            admin.NormalizedEmail = "ADMIN@EXAMPLE.COM";
            await db.SaveChangesAsync(Ct);
        }

        public Task WarnAsync() => App.Services.GetRequiredService<IdentityProviderService>().WarnOfExpiringSecretsAsync(Ct);
    }

    private async Task SaveProviderAsync(string expires)
    {
        var saved = await _gateway.PostAsync("/identity-providers", "provider", new()
        {
            ["name"] = "entra", ["issuer"] = "https://login.example.test/tenant-1/v2.0", ["discovery"] = string.Empty, ["description"] = string.Empty,
            ["original"] = string.Empty, ["clientId"] = "gateway-app", ["clientSecret"] = "a client secret of the gateway", ["secretExpires"] = expires,
            ["intent"] = "save",
        });
        Assert.DoesNotContain("The change was not applied.", saved, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_secret_near_its_expiry_is_on_the_dashboard_and_mailed_to_the_administrators_once()
    {
        await _gateway.SetAdminEmailAsync();

        var expires = DateTime.UtcNow.Date.AddDays(10).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        await SaveProviderAsync(expires);
        Assert.Equal(DateTime.UtcNow.Date.AddDays(10), (await _gateway.Secrets.InfoAsync(Ct))["entra"].ExpiresAtUtc);

        var dashboard = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/"));
        Assert.Contains("1 client secret of an identity provider needs renewing.", dashboard, StringComparison.Ordinal);
        Assert.Contains($"entra: expires in 10 days ({expires}).", dashboard, StringComparison.Ordinal);
        var page = WebUtility.HtmlDecode(await _gateway.GetPageAsync("/identity-providers?edit=entra"));
        Assert.Contains($"secret expires on {expires}", page, StringComparison.Ordinal);
        Assert.Contains($"value=\"{expires}\"", page, StringComparison.Ordinal);

        await _gateway.WarnAsync();
        await _gateway.WarnAsync(); // the same warning is not sent twice
        var mail = Assert.Single(_gateway.Mail.Sent);
        Assert.Equal("admin@example.com", mail.To);
        Assert.Contains($"The client secret of identity provider 'entra' expires in 10 days, on {expires}", mail.Subject, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_secret_without_an_expiry_date_gives_no_notice_and_no_mail()
    {
        await _gateway.SetAdminEmailAsync();

        await SaveProviderAsync(string.Empty);

        Assert.Null((await _gateway.Secrets.InfoAsync(Ct))["entra"].ExpiresAtUtc);
        Assert.DoesNotContain("needs renewing", await _gateway.GetPageAsync("/"), StringComparison.Ordinal);
        await _gateway.WarnAsync();
        Assert.Empty(_gateway.Mail.Sent);
    }
}
