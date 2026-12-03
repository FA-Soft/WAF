using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;
using FASoft.Waf.IntegrationTests.Proxy;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>The E-mail settings: the page, the encrypted password, the test e-mail and the invitations through a real (fake) mail server.</summary>
public sealed class EmailSettingsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string SmtpPassword = "app-password-1234";

    private sealed class Gateway : AdminGateway
    {
        public FakeSmtpServer Smtp { get; } = FakeSmtpServer.Start();

        protected override async ValueTask AfterStopAsync()
        {
            await base.AfterStopAsync();
            await Smtp.DisposeAsync();
        }

        /// <summary>Saves the settings for the fake server (a local relay without encryption).</summary>
        public Task<string> SetUpAsync(string? baseAddress = null, string password = SmtpPassword) => PostAsync("/email", "mail-settings", new()
        {
            ["Model.Host"] = "127.0.0.1",
            ["Model.Port"] = Smtp.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Model.Security"] = "None",
            ["Model.UserName"] = "gateway",
            ["Model.Password"] = password,
            ["Model.FromAddress"] = "waf@example.com",
            ["Model.FromName"] = "WAF Gateway",
            ["Model.BaseAddress"] = baseAddress ?? string.Empty,
        });
    }

    private static async Task<Gateway> StartAsync()
    {
        var gateway = new Gateway();
        gateway.Smtp.Account = ("gateway", SmtpPassword);
        await gateway.InitializeAsync();
        return gateway;
    }

    [Fact]
    public async Task Until_e_mail_is_set_up_nothing_is_sent_and_users_cannot_be_invited()
    {
        await using var gateway = await StartAsync();
        var page = await gateway.GetPageAsync("/email");
        Assert.Contains("Not set up", page, StringComparison.Ordinal);
        Assert.DoesNotContain("mail-test", page, StringComparison.Ordinal); // no test button yet
        Assert.Contains("E-mail is not set up yet", await gateway.GetPageAsync("/users"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_settings_are_saved_with_the_password_encrypted_and_never_shown_and_the_test_e_mail_arrives()
    {
        await using var gateway = await StartAsync();
        var saved = await gateway.SetUpAsync();
        Assert.Contains("E-mail settings saved.", saved, StringComparison.Ordinal);
        Assert.Contains("Set up", saved, StringComparison.Ordinal);
        Assert.Contains("A password is set.", saved, StringComparison.Ordinal);
        Assert.DoesNotContain(SmtpPassword, saved, StringComparison.Ordinal);

        // Stored encrypted: the password's bytes are not in config.db.
        SqliteConnection.ClearAllPools();
        // Read while sharing write access: File.ReadAllBytes would deny it on Windows, and a connection the gateway opens in
        // that moment then falls back to read-only ("attempt to write a readonly database" at the next save).
        byte[] database;
        await using (var file = new FileStream(Path.Combine(gateway.DataDirectory, "config.db"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var copy = new MemoryStream())
        {
            await file.CopyToAsync(copy, Ct);
            database = copy.ToArray();
        }
        Assert.Equal(-1, database.AsSpan().IndexOf(Encoding.UTF8.GetBytes(SmtpPassword)));

        // Saving again with the password field empty keeps it.
        await gateway.PostAsync("/email", "mail-settings", new()
        {
            ["Model.Host"] = "127.0.0.1", ["Model.Port"] = gateway.Smtp.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Model.Security"] = "None", ["Model.UserName"] = "gateway", ["Model.Password"] = string.Empty,
            ["Model.FromAddress"] = "waf@example.com", ["Model.FromName"] = "WAF Gateway",
        });

        var test = await gateway.PostAsync("/email", "mail-test", new() { ["Test.To"] = "admin@example.com" });
        Assert.Contains("The test e-mail was sent to admin@example.com.", test, StringComparison.Ordinal);
        var mail = Assert.Single(gateway.Smtp.Received);
        Assert.Equal("waf@example.com", mail.From);
        Assert.Equal(["admin@example.com"], mail.To);
        Assert.Equal(("gateway", SmtpPassword), (mail.User, mail.Password)); // signed in with the stored password
        Assert.Contains("Subject: Test e-mail from WAF Gateway", mail.Data, StringComparison.Ordinal);

        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter(), null, null, 50, Ct);
        var change = Assert.Single(audit.Items, e => e.Action == AuditActions.MailSettingsChanged && e.Summary.Contains("new password", StringComparison.Ordinal));
        Assert.DoesNotContain(SmtpPassword, change.Summary, StringComparison.Ordinal);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.MailSettingsChanged && e.Summary.Contains("password kept", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_refused_password_or_an_unreachable_server_is_said_in_plain_words()
    {
        await using var gateway = await StartAsync();
        await gateway.SetUpAsync(password: "the wrong one");
        var refused = await gateway.PostAsync("/email", "mail-test", new() { ["Test.To"] = "admin@example.com" });
        Assert.Contains("The mail server refused the user name or password.", refused, StringComparison.Ordinal);
        Assert.DoesNotContain("the wrong one", refused, StringComparison.Ordinal);
        Assert.Empty(gateway.Smtp.Received);

        // A port where nothing listens.
        var closed = GatewayFixture.FreePort();
        await gateway.PostAsync("/email", "mail-settings", new()
        {
            ["Model.Host"] = "127.0.0.1", ["Model.Port"] = closed.ToString(System.Globalization.CultureInfo.InvariantCulture), ["Model.Security"] = "None",
            ["Model.FromAddress"] = "waf@example.com",
        });
        var unreachable = await gateway.PostAsync("/email", "mail-test", new() { ["Test.To"] = "admin@example.com" });
        Assert.Contains($"Could not connect to 127.0.0.1:{closed}", unreachable, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_encryption_is_only_for_a_local_relay_and_the_fields_are_checked()
    {
        await using var gateway = await StartAsync();
        var page = await gateway.PostAsync("/email", "mail-settings", new()
        {
            ["Model.Host"] = "smtp.example.com", ["Model.Port"] = "25", ["Model.Security"] = "None", ["Model.FromAddress"] = "not an address",
            ["Model.BaseAddress"] = "admin.example.com",
        });
        Assert.Contains("only for a relay on this machine or the local network. Choose STARTTLS or TLS.", page, StringComparison.Ordinal);
        Assert.Contains("Enter a valid e-mail address.", page, StringComparison.Ordinal);
        Assert.Contains("Enter an address such as https://admin.example.com", page, StringComparison.Ordinal);
        Assert.Contains("Not set up", await gateway.GetPageAsync("/email"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_invitation_goes_out_through_the_mail_server_with_the_address_of_the_settings()
    {
        await using var gateway = await StartAsync();
        await gateway.SetUpAsync(baseAddress: "https://admin.example.com");

        var invited = await gateway.PostAsync("/users/new", "invite-user", new() { ["Model.UserName"] = "anna", ["Model.Email"] = "anna@example.com", ["Model.Language"] = "en" });
        Assert.Contains("Invitation sent to anna@example.com.", invited, StringComparison.Ordinal);
        var mail = Assert.Single(gateway.Smtp.Received);
        Assert.Equal(["anna@example.com"], mail.To);
        Assert.Contains("https://admin.example.com/account/login", mail.Data, StringComparison.Ordinal);
        Assert.Matches("One-time password: [A-Za-z0-9]{20}", mail.Data);
    }

    /// <summary>Stands in for Microsoft Entra ID (the token) and Microsoft Graph (sendMail) on a local port.</summary>
    private sealed class FakeMicrosoft : IAsyncDisposable
    {
        private readonly Microsoft.AspNetCore.Builder.WebApplication _app;

        private FakeMicrosoft(Microsoft.AspNetCore.Builder.WebApplication app, string url)
        {
            _app = app;
            Url = url;
        }

        public string Url { get; }

        public System.Collections.Concurrent.ConcurrentQueue<(string Path, string Body, string Authorization)> Requests { get; } = new();

        public static async Task<FakeMicrosoft> StartAsync()
        {
            var builder = Microsoft.AspNetCore.Builder.WebApplication.CreateSlimBuilder();
            Microsoft.AspNetCore.Hosting.HostingAbstractionsWebHostBuilderExtensions.UseUrls(builder.WebHost, "http://127.0.0.1:0");
            var app = builder.Build();
            FakeMicrosoft? fake = null;
            Microsoft.AspNetCore.Builder.EndpointRouteBuilderExtensions.MapPost(app, "/{**path}", async (Microsoft.AspNetCore.Http.HttpContext context) =>
            {
                using var reader = new StreamReader(context.Request.Body);
                var body = await reader.ReadToEndAsync();
                fake!.Requests.Enqueue((context.Request.Path.Value!, body, context.Request.Headers.Authorization.ToString()));
                if (context.Request.Path.Value!.EndsWith("/oauth2/v2.0/token", StringComparison.Ordinal))
                {
                    return Microsoft.AspNetCore.Http.Results.Text("""{"access_token":"graph-token","expires_in":3599}""", "application/json");
                }

                return Microsoft.AspNetCore.Http.Results.StatusCode(202);
            });
            await app.StartAsync();
            fake = new FakeMicrosoft(app, app.Urls.First() + "/");
            return fake;
        }

        public async ValueTask DisposeAsync() => await _app.DisposeAsync();
    }

    private sealed class Microsoft365Gateway(FakeMicrosoft microsoft) : AdminGateway
    {
        protected override IEnumerable<string> ExtraArgs =>
            [$"--Gateway:Mail:LoginBaseUrl={microsoft.Url}", $"--Gateway:Mail:GraphBaseUrl={microsoft.Url}"];
    }

    [Fact]
    public async Task Microsoft_365_sends_as_an_app_with_a_certificate_made_here_and_needs_no_password()
    {
        await using var microsoft = await FakeMicrosoft.StartAsync();
        await using var gateway = new Microsoft365Gateway(microsoft);
        await gateway.InitializeAsync();
        const string ClientId = "1b2c3d4e-0000-4f5a-9b8c-123456789abc";

        // The fields are checked for this way of sending: a tenant and an application (client) ID, no server. (The
        // hidden SMTP fields are posted as a browser does, with their values: the port.)
        var refused = await gateway.PostAsync("/email", "mail-settings", new()
        {
            ["Model.Provider"] = "Microsoft365", ["Model.TenantId"] = "contoso onmicrosoft", ["Model.ClientId"] = "not an id", ["Model.FromAddress"] = "waf@contoso.com",
            ["Model.Port"] = "587",
        });
        Assert.Contains("Enter the directory (tenant) ID", refused, StringComparison.Ordinal);
        Assert.Contains("Enter the application (client) ID", refused, StringComparison.Ordinal);

        var saved = await gateway.PostAsync("/email", "mail-settings", new()
        {
            ["Model.Provider"] = "Microsoft365", ["Model.TenantId"] = "contoso.onmicrosoft.com", ["Model.ClientId"] = ClientId,
            ["Model.FromAddress"] = "waf@contoso.com", ["Model.FromName"] = "WAF Gateway", ["Model.Port"] = "587",
        });
        Assert.Contains("E-mail settings saved.", saved, StringComparison.Ordinal);
        Assert.Contains("Not set up", saved, StringComparison.Ordinal); // no secret or certificate yet
        Assert.Contains("Certificate of the app", saved, StringComparison.Ordinal);

        // A certificate made here: its public part can be downloaded for Entra ID, its private key never.
        var made = await gateway.PostAsync("/email", "mail-certificate-create", []);
        Assert.Contains("The certificate is saved.", made, StringComparison.Ordinal);
        Assert.Contains($"E-mails are sent through Microsoft 365 ({ClientId}) from waf@contoso.com.", made, StringComparison.Ordinal);
        using var download = await gateway.Admin.GetAsync(new Uri($"http://127.0.0.1:{gateway.AdminPort}/email/app-certificate.cer"), Ct);
        Assert.Equal(System.Net.HttpStatusCode.OK, download.StatusCode);
        using var publicPart = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(await download.Content.ReadAsByteArrayAsync(Ct));
        Assert.False(publicPart.HasPrivateKey);
        Assert.Contains(publicPart.Thumbprint, made, StringComparison.Ordinal);

        // The test e-mail: a token with a signed assertion (no secret), then sendMail as the sender's mailbox.
        var test = await gateway.PostAsync("/email", "mail-test", new() { ["Test.To"] = "admin@example.com" });
        Assert.Contains("The test e-mail was sent to admin@example.com.", test, StringComparison.Ordinal);
        var requests = microsoft.Requests.ToList();
        Assert.Equal("/contoso.onmicrosoft.com/oauth2/v2.0/token", requests[0].Path);
        Assert.Contains("client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer", requests[0].Body, StringComparison.Ordinal);
        Assert.DoesNotContain("client_secret", requests[0].Body, StringComparison.Ordinal);
        Assert.Equal("/v1.0/users/waf@contoso.com/sendMail", requests[1].Path); // as the server decodes it
        Assert.Equal("Bearer graph-token", requests[1].Authorization);
        Assert.Contains("\"address\":\"admin@example.com\"", requests[1].Body, StringComparison.Ordinal);

        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter(), null, null, 50, Ct);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.MailSettingsChanged && e.Summary.Contains("certificate of the Microsoft 365 app made on this machine", StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_more_than_thirty_e_mails_an_hour_are_sent()
    {
        await using var gateway = await StartAsync();
        await gateway.SetUpAsync();
        await using var scope = gateway.App.Services.CreateAsyncScope();
        var sender = scope.ServiceProvider.GetRequiredService<FASoft.Waf.Web.IMailSender>();
        for (var i = 0; i < 30; i++)
        {
            await sender.SendAsync(new FASoft.Waf.Web.MailMessage("admin@example.com", "Number " + i, "Body"), Ct);
        }

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => sender.SendAsync(new FASoft.Waf.Web.MailMessage("admin@example.com", "One too many", "Body"), Ct));
        Assert.Contains("No more than 30 e-mails per hour", error.Message, StringComparison.Ordinal);
        Assert.Equal(30, gateway.Smtp.Received.Count);

        // A receiver or subject that would add headers is refused before anything is sent.
        await Assert.ThrowsAsync<InvalidOperationException>(() => sender.SendAsync(new FASoft.Waf.Web.MailMessage("a@example.com\r\nBcc: b@example.com", "x", "y"), Ct));
    }
}
