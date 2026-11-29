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
        var database = await File.ReadAllBytesAsync(Path.Combine(gateway.DataDirectory, "config.db"), Ct);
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
