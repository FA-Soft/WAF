using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;
using FASoft.Waf.Web;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Users, teams, the WAF Administrator role and the invitation of new users, driven through the admin UI.</summary>
public sealed partial class UsersAndTeamsUiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Passphrase = "a brand new passphrase";

    /// <summary>An e-mail sender that keeps the messages, so the test can read the one-time password.</summary>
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

    private sealed class Gateway(bool withMail = true) : AdminGateway
    {
        public CapturingMailSender Mail { get; } = new();

        protected override void ConfigureServices(IServiceCollection services)
        {
            if (withMail)
            {
                services.AddSingleton<IMailSender>(Mail);
            }
        }

        public AuditLogStore Audit => App.Services.GetRequiredService<AuditLogStore>();

        public async Task<string> UserIdAsync(string name)
        {
            await using var scope = App.Services.CreateAsyncScope();
            return (await scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>().FindByNameAsync(name))!.Id;
        }

        /// <summary>An account that is not invited (as an old account or one made with wafctl).</summary>
        public async Task<string> CreateUserAsync(string name, string password)
        {
            await using var scope = App.Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            var user = new IdentityUser(name);
            Assert.True((await users.CreateAsync(user, password)).Succeeded);
            return user.Id;
        }
    }

    private static HttpClient NewClient() =>
        new(new HttpClientHandler { UseCookies = true, CookieContainer = new CookieContainer() }) { Timeout = TimeSpan.FromSeconds(15) };

    private static Uri At(GatewayFixture gateway, string path) => new($"http://127.0.0.1:{gateway.AdminPort}{path}");

    private static async Task<string> PostFormAsync(HttpClient client, GatewayFixture gateway, string path, string handler, Dictionary<string, string> fields)
    {
        var page = await client.GetStringAsync(At(gateway, path), Ct);
        fields["__RequestVerificationToken"] = AntiforgeryPattern().Match(page).Groups["token"].Value;
        fields["_handler"] = handler;
        using var content = new FormUrlEncodedContent(fields);
        using var response = await client.PostAsync(At(gateway, path), content, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync(Ct);
    }

    private static Task<string> LoginAsync(HttpClient client, GatewayFixture gateway, string user, string password) =>
        PostFormAsync(client, gateway, "/account/login", "login", new() { ["Model.UserName"] = user, ["Model.Password"] = password });

    private static async Task<string> GetAsync(HttpClient client, GatewayFixture gateway, string path) =>
        await client.GetStringAsync(At(gateway, path), Ct);

    private static string OneTimePassword(MailMessage message) => PasswordPattern().Match(message.Body).Groups["password"].Value;

    [Fact]
    public async Task The_first_user_is_the_only_administrator_and_cannot_be_deleted_or_lose_the_role()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();

        var users = await gateway.GetPageAsync("/users");
        Assert.Contains("Administrators:", users, StringComparison.Ordinal);
        Assert.Contains("<strong>admin</strong>", users, StringComparison.Ordinal);

        var id = await gateway.UserIdAsync(AdminGateway.AdminUserName);
        var page = await gateway.GetPageAsync($"/users/{id}");
        Assert.Contains("id=\"delete-why\"", page, StringComparison.Ordinal);
        Assert.Contains("nobody who can administer the WAF", page, StringComparison.Ordinal);
        Assert.Contains("id=\"role-why\"", page, StringComparison.Ordinal);

        // The server refuses too, whatever the page shows.
        var deleted = await gateway.PostAsync($"/users/{id}", "user-delete", []);
        Assert.Contains("nobody who can administer the WAF", deleted, StringComparison.Ordinal);
        var untick = await gateway.PostAsync($"/users/{id}", "user-role", []);
        Assert.Contains("nobody who can administer the WAF", untick, StringComparison.Ordinal);
        Assert.Contains("<strong>admin</strong>", await gateway.GetPageAsync("/users"), StringComparison.Ordinal);

        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter(), null, null, 50, Ct);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.DirectoryRefused);
    }

    [Fact]
    public async Task Users_cannot_be_invited_before_e_mail_is_set_up()
    {
        await using var gateway = new Gateway(withMail: false);
        await gateway.InitializeAsync();

        var users = await gateway.GetPageAsync("/users");
        Assert.Contains("E-mail is not set up yet", users, StringComparison.Ordinal);
        Assert.DoesNotContain("href=\"users/new\"", users, StringComparison.Ordinal);
        Assert.Contains("E-mail is not set up yet", await gateway.GetPageAsync("/users/new"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_invited_user_gets_a_one_time_password_and_must_choose_a_password_and_set_up_two_factor_sign_in()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();

        var invited = await gateway.PostAsync("/users/new", "invite-user", new()
        {
            ["Model.UserName"] = "anna", ["Model.Email"] = "anna@example.com", ["Model.Language"] = "nl",
        });
        Assert.Contains("Invitation sent to anna@example.com.", invited, StringComparison.Ordinal);
        var mail = Assert.Single(gateway.Mail.Sent);
        Assert.Equal("anna@example.com", mail.To);
        var oneTime = OneTimePassword(mail);
        Assert.Equal(UserInvitations.PasswordLength, oneTime.Length);
        Assert.DoesNotContain("one-time", mail.Body, StringComparison.OrdinalIgnoreCase); // in her language: Dutch
        Assert.Contains("anna", mail.Body, StringComparison.Ordinal);
        Assert.Contains("Invited", await gateway.GetPageAsync("/users"), StringComparison.Ordinal);

        using var anna = NewClient();
        var wrong = await LoginAsync(anna, gateway, "anna", "not the one-time password");
        Assert.DoesNotContain("Finish your account", wrong, StringComparison.Ordinal);

        // The one-time password leads to the setup, and to nothing else.
        var welcome = await LoginAsync(anna, gateway, "anna", oneTime);
        Assert.Contains("Finish your account", welcome, StringComparison.Ordinal);
        Assert.Contains("Step 1 of 3", welcome, StringComparison.Ordinal);
        Assert.Contains("Finish your account", await GetAsync(anna, gateway, "/users"), StringComparison.Ordinal);
        Assert.Contains("Finish your account", await GetAsync(anna, gateway, "/"), StringComparison.Ordinal);

        // 1: her own password, not the one-time one.
        var same = await PostFormAsync(anna, gateway, "/account/welcome", "welcome-password", new() { ["Password.NewPassword"] = oneTime, ["Password.ConfirmPassword"] = oneTime });
        Assert.Contains("different from the one-time password", same, StringComparison.Ordinal);
        var weak = await PostFormAsync(anna, gateway, "/account/welcome", "welcome-password", new() { ["Password.NewPassword"] = "short", ["Password.ConfirmPassword"] = "short" });
        Assert.Contains("Step 1 of 3", weak, StringComparison.Ordinal);
        var step2 = await PostFormAsync(anna, gateway, "/account/welcome", "welcome-password", new() { ["Password.NewPassword"] = Passphrase, ["Password.ConfirmPassword"] = Passphrase });
        Assert.Contains("Step 2 of 3", step2, StringComparison.Ordinal);

        // 2: two-factor sign-in with an authenticator app.
        var key = KeyPattern().Match(step2).Groups["key"].Value.Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        var badCode = await PostFormAsync(anna, gateway, "/account/welcome", "welcome-code", new() { ["Code.Code"] = "000000" });
        Assert.Contains("The code is not correct", badCode, StringComparison.Ordinal);
        var step3 = await PostFormAsync(anna, gateway, "/account/welcome", "welcome-code", new() { ["Code.Code"] = AdminSecurityTests.Totp.Code(key) });
        Assert.Contains("Step 3 of 3", step3, StringComparison.Ordinal);
        Assert.Equal(AdminIdentity.RecoveryCodeCount, RecoveryCodePattern().Count(step3));

        // 3: saved. She is not an administrator, so she cannot open the admin UI, but the account is complete.
        var done = await PostFormAsync(anna, gateway, "/account/welcome", "welcome-done", []);
        Assert.Contains("not a WAF Administrator", done, StringComparison.Ordinal);
        Assert.DoesNotContain("Finish your account", await GetAsync(anna, gateway, "/users"), StringComparison.Ordinal);

        // The one-time password is used up.
        using var again = NewClient();
        var late = await LoginAsync(again, gateway, "anna", oneTime);
        Assert.DoesNotContain("Finish your account", late, StringComparison.Ordinal);
        Assert.DoesNotContain("action=\"account/logout\"", late, StringComparison.Ordinal);

        // Two-factor sign-in cannot be turned off by someone who was invited.
        Assert.Contains("cannot be turned off", await GetAsync(anna, gateway, "/account/two-factor"), StringComparison.Ordinal);

        // An administrator gives her the role; she needs her password and a code now.
        var annaId = await gateway.UserIdAsync("anna");
        Assert.Contains("Saved.", await gateway.PostAsync($"/users/{annaId}", "user-role", new() { ["Administrator"] = "true" }), StringComparison.Ordinal);
        using var second = NewClient();
        var needsCode = await LoginAsync(second, gateway, "anna", Passphrase);
        Assert.Contains("two-factor", needsCode, StringComparison.OrdinalIgnoreCase);
        var codePage = await PostFormAsync(second, gateway, "/account/login/two-factor?returnUrl=%2F", "two-factor", new() { ["Model.Code"] = AdminSecurityTests.Totp.Code(key), ["Model.ReturnUrl"] = "/" });
        Assert.Contains("action=\"account/logout\"", codePage, StringComparison.Ordinal);
        Assert.Contains("Administrators:", await GetAsync(second, gateway, "/users"), StringComparison.Ordinal);

        var audit = await gateway.AuditLog.ReadPageAsync(new AuditFilter(), null, null, 100, Ct);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.UserInvited);
        Assert.Contains(audit.Items, e => e.Action == AuditActions.UserSetupCompleted);
        Assert.DoesNotContain(audit.Items, e => (e.Details ?? string.Empty).Contains(oneTime, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_new_one_time_password_replaces_the_old_one_and_an_expired_invitation_does_not_work()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await gateway.PostAsync("/users/new", "invite-user", new() { ["Model.UserName"] = "bob", ["Model.Email"] = "bob@example.com", ["Model.Language"] = "en" });
        var first = OneTimePassword(gateway.Mail.Sent[0]);
        var id = await gateway.UserIdAsync("bob");

        Assert.Contains("A new one-time password was sent.", await gateway.PostAsync($"/users/{id}", "user-resend", []), StringComparison.Ordinal);
        Assert.Equal(2, gateway.Mail.Sent.Count);
        var second = OneTimePassword(gateway.Mail.Sent[1]);
        Assert.NotEqual(first, second);

        using (var oldOne = NewClient())
        {
            Assert.DoesNotContain("Finish your account", await LoginAsync(oldOne, gateway, "bob", first), StringComparison.Ordinal);
        }

        // Past its time, the new one stops working too.
        await using (var scope = gateway.App.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<AdminDirectory>().SaveInviteAsync(id, DateTime.UtcNow.AddHours(-1), "en", "test", Ct);
        }

        using var late = NewClient();
        Assert.DoesNotContain("Finish your account", await LoginAsync(late, gateway, "bob", second), StringComparison.Ordinal);
        Assert.Contains("Invitation expired", await gateway.GetPageAsync("/users"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_team_gives_the_role_to_its_members_and_the_last_administrator_access_cannot_be_removed()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        var adminId = await gateway.UserIdAsync(AdminGateway.AdminUserName);
        var carolId = await gateway.CreateUserAsync("carol", Passphrase);

        // The team with the role, and carol in it.
        var made = await gateway.PostAsync("/teams", "new-team", new() { ["Model.Name"] = "Operations", ["Model.Description"] = "the ops team", ["Model.Administrator"] = "true" });
        Assert.Contains("<h1>Operations</h1>", made, StringComparison.Ordinal);
        var teamId = TeamLinkPattern().Match(await gateway.GetPageAsync("/teams")).Groups["id"].Value;
        Assert.Contains("Member added.", await gateway.PostAsync($"/teams/{teamId}", "add-member", new() { ["UserId"] = carolId }), StringComparison.Ordinal);
        Assert.Contains("carol (Operations)", await gateway.GetPageAsync("/users"), StringComparison.Ordinal);

        // The role goes at once: the page it redirects to is already the one without access.
        Assert.Contains("not a WAF Administrator", await gateway.PostAsync($"/users/{adminId}", "user-role", []), StringComparison.Ordinal);
        var firstUser = gateway.Admin;
        var noAccess = await GetAsync(firstUser, gateway, "/users"); // the role went at once, not at the end of the session
        Assert.Contains("not a WAF Administrator", noAccess, StringComparison.Ordinal);

        // Carol is the only administrator access now: she cannot be removed from the team, the team cannot lose the role or be deleted, and she cannot be deleted.
        using var carol = NewClient();
        Assert.Contains("action=\"account/logout\"", await LoginAsync(carol, gateway, "carol", Passphrase), StringComparison.Ordinal);
        var team = await GetAsync(carol, gateway, $"/teams/{teamId}");
        Assert.Contains("id=\"only-administrators\"", team, StringComparison.Ordinal);
        Assert.Contains("nobody who can administer the WAF", await PostFormAsync(carol, gateway, $"/teams/{teamId}", $"remove-member-{carolId}", []), StringComparison.Ordinal);
        Assert.Contains("nobody who can administer the WAF", await PostFormAsync(carol, gateway, $"/teams/{teamId}", "team-role", []), StringComparison.Ordinal);
        Assert.Contains("nobody who can administer the WAF", await PostFormAsync(carol, gateway, $"/teams/{teamId}", "delete-team", []), StringComparison.Ordinal);
        Assert.Contains("nobody who can administer the WAF", await PostFormAsync(carol, gateway, $"/users/{carolId}", "user-delete", []), StringComparison.Ordinal);

        // Another administrator: now the team can be emptied.
        Assert.Contains("Saved.", await PostFormAsync(carol, gateway, $"/users/{adminId}", "user-role", new() { ["Administrator"] = "true" }), StringComparison.Ordinal);
        // Carol loses her access with it (the page it ends on is the one without access); the team is empty now.
        Assert.Contains("not a WAF Administrator", await PostFormAsync(carol, gateway, $"/teams/{teamId}", $"remove-member-{carolId}", []), StringComparison.Ordinal);
        var teams = await gateway.GetPageAsync("/teams");
        Assert.Contains("Operations", teams, StringComparison.Ordinal);
        Assert.Contains("No members", teams, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_users_and_teams_pages_say_who_the_administrators_are_and_mark_the_first_user()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await gateway.CreateUserAsync("carol", Passphrase);

        var users = await gateway.GetPageAsync("/users");
        Assert.Contains("First user", users, StringComparison.Ordinal);
        Assert.Equal(1, FirstUserPattern().Count(users)); // only the first account, not carol
        Assert.Contains("<strong>admin</strong>", users, StringComparison.Ordinal);

        var teams = await gateway.GetPageAsync("/teams");
        Assert.Contains("id=\"administrators\"", teams, StringComparison.Ordinal);
        Assert.Contains("<strong>admin</strong>", teams, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Two_administrators_deleting_each_other_at_the_same_time_cannot_both_succeed()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        var adminId = await gateway.UserIdAsync(AdminGateway.AdminUserName);
        var carolId = await gateway.CreateUserAsync("carol", Passphrase);
        await using (var scope = gateway.App.Services.CreateAsyncScope())
        {
            Assert.True((await scope.ServiceProvider.GetRequiredService<AdminDirectory>().SetUserAdministratorAsync(carolId, true, Ct)).Succeeded);
        }

        using var carol = NewClient();
        Assert.Contains("action=\"account/logout\"", await LoginAsync(carol, gateway, "carol", Passphrase), StringComparison.Ordinal);

        // Both open the page of the other first, so both have a valid form, then both press Delete at once.
        var adminPage = await gateway.Admin.GetStringAsync(At(gateway, $"/users/{carolId}"), Ct);
        var carolPage = await carol.GetStringAsync(At(gateway, $"/users/{adminId}"), Ct);
        async Task DeleteAsync(HttpClient client, string page, string id)
        {
            var fields = new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = AntiforgeryPattern().Match(page).Groups["token"].Value,
                ["_handler"] = "user-delete",
            };
            using var content = new FormUrlEncodedContent(fields);
            using var response = await client.PostAsync(At(gateway, $"/users/{id}"), content, Ct);
            _ = await response.Content.ReadAsStringAsync(Ct); // the answer does not matter: the state does
        }

        await Task.WhenAll(DeleteAsync(gateway.Admin, adminPage, carolId), DeleteAsync(carol, carolPage, adminId));

        await using var check = gateway.App.Services.CreateAsyncScope();
        var directory = check.ServiceProvider.GetRequiredService<AdminDirectory>();
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
        Assert.Single(await directory.UsersAsync(Ct));
    }

    [GeneratedRegex("""name="__RequestVerificationToken" value="(?<token>[^"]+)""")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex("""<code class="authenticator-key">(?<key>[^<]+)</code>""")]
    private static partial Regex KeyPattern();

    [GeneratedRegex("""<li><code>(?<code>[^<]+)</code></li>""")]
    private static partial Regex RecoveryCodePattern();

    [GeneratedRegex(">First user<")]
    private static partial Regex FirstUserPattern();

    [GeneratedRegex("""href="teams/(?<id>[0-9a-f-]{36})""")]
    private static partial Regex TeamLinkPattern();

    [GeneratedRegex("""(?:One-time password|Eenmalig wachtwoord): (?<password>[A-Za-z0-9]+)""")]
    private static partial Regex PasswordPattern();
}
