using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using FASoft.Waf.Data;

namespace FASoft.Waf.UnitTests.Data;

/// <summary>Users, teams and the rule that there is always at least one administrator.</summary>
public sealed class AdminDirectoryTests : IAsyncLifetime
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "waf-directory-" + Guid.NewGuid().ToString("N"));
    private string _file = string.Empty;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public ValueTask InitializeAsync()
    {
        Directory.CreateDirectory(_folder);
        _file = Path.Combine(_folder, "identity.db");
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_folder, recursive: true);
        }
        catch (IOException)
        {
            // a temp folder
        }

        return ValueTask.CompletedTask;
    }

    private AdminIdentityDbContext NewContext() =>
        new(new DbContextOptionsBuilder<AdminIdentityDbContext>().UseSqlite($"Data Source={_file}").Options);

    private async Task<(AdminDirectory Directory, AdminIdentityDbContext Db)> OpenAsync()
    {
        var db = NewContext();
        await db.Database.MigrateAsync(Ct);
        var directory = new AdminDirectory(db, TimeProvider.System);
        await directory.EnsureRoleAsync(Ct);
        return (directory, db);
    }

    private static async Task<string> AddUserAsync(AdminIdentityDbContext db, string name)
    {
        var user = new IdentityUser(name);
        db.Users.Add(user);
        await db.SaveChangesAsync(Ct);
        return user.Id;
    }

    [Fact]
    public async Task The_only_administrator_cannot_be_deleted_or_lose_the_role()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var first = await AddUserAsync(db, "first");
        Assert.True((await directory.SetUserAdministratorAsync(first, true, Ct)).Succeeded);

        var delete = await directory.DeleteUserAsync(first, Ct);
        Assert.False(delete.Succeeded);
        Assert.Equal(DirectoryResult.LastAdministratorError, delete.Error);
        Assert.False((await directory.SetUserAdministratorAsync(first, false, Ct)).Succeeded);
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
        Assert.True(await directory.IsAdministratorAsync(first, Ct));

        // After a refusal nothing changed and the context is still usable.
        Assert.Single(await directory.UsersAsync(Ct));
    }

    [Fact]
    public async Task The_first_user_can_be_removed_once_another_user_is_an_administrator()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var first = await AddUserAsync(db, "first");
        var second = await AddUserAsync(db, "second");
        await directory.SetUserAdministratorAsync(first, true, Ct);
        Assert.False((await directory.DeleteUserAsync(first, Ct)).Succeeded);

        await directory.SetUserAdministratorAsync(second, true, Ct);
        Assert.True((await directory.DeleteUserAsync(first, Ct)).Succeeded);
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
        Assert.False(await directory.IsAdministratorAsync(first, Ct));
    }

    [Fact]
    public async Task The_first_user_can_be_removed_once_a_team_with_a_member_is_an_administrator()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var first = await AddUserAsync(db, "first");
        var member = await AddUserAsync(db, "member");
        await directory.SetUserAdministratorAsync(first, true, Ct);

        // A team with the role but no member is no access: the first user stays.
        var (created, teamId) = await directory.CreateTeamAsync("Operations", null, administrator: true, [], Ct);
        Assert.True(created.Succeeded);
        Assert.False((await directory.DeleteUserAsync(first, Ct)).Succeeded);

        await directory.AddMemberAsync(teamId!.Value, member, Ct);
        Assert.True((await directory.DeleteUserAsync(first, Ct)).Succeeded);
        Assert.True(await directory.IsAdministratorAsync(member, Ct));
    }

    [Fact]
    public async Task A_team_that_is_the_only_administrator_cannot_be_emptied_changed_or_deleted()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var a = await AddUserAsync(db, "a");
        var b = await AddUserAsync(db, "b");
        var (_, teamId) = await directory.CreateTeamAsync("Admins", null, administrator: true, [a, b], Ct);
        var team = teamId!.Value;

        Assert.True((await directory.RemoveMemberAsync(team, a, Ct)).Succeeded); // b is left
        Assert.False((await directory.RemoveMemberAsync(team, b, Ct)).Succeeded); // the last member
        Assert.False((await directory.SetTeamAdministratorAsync(team, false, Ct)).Succeeded);
        Assert.False((await directory.DeleteTeamAsync(team, Ct)).Succeeded);
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));

        // Somebody else holds the role directly: now the team may be emptied and deleted.
        await directory.SetUserAdministratorAsync(a, true, Ct);
        Assert.True((await directory.RemoveMemberAsync(team, b, Ct)).Succeeded);
        Assert.True((await directory.DeleteTeamAsync(team, Ct)).Succeeded);
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
    }

    [Fact]
    public async Task Deleting_a_user_is_checked_like_removing_them_from_all_their_teams()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var a = await AddUserAsync(db, "a");
        var (_, one) = await directory.CreateTeamAsync("One", null, administrator: true, [a], Ct);
        var (_, two) = await directory.CreateTeamAsync("Two", null, administrator: false, [a], Ct);

        Assert.False((await directory.DeleteUserAsync(a, Ct)).Succeeded);
        Assert.True((await directory.RemoveMemberAsync(two!.Value, a, Ct)).Succeeded); // not an administrator team
        Assert.False((await directory.RemoveMemberAsync(one!.Value, a, Ct)).Succeeded);
    }

    [Fact]
    public async Task A_user_with_the_role_both_ways_counts_once_and_either_way_is_enough()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var a = await AddUserAsync(db, "a");
        await directory.SetUserAdministratorAsync(a, true, Ct);
        var (_, team) = await directory.CreateTeamAsync("Admins", null, administrator: true, [a], Ct);

        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
        Assert.True((await directory.SetUserAdministratorAsync(a, false, Ct)).Succeeded); // still through the team
        Assert.False((await directory.RemoveMemberAsync(team!.Value, a, Ct)).Succeeded);
        var row = Assert.Single(await directory.UsersAsync(Ct));
        Assert.False(row.HasRoleDirectly);
        Assert.Equal(["Admins"], row.AdministratorTeams);
        Assert.Equal(["a (Admins)"], await directory.AdministratorNamesAsync(Ct));
    }

    [Fact]
    public async Task A_user_who_has_not_finished_the_invitation_is_not_an_administrator_yet()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var first = await AddUserAsync(db, "first");
        var invited = await AddUserAsync(db, "invited");
        await directory.SetUserAdministratorAsync(first, true, Ct);
        await directory.SetUserAdministratorAsync(invited, true, Ct);
        await directory.SaveInviteAsync(invited, DateTime.UtcNow.AddDays(3), "en", "first", Ct);

        Assert.False(await directory.IsAdministratorAsync(invited, Ct));
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
        Assert.False((await directory.DeleteUserAsync(first, Ct)).Succeeded); // the invited one cannot sign in yet

        await directory.CompleteInviteAsync(invited, Ct);
        Assert.True(await directory.IsAdministratorAsync(invited, Ct));
        Assert.True((await directory.DeleteUserAsync(first, Ct)).Succeeded);
        Assert.True(await directory.WasInvitedAsync(invited, Ct));
    }

    [Fact]
    public async Task Two_removals_at_the_same_time_cannot_remove_the_last_two_administrators()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var a = await AddUserAsync(db, "a");
        var b = await AddUserAsync(db, "b");
        await directory.SetUserAdministratorAsync(a, true, Ct);
        await directory.SetUserAdministratorAsync(b, true, Ct);

        using var db1 = NewContext();
        using var db2 = NewContext();
        var results = await Task.WhenAll(
            Task.Run(() => new AdminDirectory(db1, TimeProvider.System).DeleteUserAsync(a, Ct), Ct),
            Task.Run(() => new AdminDirectory(db2, TimeProvider.System).DeleteUserAsync(b, Ct), Ct));

        Assert.Equal(1, results.Count(r => r.Succeeded));
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
    }

    [Fact]
    public async Task Why_refused_says_so_without_changing_anything()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var a = await AddUserAsync(db, "a");
        var b = await AddUserAsync(db, "b");
        await directory.SetUserAdministratorAsync(a, true, Ct);

        Assert.Equal(DirectoryResult.LastAdministratorError, await directory.WhyRefusedAsync(d => d.DeleteUserAsync(a, Ct), Ct));
        Assert.Null(await directory.WhyRefusedAsync(d => d.DeleteUserAsync(b, Ct), Ct)); // not an administrator
        Assert.Equal(2, (await directory.UsersAsync(Ct)).Count); // b still exists
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
    }

    [Fact]
    public async Task The_first_start_with_roles_makes_every_existing_account_an_administrator()
    {
        using (var db = NewContext())
        {
            await db.Database.MigrateAsync(Ct);
            db.Users.AddRange(new IdentityUser("old-one"), new IdentityUser("old-two"));
            await db.SaveChangesAsync(Ct);
        }

        var (directory, db2) = await OpenAsync();
        using var _ = db2;
        Assert.Equal(2, await directory.CountAdministratorsAsync(Ct));

        // And only once: a later start does not give the role back to someone who lost it.
        var one = (await directory.UsersAsync(Ct)).First(u => u.UserName == "old-one").Id;
        await directory.SetUserAdministratorAsync(one, false, Ct);
        await directory.EnsureRoleAsync(Ct);
        Assert.Equal(1, await directory.CountAdministratorsAsync(Ct));
    }

    [Fact]
    public async Task Team_names_are_unique_ignoring_case_and_checked()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        Assert.True((await directory.CreateTeamAsync("Operations", "the ops", administrator: false, [], Ct)).Result.Succeeded);
        Assert.False((await directory.CreateTeamAsync("operations", null, administrator: false, [], Ct)).Result.Succeeded);
        Assert.False((await directory.CreateTeamAsync("  ", null, administrator: false, [], Ct)).Result.Succeeded);
        Assert.False((await directory.CreateTeamAsync(new string('x', 65), null, administrator: false, [], Ct)).Result.Succeeded);

        var (_, other) = await directory.CreateTeamAsync("Support", null, administrator: false, [], Ct);
        Assert.False((await directory.UpdateTeamAsync(other!.Value, "OPERATIONS", null, Ct)).Succeeded);
        Assert.True((await directory.UpdateTeamAsync(other.Value, "Helpdesk", "first line", Ct)).Succeeded);
        Assert.Equal(["Helpdesk", "Operations"], (await directory.TeamsAsync(Ct)).Select(t => t.Name));
    }

    [Fact]
    public async Task Deleting_a_user_removes_their_memberships_and_a_team_keeps_its_other_members()
    {
        var (directory, db) = await OpenAsync();
        using var _ = db;
        var keep = await AddUserAsync(db, "keep");
        var leave = await AddUserAsync(db, "leave");
        await directory.SetUserAdministratorAsync(keep, true, Ct);
        var (_, team) = await directory.CreateTeamAsync("Team", null, administrator: false, [keep, leave], Ct);

        Assert.True((await directory.DeleteUserAsync(leave, Ct)).Succeeded);
        var row = Assert.Single(await directory.TeamsAsync(Ct));
        Assert.Equal("keep", Assert.Single(row.Members).UserName);
        Assert.Equal(team, row.Id);
    }
}
