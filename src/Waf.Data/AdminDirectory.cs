using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace FASoft.Waf.Data;

/// <summary>The built-in roles.</summary>
public static class AdminRoles
{
    /// <summary>May use the whole admin UI.</summary>
    public const string Administrator = "WAF Administrator";

    /// <summary>The normalized name of <see cref="Administrator"/>, as Identity stores it.</summary>
    public const string NormalizedAdministrator = "WAF ADMINISTRATOR";
}

/// <summary>A group of users. Holds roles, which all its members get.</summary>
public sealed class Team
{
    public const int MaxNameLength = 64;
    public const int MaxDescriptionLength = 300;

    public Guid Id { get; set; } = Guid.NewGuid();

    private string _name = string.Empty;

    /// <summary>The name; unique, ignoring case.</summary>
    public string Name
    {
        get => _name;
        set
        {
            _name = value;
            NormalizedName = value.ToUpperInvariant();
        }
    }

    /// <summary>The name in upper case, for finding and for the uniqueness.</summary>
    public string NormalizedName { get; set; } = string.Empty;

    public string? Description { get; set; }

    public DateTime CreatedAtUtc { get; set; }
}

/// <summary>A user in a team.</summary>
public sealed class TeamMember
{
    public Guid TeamId { get; set; }

    public string UserId { get; set; } = string.Empty;
}

/// <summary>A role a team holds.</summary>
public sealed class TeamRole
{
    public Guid TeamId { get; set; }

    public string RoleId { get; set; } = string.Empty;
}

/// <summary>
/// The invitation of a user: a random one-time password was e-mailed, and the user must choose a password and set up
/// two-factor sign-in before the account is usable. A row stays after the setup (<see cref="CompletedAtUtc"/>): users
/// who were invited may not turn two-factor sign-in off.
/// </summary>
public sealed class UserInvite
{
    public string UserId { get; set; } = string.Empty;

    public DateTime CreatedAtUtc { get; set; }

    /// <summary>After this the one-time password no longer works.</summary>
    public DateTime ExpiresAtUtc { get; set; }

    /// <summary>When the user chose their own password (step 1 of the setup); null until then.</summary>
    public DateTime? PasswordChangedAtUtc { get; set; }

    /// <summary>When the user finished the setup (password and two-factor sign-in); null while the invitation is open.</summary>
    public DateTime? CompletedAtUtc { get; set; }

    /// <summary>The language tag of the invitation, used for the e-mail.</summary>
    public string? Language { get; set; }

    /// <summary>Who invited the user.</summary>
    public string? InvitedBy { get; set; }
}

/// <summary>
/// Tells those who keep a picture of the users and teams (the sign-in of protected routes) that something changed, so
/// the picture is current before the change is answered. One per process.
/// </summary>
public sealed class DirectoryChangeNotifier
{
    /// <summary>Raised after a change was saved; the handlers run one after the other.</summary>
    public event Func<Task>? Changed;

    public async Task NotifyAsync()
    {
        if (Changed is not { } handlers)
        {
            return;
        }

        foreach (var handler in handlers.GetInvocationList().Cast<Func<Task>>())
        {
            await handler().ConfigureAwait(false);
        }
    }
}

/// <summary>The outcome of a change to users and teams.</summary>
/// <param name="Succeeded">False when the change was refused; nothing was changed.</param>
/// <param name="Error">Why it was refused, in English (the text key for translation).</param>
public sealed record DirectoryResult(bool Succeeded, string? Error = null)
{
    public static DirectoryResult Ok { get; } = new(true);

    public static DirectoryResult Refused(string error) => new(false, error);

    /// <summary>The message for a change that would leave nobody who can administer the WAF.</summary>
    public const string LastAdministratorError =
        "That would leave nobody who can administer the WAF. Make another user, or a team with at least one member, a WAF Administrator first.";
}

/// <summary>A user as the Users page shows it.</summary>
public sealed record UserRow(
    string Id, string UserName, string? Email, bool IsAdministrator, bool HasRoleDirectly, IReadOnlyList<string> AdministratorTeams,
    IReadOnlyList<string> Teams, bool TwoFactor, bool Locked, DateTime? InviteExpiresAtUtc, bool InviteOpen, bool Invited, bool IsFirstUser = false);

/// <summary>A team as the Teams page shows it.</summary>
public sealed record TeamRow(Guid Id, string Name, string? Description, bool IsAdministrator, IReadOnlyList<MemberRow> Members);

/// <summary>A member of a team.</summary>
public sealed record MemberRow(string UserId, string UserName);

/// <summary>
/// Users, teams and the WAF Administrator role in <c>identity.db</c>, and the one rule that keeps the WAF manageable:
/// <b>after every change there is at least one effective administrator</b>, a user who holds the role directly or is a
/// member of a team that holds it (and has finished their invitation, so can sign in).
/// </summary>
/// <remarks>
/// Every change runs in a transaction that counts the administrators again before it is committed, and all changes
/// are done one at a time, so two changes at the same moment cannot together break the rule.
/// </remarks>
public sealed class AdminDirectory(AdminIdentityDbContext db, TimeProvider time, DirectoryChangeNotifier? notifier = null)
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    /// <summary>
    /// Makes sure the role exists. A new role means this is the first start with users and teams: every existing
    /// account becomes an administrator, so nobody loses access.
    /// </summary>
    public async Task EnsureRoleAsync(CancellationToken cancellationToken = default)
    {
        await Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await EnsureRoleCoreAsync(grantExistingUsers: true, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Gate.Release();
        }
    }

    private async Task<string> EnsureRoleCoreAsync(bool grantExistingUsers, CancellationToken cancellationToken)
    {
        var normalized = AdminRoles.NormalizedAdministrator;
        var id = await db.Roles.Where(r => r.NormalizedName == normalized).Select(r => r.Id).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
        if (id is not null)
        {
            return id;
        }

        var role = new IdentityRole(AdminRoles.Administrator) { NormalizedName = AdminRoles.NormalizedAdministrator };
        db.Roles.Add(role);
        if (grantExistingUsers)
        {
            foreach (var userId in await db.Users.Select(u => u.Id).ToListAsync(cancellationToken).ConfigureAwait(false))
            {
                db.UserRoles.Add(new IdentityUserRole<string> { UserId = userId, RoleId = role.Id });
            }
        }

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return role.Id;
    }

    /// <summary>Whether the user holds the role, directly or through a team, and can sign in (invitation finished).</summary>
    public async Task<bool> IsAdministratorAsync(string userId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(userId);

        return await EffectiveAdministrators().AnyAsync(id => id == userId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>How many users are effective administrators.</summary>
    public Task<int> CountAdministratorsAsync(CancellationToken cancellationToken = default) =>
        EffectiveAdministrators().CountAsync(cancellationToken);

    /// <summary>The ids of the users who can administer: the role directly or through a team, without open invitations.</summary>
    private IQueryable<string> EffectiveAdministrators()
    {
        var roleId = db.Roles.Where(r => r.NormalizedName == AdminRoles.NormalizedAdministrator).Select(r => r.Id);
        var direct = db.UserRoles.Where(ur => roleId.Contains(ur.RoleId)).Select(ur => ur.UserId);
        var viaTeam = db.TeamMembers
            .Where(m => db.TeamRoles.Any(tr => tr.TeamId == m.TeamId && roleId.Contains(tr.RoleId)))
            .Select(m => m.UserId);
        return direct.Union(viaTeam)
            .Where(id => !db.UserInvites.Any(i => i.UserId == id && i.CompletedAtUtc == null))
            .Where(id => db.Users.Any(u => u.Id == id));
    }

    // ---- Reading ----

    /// <summary>All users, by name.</summary>
    public async Task<IReadOnlyList<UserRow>> UsersAsync(CancellationToken cancellationToken = default)
    {
        var users = await db.Users.AsNoTracking().OrderBy(u => u.UserName).ToListAsync(cancellationToken).ConfigureAwait(false);
        var roleId = await RoleIdAsync(cancellationToken).ConfigureAwait(false);
        var direct = (await db.UserRoles.AsNoTracking().Where(ur => ur.RoleId == roleId).Select(ur => ur.UserId).ToListAsync(cancellationToken).ConfigureAwait(false)).ToHashSet(StringComparer.Ordinal);
        var teams = await db.Teams.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        var teamRoles = (await db.TeamRoles.AsNoTracking().Where(tr => tr.RoleId == roleId).Select(tr => tr.TeamId).ToListAsync(cancellationToken).ConfigureAwait(false)).ToHashSet();
        var members = await db.TeamMembers.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        var invites = (await db.UserInvites.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false)).ToDictionary(i => i.UserId, StringComparer.Ordinal);
        var now = time.GetUtcNow();
        // The first user: the oldest row of the table (SQLite keeps the order of insertion in the rowid).
        var first = await db.Database.SqlQueryRaw<string>("SELECT Id AS Value FROM AspNetUsers ORDER BY rowid LIMIT 1").FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);

        return [.. users.Select(user =>
        {
            var memberOf = members.Where(m => m.UserId == user.Id).Select(m => teams.First(t => t.Id == m.TeamId)).OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase).ToList();
            var viaTeams = memberOf.Where(t => teamRoles.Contains(t.Id)).Select(t => t.Name).ToList();
            invites.TryGetValue(user.Id, out var invite);
            var open = invite is { CompletedAtUtc: null };
            var hasRole = direct.Contains(user.Id);
            return new UserRow(
                user.Id, user.UserName ?? string.Empty, user.Email, !open && (hasRole || viaTeams.Count > 0), hasRole, viaTeams,
                [.. memberOf.Select(t => t.Name)], user.TwoFactorEnabled, user.LockoutEnd is { } end && end > now,
                open ? invite!.ExpiresAtUtc : null, open, invite is not null, user.Id == first);
        })];
    }

    /// <summary>All teams, by name, with their members.</summary>
    public async Task<IReadOnlyList<TeamRow>> TeamsAsync(CancellationToken cancellationToken = default)
    {
        var roleId = await RoleIdAsync(cancellationToken).ConfigureAwait(false);
        var teams = await db.Teams.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
        var withRole = (await db.TeamRoles.AsNoTracking().Where(tr => tr.RoleId == roleId).Select(tr => tr.TeamId).ToListAsync(cancellationToken).ConfigureAwait(false)).ToHashSet();
        var members = await (from m in db.TeamMembers.AsNoTracking()
                             join u in db.Users.AsNoTracking() on m.UserId equals u.Id
                             select new { m.TeamId, m.UserId, u.UserName }).ToListAsync(cancellationToken).ConfigureAwait(false);
        return [.. teams.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase).Select(t => new TeamRow(
            t.Id, t.Name, t.Description, withRole.Contains(t.Id),
            [.. members.Where(m => m.TeamId == t.Id).OrderBy(m => m.UserName, StringComparer.OrdinalIgnoreCase).Select(m => new MemberRow(m.UserId, m.UserName ?? string.Empty))]))];
    }

    /// <summary>The effective administrators for the line "Administrators: ...": name, and the teams that give the role.</summary>
    public async Task<IReadOnlyList<string>> AdministratorNamesAsync(CancellationToken cancellationToken = default) =>
        [.. (await UsersAsync(cancellationToken).ConfigureAwait(false)).Where(u => u.IsAdministrator).Select(u =>
            u.HasRoleDirectly ? u.UserName : $"{u.UserName} ({string.Join(", ", u.AdministratorTeams)})")];

    // ---- Changes: each one keeps the rule ----

    /// <summary>Gives or takes the WAF Administrator role directly.</summary>
    public Task<DirectoryResult> SetUserAdministratorAsync(string userId, bool administrator, CancellationToken cancellationToken = default) =>
        ChangeAsync(async () =>
        {
            var roleId = await RoleIdAsync(cancellationToken).ConfigureAwait(false);
            var existing = await db.UserRoles.FirstOrDefaultAsync(ur => ur.UserId == userId && ur.RoleId == roleId, cancellationToken).ConfigureAwait(false);
            if (administrator && existing is null)
            {
                db.UserRoles.Add(new IdentityUserRole<string> { UserId = userId, RoleId = roleId });
            }
            else if (!administrator && existing is not null)
            {
                db.UserRoles.Remove(existing);
            }
        }, cancellationToken: cancellationToken);

    /// <summary>Deletes a user, with their memberships and roles.</summary>
    public Task<DirectoryResult> DeleteUserAsync(string userId, CancellationToken cancellationToken = default) =>
        ChangeAsync(async () =>
        {
            var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, cancellationToken).ConfigureAwait(false);
            if (user is not null)
            {
                db.Users.Remove(user); // roles, team memberships and the invitation go with it (cascade)
            }
        }, cancellationToken: cancellationToken);

    // ---- Invitations (the invitation itself is made by the web layer, which also sends the e-mail) ----

    /// <summary>The invitation of a user, or null when the user was not invited.</summary>
    public Task<UserInvite?> GetInviteAsync(string userId, CancellationToken cancellationToken = default) =>
        db.UserInvites.AsNoTracking().FirstOrDefaultAsync(i => i.UserId == userId, cancellationToken);

    /// <summary>Whether the user was invited (and so must use two-factor sign-in, for good).</summary>
    public Task<bool> WasInvitedAsync(string userId, CancellationToken cancellationToken = default) =>
        db.UserInvites.AnyAsync(i => i.UserId == userId, cancellationToken);

    /// <summary>Opens (or opens again) the invitation of a user: valid until <paramref name="expiresAtUtc"/>, setup not done.</summary>
    public async Task SaveInviteAsync(string userId, DateTime expiresAtUtc, string? language, string? invitedBy, CancellationToken cancellationToken = default)
    {
        var invite = await db.UserInvites.FirstOrDefaultAsync(i => i.UserId == userId, cancellationToken).ConfigureAwait(false);
        if (invite is null)
        {
            invite = new UserInvite { UserId = userId };
            db.UserInvites.Add(invite);
        }

        invite.CreatedAtUtc = time.GetUtcNow().UtcDateTime;
        invite.ExpiresAtUtc = expiresAtUtc;
        invite.PasswordChangedAtUtc = null;
        invite.CompletedAtUtc = null;
        invite.Language = language;
        invite.InvitedBy = invitedBy;
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await TellAsync().ConfigureAwait(false);
    }

    /// <summary>Notes that the user chose their own password (step 1 of the setup).</summary>
    public async Task MarkPasswordChangedAsync(string userId, CancellationToken cancellationToken = default)
    {
        var invite = await db.UserInvites.FirstOrDefaultAsync(i => i.UserId == userId, cancellationToken).ConfigureAwait(false);
        if (invite is not null)
        {
            invite.PasswordChangedAtUtc = time.GetUtcNow().UtcDateTime;
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await TellAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Finishes the setup: the account is usable from now on.</summary>
    public async Task CompleteInviteAsync(string userId, CancellationToken cancellationToken = default)
    {
        var invite = await db.UserInvites.FirstOrDefaultAsync(i => i.UserId == userId, cancellationToken).ConfigureAwait(false);
        if (invite is { CompletedAtUtc: null })
        {
            invite.CompletedAtUtc = time.GetUtcNow().UtcDateTime;
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await TellAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Makes a team; a team with the role needs a member, unless somebody else is an administrator.</summary>
    public async Task<(DirectoryResult Result, Guid? Id)> CreateTeamAsync(
        string name, string? description, bool administrator, IReadOnlyCollection<string> members, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(members);

        var invalid = ValidateTeamName(name);
        if (invalid is not null)
        {
            return (DirectoryResult.Refused(invalid), null);
        }

        var team = new Team { Name = name.Trim(), Description = string.IsNullOrWhiteSpace(description) ? null : description.Trim(), CreatedAtUtc = time.GetUtcNow().UtcDateTime };
        if (await db.Teams.AnyAsync(t => t.NormalizedName == team.NormalizedName, cancellationToken).ConfigureAwait(false))
        {
            return (DirectoryResult.Refused("A team with that name already exists."), null);
        }

        var result = await ChangeAsync(async () =>
        {
            db.Teams.Add(team);
            foreach (var userId in members.Distinct(StringComparer.Ordinal))
            {
                db.TeamMembers.Add(new TeamMember { TeamId = team.Id, UserId = userId });
            }

            if (administrator)
            {
                db.TeamRoles.Add(new TeamRole { TeamId = team.Id, RoleId = await RoleIdAsync(cancellationToken).ConfigureAwait(false) });
            }
        }, cancellationToken: cancellationToken).ConfigureAwait(false);
        return (result, result.Succeeded ? team.Id : null);
    }

    /// <summary>Changes the name and description of a team.</summary>
    public async Task<DirectoryResult> UpdateTeamAsync(Guid teamId, string name, string? description, CancellationToken cancellationToken = default)
    {
        var invalid = ValidateTeamName(name);
        if (invalid is not null)
        {
            return DirectoryResult.Refused(invalid);
        }

        var trimmed = name.Trim();
        var normalizedName = trimmed.ToUpperInvariant();
        var team = await db.Teams.FirstOrDefaultAsync(t => t.Id == teamId, cancellationToken).ConfigureAwait(false);
        if (team is null)
        {
            return DirectoryResult.Refused("That team does not exist.");
        }

        if (await db.Teams.AnyAsync(t => t.Id != teamId && t.NormalizedName == normalizedName, cancellationToken).ConfigureAwait(false))
        {
            return DirectoryResult.Refused("A team with that name already exists.");
        }

        team.Name = trimmed;
        team.Description = string.IsNullOrWhiteSpace(description) ? null : description.Trim();
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await TellAsync().ConfigureAwait(false);
        return DirectoryResult.Ok;
    }

    /// <summary>Deletes a team (its members stay users).</summary>
    public Task<DirectoryResult> DeleteTeamAsync(Guid teamId, CancellationToken cancellationToken = default) =>
        ChangeAsync(async () =>
        {
            var team = await db.Teams.FirstOrDefaultAsync(t => t.Id == teamId, cancellationToken).ConfigureAwait(false);
            if (team is not null)
            {
                db.TeamMembers.RemoveRange(db.TeamMembers.Where(m => m.TeamId == teamId));
                db.TeamRoles.RemoveRange(db.TeamRoles.Where(r => r.TeamId == teamId));
                db.Teams.Remove(team);
            }
        }, cancellationToken: cancellationToken);

    /// <summary>Adds a user to a team.</summary>
    public async Task<DirectoryResult> AddMemberAsync(Guid teamId, string userId, CancellationToken cancellationToken = default)
    {
        if (!await db.Teams.AnyAsync(t => t.Id == teamId, cancellationToken).ConfigureAwait(false)
            || !await db.Users.AnyAsync(u => u.Id == userId, cancellationToken).ConfigureAwait(false))
        {
            return DirectoryResult.Refused("That team or user does not exist.");
        }

        if (!await db.TeamMembers.AnyAsync(m => m.TeamId == teamId && m.UserId == userId, cancellationToken).ConfigureAwait(false))
        {
            db.TeamMembers.Add(new TeamMember { TeamId = teamId, UserId = userId });
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await TellAsync().ConfigureAwait(false);
        }

        return DirectoryResult.Ok;
    }

    /// <summary>Removes a user from a team.</summary>
    public Task<DirectoryResult> RemoveMemberAsync(Guid teamId, string userId, CancellationToken cancellationToken = default) =>
        ChangeAsync(async () =>
        {
            var member = await db.TeamMembers.FirstOrDefaultAsync(m => m.TeamId == teamId && m.UserId == userId, cancellationToken).ConfigureAwait(false);
            if (member is not null)
            {
                db.TeamMembers.Remove(member);
            }
        }, cancellationToken: cancellationToken);

    /// <summary>Gives or takes the WAF Administrator role of a team.</summary>
    public Task<DirectoryResult> SetTeamAdministratorAsync(Guid teamId, bool administrator, CancellationToken cancellationToken = default) =>
        ChangeAsync(async () =>
        {
            var roleId = await RoleIdAsync(cancellationToken).ConfigureAwait(false);
            var existing = await db.TeamRoles.FirstOrDefaultAsync(r => r.TeamId == teamId && r.RoleId == roleId, cancellationToken).ConfigureAwait(false);
            if (administrator && existing is null)
            {
                db.TeamRoles.Add(new TeamRole { TeamId = teamId, RoleId = roleId });
            }
            else if (!administrator && existing is not null)
            {
                db.TeamRoles.Remove(existing);
            }
        }, cancellationToken: cancellationToken);

    /// <summary>
    /// Whether a change would be refused, without making it: for the buttons of the pages (they are disabled, with
    /// the reason). <paramref name="change"/> is one of the methods above, called on this directory.
    /// </summary>
    public async Task<string?> WhyRefusedAsync(Func<AdminDirectory, Task<DirectoryResult>> change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);

        _dryRun = true;
        try
        {
            var result = await change(this).ConfigureAwait(false);
            return result.Succeeded ? null : result.Error;
        }
        finally
        {
            _dryRun = false;
        }
    }

    private bool _dryRun;

    /// <summary>Runs <paramref name="change"/> in a transaction, and keeps it only when somebody can still administer.</summary>
    private async Task<DirectoryResult> ChangeAsync(Func<Task> change, CancellationToken cancellationToken)
    {
        await Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var before = await CountAdministratorsAsync(cancellationToken).ConfigureAwait(false);
            await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await change().ConfigureAwait(false);
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
                // Refused only when the change itself leaves nobody; a system that already had nobody (before the
                // first administrator exists) is not blocked from getting one.
                if (before > 0 && await CountAdministratorsAsync(cancellationToken).ConfigureAwait(false) == 0)
                {
                    await transaction.RollbackAsync(cancellationToken).ConfigureAwait(false);
                    db.ChangeTracker.Clear();
                    return DirectoryResult.Refused(DirectoryResult.LastAdministratorError);
                }

                if (_dryRun)
                {
                    await transaction.RollbackAsync(cancellationToken).ConfigureAwait(false);
                    db.ChangeTracker.Clear();
                    return DirectoryResult.Ok;
                }

                await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                await TellAsync().ConfigureAwait(false);
                return DirectoryResult.Ok;
            }
            catch
            {
                db.ChangeTracker.Clear();
                throw;
            }
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>Tells those who keep a picture of the users and teams (the sign-in of routes) that it changed.</summary>
    private Task TellAsync() => _dryRun || notifier is null ? Task.CompletedTask : notifier.NotifyAsync();

    private static string? ValidateTeamName(string name)
    {
        var trimmed = name?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
        {
            return "Enter a name for the team.";
        }

        if (trimmed.Length > Team.MaxNameLength)
        {
            return "Use at most 64 characters for the name.";
        }

        return trimmed.Any(char.IsControl) ? "The name may not contain control characters." : null;
    }

    private Task<string> RoleIdAsync(CancellationToken cancellationToken) => EnsureRoleCoreAsync(grantExistingUsers: false, cancellationToken);
}
