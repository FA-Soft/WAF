using Microsoft.AspNetCore.Http;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;

namespace FASoft.Waf.Web;

/// <summary>
/// The users and teams that routes name for their sign-in (<see cref="RouteAccessOptions"/>): where a name is used, and
/// renaming it everywhere, so a renamed user or team keeps its access.
/// </summary>
public static class RouteAccessNames
{
    /// <summary>The routes (enabled sign-in or not) that name <paramref name="name"/> as a user, or as a team.</summary>
    public static IReadOnlyList<string> RoutesUsing(GatewayConfiguration configuration, bool team, string name)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(name);

        return [.. configuration.Routes.Where(r => Names(r.Access, team).Contains(name, StringComparer.OrdinalIgnoreCase)).Select(r => r.Name)];
    }

    /// <summary>Replaces <paramref name="oldName"/> with <paramref name="newName"/> on every route; returns the routes changed.</summary>
    public static IReadOnlyList<string> Rename(GatewayConfiguration configuration, bool team, string oldName, string newName)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(oldName);
        ArgumentNullException.ThrowIfNull(newName);

        var changed = new List<string>();
        foreach (var route in configuration.Routes)
        {
            var names = Names(route.Access, team);
            var index = names.ToList().FindIndex(n => string.Equals(n, oldName, StringComparison.OrdinalIgnoreCase));
            if (index < 0)
            {
                continue;
            }

            names[index] = newName;
            // A route that names the new name already: the list keeps it once.
            for (var i = names.Count - 1; i >= 0; i--)
            {
                if (i != index && string.Equals(names[i], newName, StringComparison.OrdinalIgnoreCase))
                {
                    names.RemoveAt(i);
                    if (i < index)
                    {
                        index--;
                    }
                }
            }

            changed.Add(route.Name);
        }

        return changed;
    }

    /// <summary>
    /// Renames a user or team on the routes that name it, as one new configuration version. Returns the routes changed
    /// (none when no route names it) and the errors when the new version could not be activated.
    /// </summary>
    public static async Task<(IReadOnlyList<string> Routes, IReadOnlyList<string> Errors)> RenameInRoutesAsync(
        IGatewayConfigurationService configurations, HttpContext? context, bool team, string oldName, string newName)
    {
        ArgumentNullException.ThrowIfNull(configurations);

        var active = await configurations.GetActiveAsync(CancellationToken.None).ConfigureAwait(false);
        if (active is null || string.Equals(oldName, newName, StringComparison.Ordinal))
        {
            return ([], []);
        }

        var configuration = ConfigurationEditing.Clone(active.Configuration);
        var changed = Rename(configuration, team, oldName, newName);
        if (changed.Count == 0)
        {
            return ([], []);
        }

        var result = await configurations.ActivateIfCurrentAsync(
            active.Version, configuration, AdminActor.From(context),
            $"{(team ? "Team" : "User")} '{oldName}' renamed to '{newName}' on the sign-in of: {string.Join(", ", changed)}.", CancellationToken.None).ConfigureAwait(false);
        return result.Succeeded ? (changed, []) : ([], result.Errors);
    }

    /// <summary>
    /// Names of <paramref name="access"/> that no user (or team) has, for the warnings of the editor and the import.
    /// Comparison ignores case, like user and team names do.
    /// </summary>
    public static IReadOnlyList<string> Unknown(RouteAccessOptions access, IEnumerable<string> users, IEnumerable<string> teams)
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(users);
        ArgumentNullException.ThrowIfNull(teams);

        var knownUsers = users.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var knownTeams = teams.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. access.Users.Where(u => !knownUsers.Contains(u)), .. access.Teams.Where(t => !knownTeams.Contains(t))];
    }

    private static IList<string> Names(RouteAccessOptions access, bool team) => team ? access.Teams : access.Users;
}
