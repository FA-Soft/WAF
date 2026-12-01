using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>Protecting a route with a sign-in: the editor, the list, the preset, renaming, the import and the tester.</summary>
public sealed partial class RouteSignInUiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Gateway : AdminGateway
    {
        public async Task<string> CreateUserAsync(string name)
        {
            await using var scope = App.Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            var user = new IdentityUser(name);
            Assert.True((await users.CreateAsync(user, "an unrelated set of words")).Succeeded);
            return user.Id;
        }

        public async Task<Guid> CreateTeamAsync(string name, params string[] members)
        {
            await using var scope = App.Services.CreateAsyncScope();
            var (result, id) = await scope.ServiceProvider.GetRequiredService<AdminDirectory>().CreateTeamAsync(name, null, administrator: false, members, Ct);
            Assert.True(result.Succeeded);
            return id!.Value;
        }

        public async Task<FASoft.Waf.Core.Routing.ProxyRouteOptions?> RouteAsync(string name) =>
            (await Store.GetLatestAsync(Ct))!.Configuration.Routes.FirstOrDefault(r => r.Name == name);

        /// <summary>
        /// Posts the route editor like a browser: the form's own fields (with what <paramref name="change"/> sets), and
        /// the ticked users and teams as repeated fields. Returns the page the browser ends on.
        /// </summary>
        public async Task<string> SaveRouteAsync(string path, Action<Dictionary<string, string>> change, string[]? users = null, string[]? teams = null)
        {
            var page = await GetPageAsync(path);
            var fields = ScrapeForm(page, "route-edit");
            change(fields);
            var body = fields.Select(f => new KeyValuePair<string, string>(f.Key, f.Value)).ToList();
            body.Add(new("__RequestVerificationToken", AntiforgeryPattern().Match(page).Groups["token"].Value));
            body.Add(new("_handler", "route-edit"));
            body.AddRange((users ?? []).Select(u => new KeyValuePair<string, string>("AccessUsers", u)));
            body.AddRange((teams ?? []).Select(t => new KeyValuePair<string, string>("AccessTeams", t)));
            using var content = new FormUrlEncodedContent(body);
            using var response = await Admin.PostAsync(new Uri($"http://127.0.0.1:{AdminPort}{path}"), content, Ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await response.Content.ReadAsStringAsync(Ct);
        }
    }

    private static Action<Dictionary<string, string>> NewRoute(string name, int port, Action<Dictionary<string, string>>? more = null) => fields =>
    {
        fields["Model.Name"] = name;
        fields["Model.Enabled"] = "true";
        fields["Model.PathPrefix"] = "/admin";
        fields["Model.Destinations"] = $"http://127.0.0.1:{port}";
        fields["Model.AccessEnabled"] = "true";
        more?.Invoke(fields);
    };

    [Fact]
    public async Task A_route_gets_a_sign_in_for_users_and_teams_and_the_list_and_the_editor_show_it()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await gateway.CreateUserAsync("anna");
        await gateway.CreateUserAsync("bob");
        await gateway.CreateTeamAsync("Operations");

        var editor = await gateway.GetPageAsync("/routes/new");
        Assert.Contains("id=\"access-enabled\"", editor, StringComparison.Ordinal);
        Assert.Contains("name=\"AccessUsers\" value=\"anna\"", editor, StringComparison.Ordinal);
        Assert.Contains("name=\"AccessTeams\" value=\"Operations\"", editor, StringComparison.Ordinal);

        var saved = await gateway.SaveRouteAsync("/routes/new", NewRoute("admin", gateway.A.Port, f => { f["Model.AccessIdleMinutes"] = "10"; f["Model.AccessMaxHours"] = "4"; }),
            users: ["anna", "bob"], teams: ["Operations"]);
        Assert.Contains("Route &#x27;admin&#x27; added", saved.Replace("&#39;", "&#x27;", StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.Contains("Sign-in: anna, bob, Operations (team); ends after 10 minutes without requests or 4 hours after signing in", saved, StringComparison.Ordinal);
        Assert.Contains("route-lock", saved, StringComparison.Ordinal);

        var route = (await gateway.RouteAsync("admin"))!;
        Assert.True(route.Access.Enabled);
        Assert.Equal(["anna", "bob"], route.Access.Users);
        Assert.Equal(["Operations"], route.Access.Teams);
        Assert.Equal((10, 4), (route.Access.IdleMinutes, route.Access.MaxHours));

        // Opened again, the editor shows what was chosen, and no warning: all of them exist.
        var again = await gateway.GetPageAsync("/routes/admin/edit");
        Assert.Matches("""name="AccessUsers" value="anna" checked""", again);
        Assert.DoesNotContain("id=\"access-unknown\"", again, StringComparison.Ordinal);

        // A route that is not protected shows no lock.
        Assert.Null((await gateway.RouteAsync("nope")));
    }

    [Fact]
    public async Task The_editor_asks_for_somebody_and_for_a_limit_and_keeps_the_ranges()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await gateway.CreateUserAsync("anna");

        var nobody = await gateway.SaveRouteAsync("/routes/new", NewRoute("admin", gateway.A.Port));
        Assert.Contains("Choose at least one user or team", nobody, StringComparison.Ordinal);
        Assert.Null(await gateway.RouteAsync("admin"));

        var noLimit = await gateway.SaveRouteAsync("/routes/new", NewRoute("admin", gateway.A.Port, f => { f["Model.AccessIdleMinutes"] = string.Empty; f["Model.AccessMaxHours"] = string.Empty; }), users: ["anna"]);
        Assert.Contains("Set the idle time, the maximum open time or both.", noLimit, StringComparison.Ordinal);

        var tooLong = await gateway.SaveRouteAsync("/routes/new", NewRoute("admin", gateway.A.Port, f => { f["Model.AccessIdleMinutes"] = "61"; f["Model.AccessMaxHours"] = "13"; }), users: ["anna"]);
        Assert.Contains("Use a value between 1 and 60 minutes", tooLong, StringComparison.Ordinal);
        Assert.Contains("Use a value between 1 and 12 hours", tooLong, StringComparison.Ordinal);
        Assert.Null(await gateway.RouteAsync("admin"));

        // The defaults: five minutes of idle time and no fixed period.
        await gateway.SaveRouteAsync("/routes/new", NewRoute("admin", gateway.A.Port), users: ["anna"]);
        var route = (await gateway.RouteAsync("admin"))!;
        Assert.Equal((5, 0), (route.Access.IdleMinutes, route.Access.MaxHours));

        // A fixed period without an idle limit.
        await gateway.SaveRouteAsync("/routes/admin/edit", f => { f["Model.AccessIdleMinutes"] = string.Empty; f["Model.AccessMaxHours"] = "3"; }, users: ["anna"]);
        route = (await gateway.RouteAsync("admin"))!;
        Assert.Equal((0, 3), (route.Access.IdleMinutes, route.Access.MaxHours));
        Assert.Contains("ends after 3 hours after signing in", await gateway.GetPageAsync("/routes"), StringComparison.Ordinal);

        // Switched off: public again (the names stay for later).
        await gateway.SaveRouteAsync("/routes/admin/edit", f => f.Remove("Model.AccessEnabled"), users: ["anna"]);
        Assert.False((await gateway.RouteAsync("admin"))!.Access.Enabled);
        Assert.DoesNotContain("route-lock", await gateway.GetPageAsync("/routes"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Names_that_do_not_exist_are_kept_with_a_warning_and_give_nobody_access()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await gateway.CreateUserAsync("anna");

        // The editor only offers existing names, but a configuration can name others (an import, a restore): kept.
        await gateway.SaveRouteAsync("/routes/new", NewRoute("admin", gateway.A.Port), users: ["anna", "ghost"], teams: ["Phantoms"]);
        var editor = await gateway.GetPageAsync("/routes/admin/edit");
        Assert.Contains("id=\"access-unknown\"", editor, StringComparison.Ordinal);
        Assert.Contains("ghost, Phantoms", editor, StringComparison.Ordinal);
        Assert.Matches("""name="AccessUsers" value="ghost" checked""", editor); // it can be unticked

        // The import preview of such a file names them too.
        var json = $$"""
            { "Routes": [ { "Name": "admin", "Match": { "PathPrefix": "/admin" }, "Destinations": [ { "Address": "127.0.0.1", "Port": {{gateway.A.Port}} } ],
              "Access": { "Enabled": true, "Users": [ "anna", "nobody-here" ], "Teams": [ "Phantoms" ], "IdleMinutes": 5, "MaxHours": 0 } } ] }
            """;
        var preview = await gateway.PostAsync("/import", "import-config", new() { ["Model.Json"] = json, ["Model.Command"] = "preview" });
        Assert.Contains("id=\"unknown-access\"", preview, StringComparison.Ordinal);
        Assert.Contains("nobody-here, Phantoms", preview, StringComparison.Ordinal);
        Assert.DoesNotContain(", anna", preview.Split("id=\"unknown-access\"")[1].Split("</div>")[0], StringComparison.Ordinal); // anna exists
    }

    [Fact]
    public async Task Renaming_a_team_or_user_follows_on_the_routes_and_deleting_one_that_a_route_names_needs_a_confirmation()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await gateway.CreateUserAsync("anna");
        var anna = (await gateway.GetPageAsync("/users")) is { } users ? UserLinkPattern().Matches(users).Select(m => m.Groups["id"].Value).ToList() : [];
        var team = await gateway.CreateTeamAsync("Operations");
        await gateway.SaveRouteAsync("/routes/new", NewRoute("admin", gateway.A.Port), users: ["anna"], teams: ["Operations"]);
        var versionBefore = (await gateway.Store.GetLatestAsync(Ct))!.Version;

        // The team is renamed: the route follows, in one new version.
        var renamed = await gateway.PostAsync($"/teams/{team}", "team-details", new() { ["Details.Name"] = "Ops", ["Details.Description"] = string.Empty });
        Assert.Contains("Saved.", renamed, StringComparison.Ordinal);
        Assert.Equal(["Ops"], (await gateway.RouteAsync("admin"))!.Access.Teams);
        Assert.Equal(versionBefore + 1, (await gateway.Store.GetLatestAsync(Ct))!.Version);

        // The user is renamed too.
        var annaId = anna.First(id => id != string.Empty && !id.Contains("new", StringComparison.Ordinal));
        _ = annaId;
        await using (var scope = gateway.App.Services.CreateAsyncScope())
        {
            var found = await scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>().FindByNameAsync("anna");
            var rename = await gateway.PostAsync($"/users/{found!.Id}", "user-details", new() { ["Details.UserName"] = "anna.devries", ["Details.Email"] = string.Empty });
            Assert.Contains("Saved.", rename, StringComparison.Ordinal);
            Assert.Equal(["anna.devries"], (await gateway.RouteAsync("admin"))!.Access.Users);

            // Deleting a team that a route names: said on the page, and only with the box ticked.
            var page = await gateway.GetPageAsync($"/teams/{team}");
            Assert.Contains("id=\"used-on-routes\"", page, StringComparison.Ordinal);
            Assert.Contains("admin", page, StringComparison.Ordinal);
            var refused = await gateway.PostAsync($"/teams/{team}", "delete-team", []);
            Assert.Contains("Tick the box to confirm", refused, StringComparison.Ordinal);
            Assert.Contains("Ops", await gateway.GetPageAsync("/teams"), StringComparison.Ordinal);

            var deleted = await gateway.PostAsync($"/teams/{team}", "delete-team", new() { ["ConfirmUsage"] = "true" });
            Assert.Contains("deleted", deleted, StringComparison.Ordinal);
        }

        // The name stays on the route (and grants nobody anything): a new team of that name would get the access back.
        Assert.Equal(["Ops"], (await gateway.RouteAsync("admin"))!.Access.Teams);
        Assert.Contains("id=\"access-unknown\"", await gateway.GetPageAsync("/routes/admin/edit"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_preset_makes_a_protected_route_for_a_path_and_the_tester_says_it_needs_a_sign_in()
    {
        await using var gateway = new Gateway();
        await gateway.InitializeAsync();
        await gateway.CreateUserAsync("anna");
        await gateway.SaveRouteAsync("/routes/new", f =>
        {
            f["Model.Name"] = "website";
            f["Model.Enabled"] = "true";
            f["Model.Hosts"] = "www.example.com";
            f["Model.PathPrefix"] = "/";
            f["Model.Destinations"] = $"http://127.0.0.1:{gateway.A.Port}";
        });

        var page = await gateway.GetPageAsync("/presets/protect-path");
        Assert.Contains("Protect a path with a sign-in", page, StringComparison.Ordinal);
        Assert.Contains("<option value=\"website\">website</option>", page, StringComparison.Ordinal);

        var fields = new Dictionary<string, string>
        {
            ["Model.Command"] = "preview", ["Model.PathPrefix"] = "/admin", ["Model.SourceRoute"] = "website",
            ["Model.AccessUsers"] = "anna", ["Model.AccessTeams"] = string.Empty, ["Model.AccessIdleMinutes"] = "15", ["Model.AccessMaxHours"] = "8",
        };
        var preview = await gateway.PostAsync("/presets/protect-path", "preset-apply", new(fields));
        Assert.Contains("website-admin", preview, StringComparison.Ordinal);
        var tag = TagPattern().Match(preview).Groups["tag"].Value;
        Assert.NotEmpty(tag);

        fields["Model.Command"] = "apply";
        fields["Model.PreviewTag"] = tag;
        await gateway.PostAsync("/presets/protect-path", "preset-apply", fields);

        var added = (await gateway.RouteAsync("website-admin"))!;
        Assert.Equal("/admin", added.Match.PathPrefix);
        Assert.Equal(["www.example.com"], added.Match.Hosts);
        Assert.True(added.Access.Enabled);
        Assert.Equal(["anna"], added.Access.Users);
        Assert.Equal((15, 8), (added.Access.IdleMinutes, added.Access.MaxHours));
        Assert.False((await gateway.RouteAsync("website"))!.Access.Enabled);

        var tested = await gateway.PostAsync("/test-request", "test-request", new()
        {
            ["Model.Method"] = "GET", ["Model.Host"] = "www.example.com", ["Model.Path"] = "/admin", ["Model.ClientIp"] = "203.0.113.10", ["Model.Route"] = "website-admin",
        });
        Assert.Contains("needs a sign-in", tested, StringComparison.Ordinal);
        Assert.Contains("Sign-in: anna", tested, StringComparison.Ordinal);

        var plain = await gateway.PostAsync("/test-request", "test-request", new()
        {
            ["Model.Method"] = "GET", ["Model.Host"] = "www.example.com", ["Model.Path"] = "/", ["Model.ClientIp"] = "203.0.113.10", ["Model.Route"] = "website",
        });
        Assert.DoesNotContain("needs a sign-in", plain, StringComparison.Ordinal);

        // The change is in the history, like every change.
        var version = (await gateway.Store.GetLatestAsync(Ct))!.Version;
        var change = await gateway.GetPageAsync($"/history/{version}");
        Assert.Contains("website-admin", change, StringComparison.Ordinal);
        Assert.Contains("Sign-in: anna", change, StringComparison.Ordinal);
    }

    [GeneratedRegex("""name="__RequestVerificationToken" value="(?<token>[^"]+)""")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex("""name="Model.PreviewTag" value="(?<tag>[^"]*)""")]
    private static partial Regex TagPattern();

    [GeneratedRegex(""""href="users/(?<id>[^"]+)" title="Edit"""")]
    private static partial Regex UserLinkPattern();
}
