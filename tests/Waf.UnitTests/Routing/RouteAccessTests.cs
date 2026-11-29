using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Web;

namespace FASoft.Waf.UnitTests.Routing;

/// <summary>The sign-in of a route: its settings, the validation, the form, the JSON and the preset.</summary>
public sealed class RouteAccessTests
{
    private static ProxyRouteOptions Route(Action<RouteAccessOptions>? access = null, string name = "admin")
    {
        var route = new ProxyRouteOptions { Name = name };
        route.Match.PathPrefix = "/admin";
        route.Destinations.Add(new ProxyDestinationOptions { Address = "10.0.0.5", Port = 8080 });
        route.Access.Enabled = true;
        route.Access.Users.Add("anna");
        access?.Invoke(route.Access);
        return route;
    }

    private static IReadOnlyList<string> Errors(ProxyRouteOptions route) => ProxyRouteValidator.Validate([route]);

    [Fact]
    public void A_route_is_public_by_default_and_a_sign_in_starts_with_five_minutes_idle()
    {
        var route = new ProxyRouteOptions();
        Assert.False(route.Access.Enabled);
        Assert.Equal(5, route.Access.IdleMinutes);
        Assert.Equal(0, route.Access.MaxHours);
        Assert.Empty(Errors(Route()));
    }

    [Theory]
    [InlineData(1, 0, true)]
    [InlineData(60, 0, true)]
    [InlineData(61, 0, false)]
    [InlineData(-1, 0, false)]
    [InlineData(0, 1, true)]
    [InlineData(0, 12, true)]
    [InlineData(0, 13, false)]
    [InlineData(0, -1, false)]
    [InlineData(5, 4, true)]
    [InlineData(0, 0, false)]
    public void The_idle_time_and_the_maximum_open_time_have_their_ranges_and_one_is_needed(int idle, int hours, bool valid)
    {
        var route = Route(a => (a.IdleMinutes, a.MaxHours) = (idle, hours));
        Assert.Equal(valid, Errors(route).Count == 0);
    }

    [Fact]
    public void A_sign_in_needs_a_user_or_a_team()
    {
        Assert.Contains("at least one user or team", Assert.Single(Errors(Route(a => a.Users.Clear()))), StringComparison.Ordinal);
        Assert.Empty(Errors(Route(a => { a.Users.Clear(); a.Teams.Add("Operations"); })));

        // Switched off, nothing is needed: the route is public.
        Assert.Empty(Errors(Route(a => { a.Enabled = false; a.Users.Clear(); })));
    }

    [Fact]
    public void Names_must_be_one_line_of_at_most_64_characters()
    {
        Assert.Single(Errors(Route(a => a.Users.Add(new string('x', 65)))));
        Assert.Single(Errors(Route(a => a.Teams.Add("two" + Environment.NewLine + "lines"))));
        Assert.Single(Errors(Route(a => a.Users.Add(" "))));
        Assert.Empty(Errors(Route(a => a.Users.Add(new string('x', 64)))));
    }

    [Fact]
    public void The_settings_survive_the_json_and_a_copy_also_for_a_fixed_period_without_idle_limit()
    {
        var configuration = new GatewayConfiguration();
        configuration.Routes.Add(Route(a => { a.Teams.Add("Operations"); a.IdleMinutes = 0; a.MaxHours = 4; }));
        configuration.Routes.Add(Route(a => (a.IdleMinutes, a.MaxHours) = (10, 8), "other"));
        configuration.Routes.Add(new ProxyRouteOptions { Name = "public" });

        var parsed = GatewayConfigurationJson.Parse(GatewayConfigurationJson.Serialize(configuration));
        var routes = parsed.Configuration!.Routes;
        Assert.DoesNotContain(parsed.Errors, e => e.Contains("Access", StringComparison.OrdinalIgnoreCase));
        Assert.True(routes[0].Access.Enabled);
        Assert.Equal(["anna"], routes[0].Access.Users);
        Assert.Equal(["Operations"], routes[0].Access.Teams);
        Assert.Equal(0, routes[0].Access.IdleMinutes);
        Assert.Equal(4, routes[0].Access.MaxHours);
        Assert.Equal((10, 8), (routes[1].Access.IdleMinutes, routes[1].Access.MaxHours));
        Assert.False(routes[2].Access.Enabled);

        var copy = ConfigurationEditing.Clone(configuration);
        Assert.Equal(0, copy.Routes[0].Access.IdleMinutes);
        Assert.Equal(4, copy.Routes[0].Access.MaxHours);
    }

    [Fact]
    public void A_configuration_without_the_sign_in_still_reads_and_the_route_is_public()
    {
        var json = """{ "Routes": [ { "Name": "site", "Match": { "PathPrefix": "/" }, "Destinations": [ { "Address": "10.0.0.5", "Port": 80 } ] } ] }""";
        var parsed = GatewayConfigurationJson.Parse(json);
        Assert.False(parsed.Configuration!.Routes[0].Access.Enabled);
        Assert.Equal(5, parsed.Configuration.Routes[0].Access.IdleMinutes);
    }

    [Fact]
    public void The_form_maps_the_sign_in_both_ways_and_asks_for_what_is_missing()
    {
        var route = Route(a => { a.Teams.Add("Operations"); a.IdleMinutes = 10; a.MaxHours = 6; });
        var model = RouteFormModel.FromRoute(route, 1);
        Assert.True(model.AccessEnabled);
        Assert.Equal(["anna"], model.AccessUsers);
        Assert.Equal(["Operations"], model.AccessTeams);
        Assert.Equal((10, 6), (model.AccessIdleMinutes, model.AccessMaxHours));

        var back = model.ToRoute();
        Assert.True(back.Access.Enabled);
        Assert.Equal(["anna"], back.Access.Users);
        Assert.Equal(["Operations"], back.Access.Teams);
        Assert.Equal((10, 6), (back.Access.IdleMinutes, back.Access.MaxHours));

        model.AccessUsers = [" anna ", "ANNA", "bob"];
        Assert.Equal(["anna", "bob"], model.ToRoute().Access.Users); // trimmed, once each

        model.AccessUsers = [];
        model.AccessTeams = [];
        model.AccessIdleMinutes = null;
        model.AccessMaxHours = null;
        var messages = model.Validate(new(model)).Select(r => r.ErrorMessage).ToList();
        Assert.Contains(messages, m => m!.Contains("at least one user or team", StringComparison.Ordinal));
        Assert.Contains(messages, m => m!.Contains("idle time", StringComparison.Ordinal));

        model.AccessEnabled = false; // public: nothing is asked
        Assert.DoesNotContain(model.Validate(new(model)), r => r.MemberNames.Contains(nameof(RouteFormModel.AccessEnabled)));
    }

    [Fact]
    public void Renaming_a_user_or_team_follows_on_every_route_that_names_it_and_only_there()
    {
        var configuration = new GatewayConfiguration();
        configuration.Routes.Add(Route(a => a.Teams.Add("Operations"), "one"));
        configuration.Routes.Add(Route(a => { a.Users.Clear(); a.Teams.Add("operations"); a.Teams.Add("Support"); }, "two"));
        configuration.Routes.Add(Route(a => a.Users.Add("operations"), "three")); // a user of that name, not the team

        Assert.Equal(["one", "two"], RouteAccessNames.RoutesUsing(configuration, team: true, "Operations"));
        Assert.Equal(["three"], RouteAccessNames.RoutesUsing(configuration, team: false, "operations"));

        Assert.Equal(["one", "two"], RouteAccessNames.Rename(configuration, team: true, "Operations", "Ops"));
        Assert.Equal(["Ops"], configuration.Routes[0].Access.Teams);
        Assert.Equal(["Ops", "Support"], configuration.Routes[1].Access.Teams);
        Assert.Equal(["anna", "operations"], configuration.Routes[2].Access.Users);
        Assert.Empty(RouteAccessNames.Rename(configuration, team: true, "Nobody", "Else"));
    }

    [Fact]
    public void Names_that_nobody_has_are_found_ignoring_case()
    {
        var access = new RouteAccessOptions { Enabled = true };
        access.Users.Add("Anna");
        access.Users.Add("ghost");
        access.Teams.Add("OPERATIONS");
        access.Teams.Add("gone");

        Assert.Equal(["ghost", "gone"], RouteAccessNames.Unknown(access, ["anna", "bob"], ["Operations"]));
        Assert.Empty(RouteAccessNames.Unknown(new RouteAccessOptions(), [], []));
    }

    [Fact]
    public void The_description_names_who_and_how_long()
    {
        var route = Route(a => { a.Teams.Add("Operations"); a.IdleMinutes = 5; a.MaxHours = 4; });
        Assert.Equal("Sign-in: anna, Operations (team); ends after 5 minutes without requests or 4 hours after signing in", Describe.Access(route.Access));

        route.Access.IdleMinutes = 1;
        route.Access.MaxHours = 0;
        Assert.Equal("Sign-in: anna, Operations (team); ends after 1 minute without requests", Describe.Access(route.Access));
    }

    [Fact]
    public void The_request_tester_says_that_the_route_needs_a_sign_in()
    {
        var engine = FASoft.Waf.Engine.WafEngine.Build(new GatewayConfiguration());
        var model = new TestRequestModel { Route = "admin", Path = "/admin" };

        var plain = RequestTester.Run(engine, model);
        Assert.Contains("would be forwarded", plain.Summary, StringComparison.Ordinal);

        var protectedRoute = RequestTester.Run(engine, model, Route().Access);
        Assert.False(protectedRoute.Blocked);
        Assert.Contains("needs a sign-in", protectedRoute.Summary, StringComparison.Ordinal);
        Assert.Contains(protectedRoute.Details, d => d.StartsWith("Sign-in: anna", StringComparison.Ordinal));

        Assert.DoesNotContain("needs a sign-in", RequestTester.Run(engine, new TestRequestModel { Route = null }, Route().Access).Summary, StringComparison.Ordinal);
    }

    [Fact]
    public void The_preset_adds_a_protected_route_with_the_hosts_and_backends_of_the_chosen_one_and_does_nothing_twice()
    {
        var preset = Presets.Find("protect-path")!;
        var configuration = new GatewayConfiguration();
        var source = new ProxyRouteOptions { Name = "website" };
        source.Match.Hosts.Add("www.example.com");
        source.Match.PathPrefix = "/";
        source.Destinations.Add(new ProxyDestinationOptions { Address = "10.0.0.5", Port = 8080 });
        source.Destinations.Add(new ProxyDestinationOptions { Address = "10.0.0.6", Port = 8080, Failover = 1 });
        source.PreserveHost = false;
        configuration.Routes.Add(source);

        var model = Presets.NewModel(preset, ["website"]);
        Assert.Equal("/admin", model.PathPrefix);
        Assert.NotEmpty(preset.Apply(model, configuration)); // no route chosen, nobody named: said so

        model.SourceRoute = "website";
        model.AccessUsers = "anna" + Environment.NewLine + "bob";
        model.AccessTeams = "Operations";
        model.AccessIdleMinutes = 10;
        model.AccessMaxHours = 4;
        Assert.Empty(preset.Apply(model, configuration));

        Assert.Equal(["website", "website-admin"], configuration.Routes.Select(r => r.Name));
        var added = configuration.Routes[1];
        Assert.Equal("/admin", added.Match.PathPrefix);
        Assert.Equal(["www.example.com"], added.Match.Hosts);
        Assert.Equal(2, added.Destinations.Count);
        Assert.True(added.Destinations[1].IsFailover);
        Assert.False(added.PreserveHost);
        Assert.True(added.Access.Enabled);
        Assert.Equal(["anna", "bob"], added.Access.Users);
        Assert.Equal(["Operations"], added.Access.Teams);
        Assert.Equal((10, 4), (added.Access.IdleMinutes, added.Access.MaxHours));
        Assert.False(configuration.Routes[0].Access.Enabled); // the public route is as it was
        Assert.DoesNotContain(GatewayConfigurationValidator.Validate(configuration), e => e.Contains("website-admin", StringComparison.Ordinal));

        // Again: the same route is replaced, not added twice.
        Assert.Empty(preset.Apply(model, configuration));
        Assert.Equal(2, configuration.Routes.Count);
    }

    [Theory]
    [InlineData("/admin", "website", "website-admin")]
    [InlineData("/", "website", "website-protected")]
    [InlineData("/Admin/Settings", "shop", "shop-admin-settings")]
    public void The_protected_route_is_named_after_the_route_and_the_path(string path, string source, string expected) =>
        Assert.Equal(expected, Presets.ProtectedRouteName(source, path));
}
