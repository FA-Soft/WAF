using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine;
using FASoft.Waf.Proxy;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Routing;

/// <summary>The sessions of protected routes: the idle time, the maximum open time, and what ends a session.</summary>
public sealed class RouteAccessSessionTests
{
    private readonly ManualTimeProvider _time = new();

    /// <summary>A directory that allows what the test says.</summary>
    private sealed class Directory : IRouteAccessDirectory
    {
        public bool Allow { get; set; } = true;

        public bool IsReady => true;

        public bool Allows(string userId, string securityStamp, RouteAccessPolicy policy) => Allow && securityStamp == "stamp";
    }

    private readonly Directory _directory = new();

    private static RouteAccessPolicy Policy(int idle = 5, int hours = 0, string route = "admin") =>
        new(route, ["anna"], [], idle, hours, "/admin");

    /// <summary>A session with the limits the visitor chose on the sign-in page.</summary>
    private (RouteAccessSessions Sessions, string Token) Start(string route = "admin", string stamp = "stamp", int idle = 5, int hours = 0)
    {
        var sessions = new RouteAccessSessions(_time);
        return (sessions, sessions.Start(route, "user-1", stamp, idle, hours));
    }

    [Fact]
    public void A_session_lasts_while_it_is_used_and_ends_after_the_idle_time_without_requests()
    {
        var (sessions, token) = Start();
        var policy = Policy(idle: 5);

        // Used every four minutes for an hour: still open (each request renews the idle time).
        for (var i = 0; i < 15; i++)
        {
            _time.Advance(TimeSpan.FromMinutes(4));
            Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(token, policy, _directory));
        }

        // Five minutes of silence is still within; a second more is not.
        _time.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(token, policy, _directory));
        _time.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        Assert.Equal(RouteAccessCheck.Expired, sessions.Touch(token, policy, _directory));
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch(token, policy, _directory)); // gone for good
    }

    [Fact]
    public void A_fixed_period_ends_the_session_however_active_it_is_and_whichever_limit_comes_first_wins()
    {
        var (sessions, token) = Start(idle: 5, hours: 1);
        var policy = Policy();
        for (var minute = 0; minute < 59; minute++)
        {
            _time.Advance(TimeSpan.FromMinutes(1));
            Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(token, policy, _directory));
        }

        _time.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));
        Assert.Equal(RouteAccessCheck.Expired, sessions.Touch(token, policy, _directory));

        // A fixed period without idle limit: silence does not end it, the period does.
        var (fixedSessions, fixedToken) = Start(idle: 0, hours: 2);
        var fixedOnly = Policy();
        _time.Advance(TimeSpan.FromMinutes(110));
        Assert.Equal(RouteAccessCheck.Valid, fixedSessions.Touch(fixedToken, fixedOnly, _directory));
        _time.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(RouteAccessCheck.Expired, fixedSessions.Touch(fixedToken, fixedOnly, _directory));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(60)]
    public void The_idle_time_works_at_its_bounds(int minutes)
    {
        var (sessions, token) = Start(idle: minutes);
        var policy = Policy();
        _time.Advance(TimeSpan.FromMinutes(minutes));
        Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(token, policy, _directory));
        _time.Advance(TimeSpan.FromMinutes(minutes) + TimeSpan.FromMilliseconds(1));
        Assert.Equal(RouteAccessCheck.Expired, sessions.Touch(token, policy, _directory));
    }

    [Fact]
    public void The_limits_the_visitor_chose_count_not_the_defaults_of_the_route()
    {
        // The route offers 5 minutes; the visitor chose 30.
        var (sessions, token) = Start(idle: 30);
        _time.Advance(TimeSpan.FromMinutes(20));
        Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(token, Policy(idle: 5), _directory));
        _time.Advance(TimeSpan.FromMinutes(30) + TimeSpan.FromSeconds(1));
        Assert.Equal(RouteAccessCheck.Expired, sessions.Touch(token, Policy(idle: 5), _directory));
    }

    [Theory]
    [InlineData(5, 0, true)]
    [InlineData(1, 0, true)]
    [InlineData(60, 12, true)]
    [InlineData(0, 1, true)]
    [InlineData(0, 0, false)]
    [InlineData(61, 0, false)]
    [InlineData(0, 13, false)]
    [InlineData(-1, 2, false)]
    public void A_visitor_chooses_idle_minutes_maximum_hours_or_both_within_the_ranges(int idle, int hours, bool valid)
    {
        Assert.Equal(valid, RouteAccessSessions.AreValidLimits(idle, hours));
        var sessions = new RouteAccessSessions(_time);
        if (valid)
        {
            Assert.NotEmpty(sessions.Start("admin", "user-1", "stamp", idle, hours));
        }
        else
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => sessions.Start("admin", "user-1", "stamp", idle, hours));
        }
    }

    [Fact]
    public void A_session_of_one_route_does_not_open_another_and_a_refused_user_loses_it()
    {
        var (sessions, token) = Start(route: "admin");
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch(token, Policy(route: "settings"), _directory));
        Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(token, Policy(), _directory));

        _directory.Allow = false; // removed from the team, deleted, no longer named
        Assert.Equal(RouteAccessCheck.Refused, sessions.Touch(token, Policy(), _directory));
        _directory.Allow = true;
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch(token, Policy(), _directory)); // does not come back
    }

    [Fact]
    public void A_new_security_stamp_ends_the_session_and_sign_out_and_ending_a_user_do_too()
    {
        var (sessions, old) = Start(stamp: "old stamp");
        Assert.Equal(RouteAccessCheck.Refused, sessions.Touch(old, Policy(), _directory));

        var token = sessions.Start("admin", "user-1", "stamp", 5, 0);
        sessions.End(token);
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch(token, Policy(), _directory));

        var a = sessions.Start("admin", "user-1", "stamp", 5, 0);
        var b = sessions.Start("settings", "user-1", "stamp", 5, 0);
        var other = sessions.Start("admin", "user-2", "stamp", 5, 0);
        sessions.EndUser("user-1");
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch(a, Policy(), _directory));
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch(b, Policy(route: "settings"), _directory));
        Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(other, Policy(), _directory));
    }

    [Fact]
    public void The_open_sessions_are_listed_with_when_they_end_and_can_be_closed_one_a_users_own_or_all_of_a_route()
    {
        var sessions = new RouteAccessSessions(_time);
        var start = _time.GetUtcNow();
        var annaAdmin = sessions.Start("admin", "anna", "stamp", 5, 0);
        sessions.Start("settings", "anna", "stamp", 0, 2);
        sessions.Start("admin", "carol", "stamp", 30, 1);

        // Used a minute later: the idle time counts from then.
        _time.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(RouteAccessCheck.Valid, sessions.Touch(annaAdmin, Policy(), _directory));

        var all = sessions.List();
        Assert.Equal(["admin", "admin", "settings"], all.Select(s => s.Route));
        var anna = Assert.Single(sessions.List(userId: "anna", route: "admin"));
        Assert.Equal((start, start.AddMinutes(1), start.AddMinutes(6)), (anna.SignedIn, anna.LastSeen, anna.EndsAt));
        Assert.Equal(start.AddHours(2), sessions.List(route: "settings").Single().EndsAt); // a fixed period only
        Assert.Equal(start.AddMinutes(30), sessions.List(userId: "carol").Single().EndsAt); // whichever comes first
        Assert.Equal(3, all.Select(s => s.Id).Distinct().Count());
        Assert.All(all, s => Assert.DoesNotContain(s.Id, annaAdmin, StringComparison.Ordinal));

        // A session past its idle time is not listed any more, even before a request finds it expired.
        _time.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(["admin", "settings"], sessions.List().Select(s => s.Route));
        Assert.DoesNotContain(sessions.List(), s => s.UserId == "anna" && s.Route == "admin");

        // A user closes only her own; an administrator any, or all of a route.
        var carol = sessions.List(userId: "carol").Single();
        Assert.Null(sessions.Close(carol.Id, userId: "anna"));
        Assert.Equal(carol, sessions.Close(carol.Id));
        Assert.Null(sessions.Close(carol.Id)); // already closed
        Assert.Equal("anna", sessions.Close(sessions.List(route: "settings").Single().Id, userId: "anna")!.UserId);
        Assert.Empty(sessions.List());

        var a = sessions.Start("admin", "anna", "stamp", 5, 0);
        sessions.Start("admin", "carol", "stamp", 5, 0);
        sessions.Start("settings", "anna", "stamp", 5, 0);
        Assert.Equal(2, sessions.CloseRoute("admin").Count);
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch(a, Policy(), _directory)); // the next request needs a sign-in
        Assert.Equal(["settings"], sessions.List().Select(s => s.Route));
    }

    [Fact]
    public void Tokens_are_random_and_a_made_up_token_opens_nothing()
    {
        var sessions = new RouteAccessSessions(_time);
        var tokens = Enumerable.Range(0, 100).Select(_ => sessions.Start("admin", "user-1", "stamp", 5, 0)).ToHashSet();
        Assert.Equal(100, tokens.Count);
        Assert.All(tokens, t => Assert.True(t.Length >= 40));
        Assert.Equal(RouteAccessCheck.Unknown, sessions.Touch("made-up", Policy(), _directory));
    }

    [Fact]
    public void The_policy_comes_from_the_route_metadata_and_only_protected_routes_have_one()
    {
        var route = new ProxyRouteOptions { Name = "admin" };
        route.Match.PathPrefix = "/admin/";
        route.Destinations.Add(new ProxyDestinationOptions { Address = "10.0.0.5", Port = 80 });
        route.Access.Enabled = true;
        route.Access.Users.Add("anna");
        route.Access.Teams.Add("Operations");
        route.Access.Teams.Add("Support");
        route.Access.IdleMinutes = 10;
        route.Access.MaxHours = 4;
        var open = new ProxyRouteOptions { Name = "site" };
        open.Destinations.Add(new ProxyDestinationOptions { Address = "10.0.0.5", Port = 80 });

        var (routes, _) = YarpConfigMapper.Map([route, open]);
        var policy = RouteAccessPolicy.FromMetadata(routes[0].Metadata, "admin")!;
        Assert.Equal(["anna"], policy.Users);
        Assert.Equal(["Operations", "Support"], policy.Teams);
        Assert.Equal((10, 4), (policy.IdleMinutes, policy.MaxHours));
        Assert.Equal("/admin", policy.PathPrefix);
        Assert.Equal(TimeSpan.FromMinutes(10), policy.Idle);
        Assert.Equal(TimeSpan.FromHours(4), policy.MaxOpen);
        Assert.Null(RouteAccessPolicy.FromMetadata(routes[1].Metadata, "site"));

        // Switched off: the route is public.
        route.Access.Enabled = false;
        Assert.Null(RouteAccessPolicy.FromMetadata(YarpConfigMapper.Map([route]).Routes[0].Metadata, "admin"));
    }

    [Fact]
    public void Every_route_has_its_own_cookie_name()
    {
        Assert.NotEqual(Policy(route: "admin").CookieName, Policy(route: "settings").CookieName);
        Assert.StartsWith(RouteAccessPolicy.CookiePrefix, Policy().CookieName, StringComparison.Ordinal);
        Assert.Equal(Policy().CookieName, Policy().CookieName);
    }

    [Theory]
    [InlineData(null, "/admin")]
    [InlineData("", "/admin")]
    [InlineData("/admin/users?x=1", "/admin/users?x=1")]
    [InlineData("//evil.example/", "/admin")]
    [InlineData("/\\evil.example", "/admin")]
    [InlineData("https://evil.example/", "/admin")]
    [InlineData("/a\\b", "/admin")]
    [InlineData("/.waf/access/sign-out?route=admin", "/admin")]
    public void After_signing_in_only_a_path_on_this_site_is_opened(string? returnUrl, string expected) =>
        Assert.Equal(expected, RouteAccessEndpoints.SafeReturn(returnUrl, Policy()));

    [Theory]
    [InlineData(new string[0], "anything.example", true)]
    [InlineData(new[] { "www.example.com" }, "WWW.example.com", true)]
    [InlineData(new[] { "www.example.com" }, "other.example.com", false)]
    [InlineData(new[] { "*.example.com" }, "shop.example.com", true)]
    [InlineData(new[] { "*.example.com" }, "example.com", false)]
    [InlineData(new[] { "*.example.com" }, "evil-example.com", false)]
    public void The_sign_in_page_is_only_on_the_host_names_of_the_route(string[] hosts, string host, bool expected) =>
        Assert.Equal(expected, RouteAccessEndpoints.HostMatches(hosts, host));

    [Fact]
    public void A_request_turned_away_for_a_sign_in_is_counted_as_needing_a_sign_in_not_as_an_attack()
    {
        var entry = new RequestLogEntry(DateTimeOffset.UnixEpoch, "203.0.113.10", "GET", "www.example.com", "/admin", "admin",
            RequestAction.AccessRequired, null, null, null, null, 302, 0.3, null);
        var (kind, _) = TrafficClassifier.Classify(entry, failed: false);
        Assert.Equal(TrafficKind.AccessRequired, kind);
        Assert.Equal(TrafficOutcome.Good, TrafficClassifier.OutcomeOf(kind));
    }
}
