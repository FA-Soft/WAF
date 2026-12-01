using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Proxy;
using FASoft.Waf.UnitTests.Engine;
using static FASoft.Waf.UnitTests.Engine.RuleBuilder;

namespace FASoft.Waf.UnitTests.Pipeline;

/// <summary>The browser check's tokens, passes, page and answers in the WAF middleware (step 71).</summary>
public class ChallengeTests
{
    private const string Browser = "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0";
    private const int Difficulty = 8;

    private readonly ManualTimeProvider _time = new();
    private readonly ChallengePasses _passes;

    public ChallengeTests() => _passes = new ChallengePasses(new EphemeralDataProtectionProvider(), _time);

    private static DefaultHttpContext Client(string ip = "198.51.100.7", string userAgent = Browser, string host = "www.example.com")
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(ip);
        context.Request.Host = new HostString(host);
        context.Request.Headers.UserAgent = userAgent;
        context.Response.Body = new MemoryStream();
        return context;
    }

    /// <summary>What the page's script does: the first number whose hash starts with enough zero bits.</summary>
    internal static string Solve(string nonce, int difficulty)
    {
        for (var n = 0; ; n++)
        {
            var answer = n.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (ChallengePasses.IsSolution(nonce, answer, difficulty))
            {
                return answer;
            }
        }
    }

    private static DefaultHttpContext WithCookie(DefaultHttpContext context, string pass)
    {
        context.Request.Headers.Cookie = $"theme=dark; {ChallengePasses.CookieName}={pass}";
        return context;
    }

    [Fact]
    public void A_solved_token_gives_a_pass_once()
    {
        var client = Client();
        var challenge = _passes.Issue(client, Difficulty, "/login?next=1");
        var answer = Solve(challenge.Nonce, Difficulty);

        Assert.Equal(ChallengeCheck.Passed, _passes.Verify(Client(), challenge.Token, answer, out var returnPath));
        Assert.Equal("/login?next=1", returnPath);
        Assert.Equal(ChallengeCheck.Reused, _passes.Verify(Client(), challenge.Token, answer, out _));
    }

    [Fact]
    public void A_wrong_answer_is_refused()
    {
        var challenge = _passes.Issue(Client(), 20, "/");
        var wrong = Enumerable.Range(0, 100).Select(n => n.ToString(System.Globalization.CultureInfo.InvariantCulture))
            .First(n => !ChallengePasses.IsSolution(challenge.Nonce, n, 20));

        Assert.Equal(ChallengeCheck.WrongAnswer, _passes.Verify(Client(), challenge.Token, wrong, out _));
        Assert.Equal(ChallengeCheck.WrongAnswer, _passes.Verify(Client(), challenge.Token, "not-a-number", out _));
    }

    [Fact]
    public void An_expired_token_is_refused()
    {
        var challenge = _passes.Issue(Client(), Difficulty, "/");
        _time.Advance(TimeSpan.FromSeconds(ChallengeSettings.TokenSeconds + 1));

        Assert.Equal(ChallengeCheck.Expired, _passes.Verify(Client(), challenge.Token, Solve(challenge.Nonce, Difficulty), out _));
    }

    [Theory]
    [InlineData("198.51.100.200", Browser, "www.example.com", ChallengeCheck.Passed)] // same /24
    [InlineData("198.51.101.7", Browser, "www.example.com", ChallengeCheck.OtherClient)]
    [InlineData("198.51.100.7", "curl/8.4", "www.example.com", ChallengeCheck.OtherClient)]
    [InlineData("198.51.100.7", Browser, "shop.example.com", ChallengeCheck.OtherClient)]
    public void A_token_is_bound_to_the_network_browser_and_site(string ip, string userAgent, string host, ChallengeCheck expected)
    {
        var challenge = _passes.Issue(Client(), Difficulty, "/");

        Assert.Equal(expected, _passes.Verify(Client(ip, userAgent, host), challenge.Token, Solve(challenge.Nonce, Difficulty), out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("garbage")]
    public void A_missing_or_forged_token_is_invalid(string? token) =>
        Assert.Equal(ChallengeCheck.Invalid, _passes.Verify(Client(), token, "1", out _));

    [Fact]
    public void A_token_of_another_key_is_invalid()
    {
        var other = new ChallengePasses(new EphemeralDataProtectionProvider(), _time).Issue(Client(), Difficulty, "/");

        Assert.Equal(ChallengeCheck.Invalid, _passes.Verify(Client(), other.Token, Solve(other.Nonce, Difficulty), out _));
    }

    [Fact]
    public void A_pass_is_valid_for_its_client_until_it_expires()
    {
        var pass = _passes.CreatePass(Client(), TimeSpan.FromMinutes(60));

        Assert.True(_passes.HasValidPass(WithCookie(Client(), pass)));
        Assert.True(_passes.HasValidPass(WithCookie(Client("198.51.100.99"), pass)));
        _time.Advance(TimeSpan.FromMinutes(61));
        Assert.False(_passes.HasValidPass(WithCookie(Client(), pass)));
    }

    [Theory]
    [InlineData("203.0.113.7", Browser, "www.example.com")]
    [InlineData("198.51.100.7", "curl/8.4", "www.example.com")]
    [InlineData("198.51.100.7", Browser, "shop.example.com")]
    public void A_copied_pass_does_not_work_for_another_network_browser_or_site(string ip, string userAgent, string host)
    {
        var pass = _passes.CreatePass(Client(), TimeSpan.FromMinutes(60));

        Assert.False(_passes.HasValidPass(WithCookie(Client(ip, userAgent, host), pass)));
    }

    [Fact]
    public void IPv6_clients_are_bound_to_their_64()
    {
        var pass = _passes.CreatePass(Client("2001:db8:1:2::10"), TimeSpan.FromMinutes(60));

        Assert.True(_passes.HasValidPass(WithCookie(Client("2001:db8:1:2:ffff::1"), pass)));
        Assert.False(_passes.HasValidPass(WithCookie(Client("2001:db8:1:3::10"), pass)));
    }

    [Fact]
    public void A_changed_pass_is_refused()
    {
        var pass = _passes.CreatePass(Client(), TimeSpan.FromMinutes(60));
        var changed = pass[..^2] + (pass[^2] == 'A' ? "BA" : "AA");

        Assert.False(_passes.HasValidPass(WithCookie(Client(), changed)));
        Assert.False(_passes.HasValidPass(Client()));
    }

    [Fact]
    public void A_token_is_not_a_pass()
    {
        var challenge = _passes.Issue(Client(), Difficulty, "/");

        Assert.False(_passes.HasValidPass(WithCookie(Client(), challenge.Token)));
    }

    [Theory]
    [InlineData("/login?next=1", "/login?next=1")]
    [InlineData("https://evil.example/", "/")]
    [InlineData("//evil.example/", "/")]
    [InlineData("/\\evil.example", "/")]
    [InlineData("/.waf/challenge", "/")]
    [InlineData("/.waf", "/")]
    [InlineData("", "/")]
    [InlineData(null, "/")]
    public void Only_paths_on_this_site_are_returned_to(string? returnUrl, string expected) =>
        Assert.Equal(expected, GatewayPages.SafeReturn(returnUrl, "/"));

    [Theory]
    [InlineData("https://www.example.com/contact?x=1", "/contact?x=1")]
    [InlineData("https://evil.example/contact", "/")]
    [InlineData("not a url", "/")]
    public void After_a_post_the_visitor_goes_back_to_the_form_on_this_site(string referrer, string expected)
    {
        var context = Client();
        context.Request.Headers.Referer = referrer;

        Assert.Equal(expected, GatewayPages.SameSiteReferrer(context.Request, "/"));
    }

    [Fact]
    public void The_page_script_is_allowed_by_its_hash_and_nothing_else_is_loaded()
    {
        var html = ChallengePage.Html("en", _passes.Issue(Client(), Difficulty, "/"), Difficulty);
        var hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(ChallengePage.Script)));

        Assert.Contains($"script-src 'sha256-{hash}'", ChallengePage.Csp, StringComparison.Ordinal);
        Assert.Contains("<script>" + ChallengePage.Script + "</script>", html, StringComparison.Ordinal);
        Assert.Contains("default-src 'none'", ChallengePage.Csp, StringComparison.Ordinal);
        // Nothing is fetched: no src, no links or styles to other sites (the logo's xmlns is a name, not a request).
        var withoutNamespaces = System.Text.RegularExpressions.Regex.Replace(html, @"xmlns(:\w+)?=""[^""]*""", string.Empty);
        Assert.DoesNotContain(" src=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("url(", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("://", withoutNamespaces, StringComparison.Ordinal);
        Assert.Contains("role=\"status\"", html, StringComparison.Ordinal);
        Assert.Contains("<noscript>", html, StringComparison.Ordinal);
    }

    [Fact]
    public void The_page_is_in_the_visitors_language()
    {
        var html = ChallengePage.Html("nl", _passes.Issue(Client(), Difficulty, "/"), Difficulty);

        Assert.Contains("lang=\"nl\"", html, StringComparison.Ordinal);
        Assert.Contains("Uw browser wordt gecontroleerd", html, StringComparison.Ordinal);
    }

    [Fact]
    public void The_check_is_throttled_per_network()
    {
        var throttle = new ChallengeThrottle(_time);
        var client = IPAddress.Parse("198.51.100.7");
        for (var i = 0; i < ChallengeThrottle.PerMinute; i++)
        {
            Assert.True(throttle.TryAcquire(IPAddress.Parse($"198.51.100.{i + 1}"), out _));
        }

        Assert.False(throttle.TryAcquire(client, out var retryAfter));
        Assert.True(retryAfter > TimeSpan.Zero);
        Assert.True(throttle.TryAcquire(IPAddress.Parse("203.0.113.7"), out _));
        _time.Advance(TimeSpan.FromMinutes(1));
        Assert.True(throttle.TryAcquire(client, out _));
    }

    // -------------------------------------------------------------------------------------------------------------
    // The WAF middleware's answers.
    // -------------------------------------------------------------------------------------------------------------

    private readonly CapturingSink _events = new();
    private readonly WafEngineHolder _engines = new();
    private int _forwarded;
    private string? _forwardedCookie;

    private WafMiddleware Middleware(GatewayConfiguration configuration)
    {
        _engines.Activate(WafEngine.Build(configuration, _time));
        return new WafMiddleware(
            context => { _forwarded++; _forwardedCookie = context.Request.Headers.Cookie.ToString(); return Task.CompletedTask; },
            _engines, _events, _time, NullLogger<WafMiddleware>.Instance);
    }

    private DefaultHttpContext Request(string path = "/login", string method = "GET", string accept = "text/html,application/xhtml+xml", string? pass = null)
    {
        var context = Client();
        context.RequestServices = new ServiceCollection().AddSingleton(_passes).BuildServiceProvider();
        context.Request.Method = method;
        context.Request.Path = path;
        context.Request.QueryString = new QueryString("?a=1");
        context.Request.Headers.Accept = accept;
        return pass is null ? context : WithCookie(context, pass);
    }

    private static GatewayConfiguration ChallengeLogin(ChallengeFallback? fallback = null)
    {
        var rule = Rule("check-login", RuleAction.Challenge, 10, When(ConditionField.Path, ConditionOperator.StartsWith, "/login"));
        rule.NonBrowserAnswer = fallback;
        return Config(rule);
    }

    private static async Task<JsonElement> Json(HttpContext context)
    {
        context.Response.Body.Position = 0;
        return (await JsonDocument.ParseAsync(context.Response.Body, cancellationToken: TestContext.Current.CancellationToken)).RootElement;
    }

    [Fact]
    public async Task A_browser_is_sent_to_the_check_and_back()
    {
        var context = Request();

        await Middleware(ChallengeLogin()).InvokeAsync(context);

        Assert.Equal(0, _forwarded);
        Assert.Equal(StatusCodes.Status302Found, context.Response.StatusCode);
        Assert.Equal("/.waf/challenge?return=%2Flogin%3Fa%3D1", context.Response.Headers.Location.ToString());
        Assert.Equal("no-store", context.Response.Headers.CacheControl.ToString());
        var wafEvent = Assert.Single(_events.Events);
        Assert.Equal((WafEventKind.Challenged, "check-login", 302), (wafEvent.Kind, wafEvent.RuleName, wafEvent.StatusCode));
    }

    [Fact]
    public async Task A_posted_form_is_not_replayed_the_visitor_returns_to_the_form()
    {
        var context = Request(method: "POST");
        context.Request.Headers.Referer = "https://www.example.com/login/form";

        await Middleware(ChallengeLogin()).InvokeAsync(context);

        Assert.Equal("/.waf/challenge?return=%2Flogin%2Fform", context.Response.Headers.Location.ToString());
    }

    [Theory]
    [InlineData(null, 403)]
    [InlineData(ChallengeFallback.TooManyRequests, 429)]
    public async Task A_client_that_is_not_a_browser_gets_json_and_never_the_backend(ChallengeFallback? fallback, int status)
    {
        var context = Request(accept: "application/json");

        await Middleware(ChallengeLogin(fallback)).InvokeAsync(context);

        Assert.Equal(0, _forwarded);
        Assert.Equal(status, context.Response.StatusCode);
        Assert.StartsWith("application/json", context.Response.ContentType, StringComparison.Ordinal);
        var body = await Json(context);
        Assert.Equal("browser check required", body.GetProperty("error").GetString());
        Assert.Equal(ChallengeEndpoints.Path, body.GetProperty("challenge").GetString());
        Assert.Equal(status, Assert.Single(_events.Events).StatusCode);
    }

    [Fact]
    public async Task A_visitor_with_a_pass_is_forwarded_without_the_pass()
    {
        var context = Request(pass: _passes.CreatePass(Client(), TimeSpan.FromHours(1)));

        await Middleware(ChallengeLogin()).InvokeAsync(context);

        Assert.Equal(1, _forwarded);
        Assert.Equal("theme=dark", _forwardedCookie);
        Assert.Empty(_events.Events);
    }

    [Fact]
    public async Task A_pass_of_another_network_is_refused()
    {
        var context = Request(pass: _passes.CreatePass(Client("203.0.113.7"), TimeSpan.FromHours(1)));

        await Middleware(ChallengeLogin()).InvokeAsync(context);

        Assert.Equal(0, _forwarded);
        Assert.Equal(StatusCodes.Status302Found, context.Response.StatusCode);
    }

    [Fact]
    public async Task Over_a_challenging_rate_limit_a_browser_gets_the_check_and_an_api_client_429()
    {
        var configuration = Config();
        configuration.RateLimits.Add(new RateLimitRule { Name = "per-ip", PermitLimit = 1, WhenOverLimit = RateLimitAnswer.Challenge });
        var middleware = Middleware(configuration);
        await middleware.InvokeAsync(Request());

        var browser = Request();
        await middleware.InvokeAsync(browser);
        var api = Request(accept: "application/json");
        await middleware.InvokeAsync(api);

        Assert.Equal(StatusCodes.Status302Found, browser.Response.StatusCode);
        Assert.Equal(StatusCodes.Status429TooManyRequests, api.Response.StatusCode);
        Assert.False(string.IsNullOrEmpty(api.Response.Headers.RetryAfter.ToString()));
        Assert.All(_events.Events, e => Assert.Equal(WafEventKind.Challenged, e.Kind));
    }

    [Fact]
    public async Task Detection_only_lets_the_request_through_and_logs_it()
    {
        var configuration = ChallengeLogin();
        configuration.Rules[0].DetectionOnly = true;
        var context = Request();

        await Middleware(configuration).InvokeAsync(context);

        Assert.Equal(1, _forwarded);
        Assert.Equal(WafEventKind.RuleDetected, Assert.Single(_events.Events).Kind);
    }
}
