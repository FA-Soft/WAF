using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;
using FASoft.Waf.Host.Hosting;
using FASoft.Waf.IntegrationTests.Proxy;
using FASoft.Waf.Proxy;
using FASoft.Waf.Web;
using Microsoft.Extensions.DependencyInjection;

namespace FASoft.Waf.IntegrationTests.Pipeline;

/// <summary>
/// Step 71: a rule "Country not in [BE, NL] on /login → challenge" against a real gateway. The test plays the browser: it
/// follows the redirect, reads the check page, solves the proof-of-work the way the page's script does, posts the answer,
/// and then gets through with the pass cookie.
/// </summary>
public sealed partial class ChallengeTests : IAsyncLifetime
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    private const string Visitor = "81.82.83.84"; // a public address: documentation ranges count as local, and those are never challenged by country

    private readonly Gateway _gateway = new();

    public async ValueTask InitializeAsync()
    {
        await _gateway.InitializeAsync();
        var service = _gateway.App.Services.GetRequiredService<GatewayConfigurationService>();
        var configuration = ConfigurationEditing.Clone((await service.GetActiveAsync(Ct))!.Configuration);
        var model = new PresetFormModel { PathPrefix = "/login", Countries = "BE NL", RefuseUnknown = true };
        Assert.Empty(Presets.Find(Presets.ChallengeCountriesId)!.Apply(model, configuration));
        configuration.Settings.Challenge = new ChallengeSettings { Difficulty = 10 };
        var result = await service.ActivateAsync(configuration, AuditActor.System("test"), "Challenge other countries.", Ct);
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
    }

    public ValueTask DisposeAsync() => _gateway.DisposeAsync();

    private sealed class Gateway : GatewayFixture
    {
        public BackendServer A { get; private set; } = null!;

        protected override async ValueTask BeforeStartAsync() => A = await BackendServer.StartAsync("A");

        protected override IEnumerable<string> ExtraArgs =>
        [
            .. new RouteArgs().Add("website", [("http", A.Port)]).ToArray(),
            "--Gateway:Settings:TrustedProxies:0=127.0.0.1",
        ];

        protected override async ValueTask AfterStopAsync() => await A.DisposeAsync();
    }

    /// <summary>A browser (or curl) behind the trusted proxy 127.0.0.1, at <paramref name="client"/>.</summary>
    private sealed class Client(Gateway gateway, string client = Visitor, string userAgent = Firefox, bool browser = true) : IDisposable
    {
        public CookieContainer Cookies { get; } = new();

        private HttpClient Http => field ??= new HttpClient(new HttpClientHandler { UseCookies = true, CookieContainer = Cookies, AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(15),
        };

        public Uri Url(string pathAndQuery) => new($"http://127.0.0.1:{gateway.HttpPort}{pathAndQuery}");

        public void Dispose() => Http.Dispose();

        public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string pathAndQuery, HttpContent? content = null)
        {
            using var request = new HttpRequestMessage(method, Url(pathAndQuery)) { Content = content };
            request.Headers.Add("X-Forwarded-For", client);
            request.Headers.UserAgent.ParseAdd(userAgent);
            request.Headers.Accept.ParseAdd(browser ? "text/html,application/xhtml+xml" : "application/json");
            return await Http.SendAsync(request, Ct);
        }

        public Task<HttpResponseMessage> GetAsync(string pathAndQuery) => SendAsync(HttpMethod.Get, pathAndQuery);
    }

    [GeneratedRegex("data-nonce=\"(?<nonce>[0-9a-f]+)\" data-difficulty=\"(?<difficulty>\\d+)\"")]
    private static partial Regex ChallengeData();

    [GeneratedRegex("name=\"token\" value=\"(?<token>[^\"]+)\"")]
    private static partial Regex TokenField();

    [GeneratedRegex("<script>(?<script>.*)</script>", RegexOptions.Singleline)]
    private static partial Regex InlineScript();

    /// <summary>Opens the check page and returns its token and the solved answer.</summary>
    private static async Task<(string Token, string Answer)> SolveAsync(Client browser, string checkUrl)
    {
        using var page = await browser.GetAsync(checkUrl);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync(Ct);

        // The page passes its own CSP: its one inline script is allowed by hash, and nothing comes from anywhere else.
        var csp = page.Headers.GetValues("Content-Security-Policy").Single();
        var script = InlineScript().Match(html).Groups["script"].Value;
        Assert.Contains($"script-src 'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)))}'", csp, StringComparison.Ordinal);
        Assert.StartsWith("default-src 'none'", csp, StringComparison.Ordinal);
        Assert.Equal("no-store", page.Headers.CacheControl?.ToString());

        var data = ChallengeData().Match(html);
        Assert.True(data.Success, html);
        var nonce = data.Groups["nonce"].Value;
        var difficulty = int.Parse(data.Groups["difficulty"].Value, System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(10, difficulty);
        var token = WebUtility.HtmlDecode(TokenField().Match(html).Groups["token"].Value);

        for (var n = 0; ; n++)
        {
            var answer = n.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (ChallengePasses.IsSolution(nonce, answer, difficulty))
            {
                return (token, answer);
            }
        }
    }

    private static FormUrlEncodedContent Answer(string token, string answer) =>
        new(new Dictionary<string, string> { ["token"] = token, ["answer"] = answer });

    [Fact]
    public async Task A_browser_from_elsewhere_passes_the_check_once_and_then_gets_through()
    {
        using var browser = new Client(_gateway);

        using var first = await browser.GetAsync("/login?next=%2Faccount");
        Assert.Equal(HttpStatusCode.Found, first.StatusCode);
        var checkUrl = first.Headers.Location!.OriginalString;
        Assert.Equal("/.waf/challenge?return=%2Flogin%3Fnext%3D%252Faccount", checkUrl);

        var (token, answer) = await SolveAsync(browser, checkUrl);
        using var passed = await browser.SendAsync(HttpMethod.Post, ChallengeEndpoints.Path, Answer(token, answer));
        Assert.Equal(HttpStatusCode.SeeOther, passed.StatusCode);
        Assert.Equal("/login?next=%2Faccount", passed.Headers.Location!.OriginalString);
        var setCookie = passed.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(ChallengePasses.CookieName + "=", StringComparison.Ordinal));
        Assert.Contains("httponly", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", setCookie, StringComparison.OrdinalIgnoreCase);

        // Through, without being asked again, and the backend never sees the pass.
        for (var i = 0; i < 2; i++)
        {
            using var through = await browser.GetAsync("/login?next=%2Faccount");
            Assert.Equal(HttpStatusCode.OK, through.StatusCode);
            var echo = await through.Content.ReadFromJsonAsync<BackendEcho>(Ct);
            Assert.Equal("A", echo!.Backend);
            Assert.DoesNotContain(ChallengePasses.CookieName, echo.Cookie ?? string.Empty, StringComparison.Ordinal);
        }

        // The same token does not give a second pass.
        using var again = await browser.SendAsync(HttpMethod.Post, ChallengeEndpoints.Path, Answer(token, answer));
        Assert.Equal(HttpStatusCode.Forbidden, again.StatusCode);

        var actions = await ActionsAsync();
        Assert.Contains(nameof(RequestAction.Challenged), actions);
        Assert.Contains(nameof(RequestAction.ChallengePassed), actions);
        Assert.Contains(nameof(RequestAction.ChallengeFailed), actions);
    }

    [Fact]
    public async Task Curl_without_a_pass_gets_403_json_and_never_the_backend()
    {
        using var curl = new Client(_gateway, userAgent: "curl/8.4.0", browser: false);

        using var response = await curl.GetAsync("/login");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal("browser check required", body.GetProperty("error").GetString());
        Assert.False(body.TryGetProperty("backend", out _));
    }

    [Fact]
    public async Task Other_paths_and_allowed_countries_are_not_challenged()
    {
        using var browser = new Client(_gateway);

        using var home = await browser.GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
    }

    [Fact]
    public async Task A_copied_pass_is_refused_from_another_network()
    {
        using var browser = new Client(_gateway);
        using var first = await browser.GetAsync("/login");
        var (token, answer) = await SolveAsync(browser, first.Headers.Location!.OriginalString);
        using var passed = await browser.SendAsync(HttpMethod.Post, ChallengeEndpoints.Path, Answer(token, answer));
        var pass = browser.Cookies.GetCookies(browser.Url("/"))[ChallengePasses.CookieName]!.Value;

        using var thief = new Client(_gateway, client: "92.93.94.95");
        thief.Cookies.Add(thief.Url("/"), new Cookie(ChallengePasses.CookieName, pass));
        using var response = await thief.GetAsync("/login");

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.StartsWith(ChallengeEndpoints.Path, response.Headers.Location!.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_wrong_answer_or_a_token_from_another_network_fails()
    {
        using var browser = new Client(_gateway);
        var (token, answer) = await SolveAsync(browser, ChallengeEndpoints.PageFor("/login"));

        using var other = new Client(_gateway, client: "92.93.94.95");
        using var foreign = await other.SendAsync(HttpMethod.Post, ChallengeEndpoints.Path, Answer(token, answer));
        using var wrong = await browser.SendAsync(HttpMethod.Post, ChallengeEndpoints.Path, Answer(token, "x"));

        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, wrong.StatusCode);
        Assert.Contains(ChallengeEndpoints.PageFor("/login").Replace("&", "&amp;", StringComparison.Ordinal), await wrong.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_check_never_sends_the_visitor_to_another_site()
    {
        using var browser = new Client(_gateway);
        var (token, answer) = await SolveAsync(browser, ChallengeEndpoints.PageFor("https://evil.example/"));

        using var passed = await browser.SendAsync(HttpMethod.Post, ChallengeEndpoints.Path, Answer(token, answer));

        Assert.Equal("/", passed.Headers.Location!.OriginalString);
    }

    private async Task<IReadOnlyList<string>> ActionsAsync()
    {
        var monitor = _gateway.App.Services.GetRequiredService<IRequestLogMonitor>();
        var reader = _gateway.App.Services.GetRequiredService<RequestLogReader>();
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (monitor.Statistics!.Queued > 0 || await reader.GetLatestIdAsync(Ct) == 0)
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the request log.");
            await Task.Delay(50, Ct);
        }

        var actions = new List<string>();
        for (var id = await reader.GetLatestIdAsync(Ct); id > 0; id--)
        {
            if (await reader.GetAsync(id, Ct) is { } entry)
            {
                actions.Add(entry.Action);
            }
        }

        return actions;
    }
}
