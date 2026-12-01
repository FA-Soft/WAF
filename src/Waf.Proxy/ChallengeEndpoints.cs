using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Proxy;

/// <summary>
/// The browser check (step 71) at <see cref="Path"/> on every site: a page whose script solves a small proof-of-work,
/// and the answer that gives the visitor a pass cookie. Judged by the WAF like every public request (a Challenge never
/// applies to it), and throttled per network.
/// </summary>
public static class ChallengeEndpoints
{
    /// <summary>The reserved path of the browser check; never forwarded.</summary>
    public const string Path = "/.waf/challenge";

    /// <summary>The address of the check for a visitor who wanted <paramref name="returnUrl"/>.</summary>
    public static string PageFor(string returnUrl) => $"{Path}?return={Uri.EscapeDataString(returnUrl)}";

    /// <summary>Adds the check's page and answer.</summary>
    public static IEndpointRouteBuilder MapChallenge(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        endpoints.MapGet(Path, PageAsync);
        endpoints.MapPost(Path, AnswerAsync);
        return endpoints;
    }

    private static async Task PageAsync(HttpContext context)
    {
        var services = context.RequestServices;
        var language = VisitorTexts.LanguageOf(context.Request);
        VisitorTexts.MarkLanguage(context.Response, language);
        context.Response.Headers.CacheControl = "no-store";
        if (!await AdmitAsync(context, services).ConfigureAwait(false))
        {
            return;
        }

        var returnUrl = GatewayPages.SafeReturn(context.Request.Query["return"].ToString(), "/");
        var passes = services.GetRequiredService<ChallengePasses>();
        if (passes.HasValidPass(context))
        {
            context.Response.StatusCode = StatusCodes.Status302Found;
            context.Response.Headers.Location = returnUrl;
            return;
        }

        var engine = services.GetRequiredService<WafEngineHolder>().Current;
        if (engine is null)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await VisitorTexts.WritePlainAsync(context, FailClosedGuardMiddleware.UnavailableMessage).ConfigureAwait(false);
            return;
        }

        var challenge = passes.Issue(context, engine.Challenge.Difficulty, returnUrl);
        await AccessPages.WriteAsync(context, ChallengePage.Html(language, challenge, engine.Challenge.Difficulty), ChallengePage.Csp).ConfigureAwait(false);
    }

    private static async Task AnswerAsync(HttpContext context)
    {
        var services = context.RequestServices;
        var language = VisitorTexts.LanguageOf(context.Request);
        VisitorTexts.MarkLanguage(context.Response, language);
        context.Response.Headers.CacheControl = "no-store";
        if (!await AdmitAsync(context, services).ConfigureAwait(false))
        {
            return;
        }

        string? token = null, answer = null;
        if (context.Request.HasFormContentType)
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted).ConfigureAwait(false);
            token = form["token"].ToString();
            answer = form["answer"].ToString();
        }

        var passes = services.GetRequiredService<ChallengePasses>();
        var check = passes.Verify(context, token, answer, out var returnPath);
        var returnUrl = GatewayPages.SafeReturn(returnPath, "/");
        if (check != ChallengeCheck.Passed)
        {
            Publish(context, services, WafEventKind.ChallengeFailed, StatusCodes.Status403Forbidden, TrafficClassifier.ChallengeFailedDetailPrefix + check);
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await AccessPages.WriteAsync(context, ChallengePage.Failed(language, PageFor(returnUrl))).ConfigureAwait(false);
            return;
        }

        var settings = services.GetRequiredService<WafEngineHolder>().Current?.Challenge ?? new Core.Configuration.ChallengeSettings();
        var validFor = TimeSpan.FromMinutes(settings.PassMinutes);
        context.Response.Cookies.Append(ChallengePasses.CookieName, passes.CreatePass(context, validFor), new CookieOptions
        {
            HttpOnly = true,
            Secure = context.Request.IsHttps,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = validFor,
            IsEssential = true,
        });
        Publish(context, services, WafEventKind.ChallengePassed, StatusCodes.Status303SeeOther, null);
        context.Response.StatusCode = StatusCodes.Status303SeeOther;
        context.Response.Headers.Location = returnUrl;
    }

    /// <summary>False (and 429 written) when this network asked too often.</summary>
    private static async Task<bool> AdmitAsync(HttpContext context, IServiceProvider services)
    {
        var throttle = services.GetRequiredService<ChallengeThrottle>();
        if (throttle.TryAcquire(context.Connection.RemoteIpAddress ?? System.Net.IPAddress.None, out var retryAfter))
        {
            return true;
        }

        context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        context.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        await VisitorTexts.WritePlainAsync(context, WafMiddleware.TooManyRequestsMessage).ConfigureAwait(false);
        return false;
    }

    private static void Publish(HttpContext context, IServiceProvider services, WafEventKind kind, int status, string? detail)
    {
        var request = new HttpContextWafRequest(context);
        var wafEvent = new WafEvent(
            services.GetRequiredService<TimeProvider>().GetUtcNow(), kind, request.ClientIp, request.Method, request.Host, request.Path,
            RouteName: null, RuleName: string.Empty, status, detail);
        RequestLogFeature.Record(context, wafEvent);
        services.GetRequiredService<IWafEventSink>().Publish(wafEvent);
    }
}

/// <summary>
/// Limits how often one network may load the browser check or answer it: <see cref="PerMinute"/> a minute (IPv4 /24,
/// IPv6 /64). Memory-bounded.
/// </summary>
public sealed class ChallengeThrottle(TimeProvider time)
{
    /// <summary>Requests to the check per network per minute.</summary>
    public const int PerMinute = 30;

    /// <summary>Most networks tracked; past that, the table is emptied.</summary>
    public const int MaxTracked = 50_000;

    private static readonly long Window = TimeSpan.FromMinutes(1).Ticks;
    private readonly ConcurrentDictionary<UInt128, Slot> _slots = new();

    /// <summary>Counts a request from <paramref name="client"/>; false when its network is over the limit.</summary>
    public bool TryAcquire(System.Net.IPAddress client, out TimeSpan retryAfter)
    {
        ArgumentNullException.ThrowIfNull(client);
        var key = System.Buffers.Binary.BinaryPrimitives.ReadUInt128BigEndian(ChallengePasses.NetworkOf(client));
        var now = time.GetUtcNow().UtcTicks;
        if (_slots.Count >= MaxTracked && !_slots.ContainsKey(key))
        {
            _slots.Clear();
        }

        var slot = _slots.GetOrAdd(key, _ => new Slot());
        lock (slot)
        {
            if (now - slot.Start >= Window)
            {
                slot.Start = now;
                slot.Count = 0;
            }

            slot.Count++;
            retryAfter = TimeSpan.FromTicks(Math.Max(slot.Start + Window - now, TimeSpan.TicksPerSecond));
            return slot.Count <= PerMinute;
        }
    }

    private sealed class Slot
    {
        public long Start;
        public int Count;
    }
}

/// <summary>
/// The check's page: plain HTML in the visitor's language, its style inline and one script, allowed by its hash in the
/// Content-Security-Policy. Nothing is loaded from anywhere; no images, no CAPTCHA.
/// </summary>
internal static class ChallengePage
{
    /// <summary>
    /// The proof-of-work: find a number n so that SHA-256("nonce:n") starts with the given number of zero bits, then post
    /// it. A small SHA-256 of one block (the text is shorter than 56 bytes), because <c>crypto.subtle</c> only exists on
    /// HTTPS and is slow for many small hashes. Works in short slices so the page stays responsive. Never changes per
    /// request: its hash is in the CSP.
    /// </summary>
    internal const string Script = """
        (function () {
          "use strict";
          var form = document.getElementById("waf-challenge");
          var status = document.getElementById("waf-status");
          var nonce = form.getAttribute("data-nonce");
          var bits = parseInt(form.getAttribute("data-difficulty"), 10);
          var K = new Int32Array([
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
          var W = new Int32Array(64);
          function firstWord(text) {
            var i, n = text.length;
            for (i = 0; i < 16; i++) W[i] = 0;
            for (i = 0; i < n; i++) W[i >> 2] |= text.charCodeAt(i) << (24 - (i & 3) * 8);
            W[n >> 2] |= 0x80 << (24 - (n & 3) * 8);
            W[15] = n * 8;
            for (i = 16; i < 64; i++) {
              var x = W[i - 15], y = W[i - 2];
              W[i] = ((((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + W[i - 7]
                + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) + W[i - 16]) | 0;
            }
            var a = 0x6a09e667 | 0, b = 0xbb67ae85 | 0, c = 0x3c6ef372 | 0, d = 0xa54ff53a | 0;
            var e = 0x510e527f | 0, f = 0x9b05688c | 0, g = 0x1f83d9ab | 0, h = 0x5be0cd19 | 0;
            for (i = 0; i < 64; i++) {
              var t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)))
                + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
              var t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)))
                + ((a & b) ^ (a & c) ^ (b & c))) | 0;
              h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
            }
            return (a + 0x6a09e667) | 0;
          }
          var shift = 32 - bits, n = 0, prefix = nonce + ":";
          function work() {
            var until = Date.now() + 40;
            while (Date.now() < until) {
              for (var j = 0; j < 2000; j++, n++) {
                if ((firstWord(prefix + n) >>> shift) === 0) {
                  document.getElementById("waf-answer").value = String(n);
                  status.textContent = form.getAttribute("data-done");
                  form.submit();
                  return;
                }
              }
            }
            setTimeout(work, 0);
          }
          setTimeout(work, 0);
        })();
        """;

    /// <summary>The CSP: only this page's own script and style; forms only to itself; no framing.</summary>
    internal static readonly string Csp =
        $"default-src 'none'; script-src 'sha256-{Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Script)))}'; "
        + "style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    public static string Html(string language, ChallengeToken challenge, int difficulty)
    {
        string T(string text) => AccessPages.E(VisitorTexts.Get(language, text));
        return AccessPages.Shell(language, VisitorTexts.Get(language, "Checking your browser"), $"""
            <h1>{T("Checking your browser")}</h1>
            <p id="waf-status" role="status" aria-live="polite">{T("This site checks that you are a person using a browser. This takes a few seconds and needs no action.")}</p>
            <noscript><p class="error">{T("Turn on JavaScript to continue: the check runs in your browser.")}</p></noscript>
            <form id="waf-challenge" method="post" action="{ChallengeEndpoints.Path}" data-nonce="{AccessPages.E(challenge.Nonce)}" data-difficulty="{difficulty.ToString(CultureInfo.InvariantCulture)}" data-done="{T("Done. You are being sent on.")}">
            <input type="hidden" name="token" value="{AccessPages.E(challenge.Token)}">
            <input type="hidden" name="answer" id="waf-answer" value="">
            </form>
            <script>{Script}</script>
            """);
    }

    public static string Failed(string language, string retryUrl)
    {
        string T(string text) => AccessPages.E(VisitorTexts.Get(language, text));
        return AccessPages.Shell(language, VisitorTexts.Get(language, "The browser check failed"), $"""
            <h1>{T("The browser check failed")}</h1>
            <p class="error" role="alert">{T("The check took too long, was already used, or came from another network or browser.")}</p>
            <p><a href="{AccessPages.E(retryUrl)}">{T("Try again")}</a></p>
            """);
    }
}
