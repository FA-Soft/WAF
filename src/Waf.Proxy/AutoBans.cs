using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Proxy;

/// <summary>
/// The bans of the public listeners (step 72): which addresses are exempt, counting blocked requests, and the answer to a
/// banned address. The bans themselves are in <see cref="BanList"/>.
/// </summary>
public sealed class AutoBans(BanList bans, WafEngineHolder engines)
{
    /// <summary>The start of the detail added to the request log entry whose blocked request started a ban.</summary>
    public const string BanStartedPrefix = "Address banned until ";

    /// <summary>"Address banned until 2026-12-02 10:30:00Z (20 blocked requests within 5 minutes)."</summary>
    public static string StartedDetail(Ban ban)
    {
        ArgumentNullException.ThrowIfNull(ban);
        return string.Create(CultureInfo.InvariantCulture, $"{BanStartedPrefix}{ban.Until:u} ({ban.Reason}).");
    }

    /// <summary>The banned addresses.</summary>
    public BanList List => bans;

    /// <summary>
    /// Addresses that are never banned automatically: the loopback address, the trusted proxies and the client
    /// networks of Allow rules (and, in <see cref="BanList"/>, addresses an administrator signed in from).
    /// </summary>
    public bool IsExempt(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var ip = ClientIpResolver.Normalize(address);
        if (IPAddress.IsLoopback(ip) || bans.IsProtected(ip))
        {
            return true;
        }

        var engine = engines.Current;
        if (engine is null)
        {
            return false;
        }

        if (engine.TrustedProxies.Contains(ip))
        {
            return true;
        }

        foreach (var network in engine.AllowedNetworks)
        {
            if (network.Contains(ip))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// A request of <paramref name="client"/> was logged as <paramref name="action"/>: counts it when it was blocked;
    /// returns the ban it started, or null.
    /// </summary>
    public Ban? Observe(IPAddress client, RequestAction action)
    {
        ArgumentNullException.ThrowIfNull(client);
        return action is RequestAction.Blocked or RequestAction.RateLimited or RequestAction.ChallengeFailed
            && engines.Current?.AutoBan is { } settings
                ? bans.RecordBlocked(client, settings, IsExempt)
                : null;
    }
}

/// <summary>
/// Refuses requests of banned addresses with 403, before anything else looks at them (step 72). Runs right after the
/// client IP is resolved, so an address behind a trusted proxy is banned by its own address. The admin listener is
/// branched off before this.
/// </summary>
public sealed class BanMiddleware(RequestDelegate next, AutoBans bans, IWafEventSink events, TimeProvider time)
{
    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Connection.RemoteIpAddress is not { } client || bans.List.Find(client) is not { } ban)
        {
            return next(context);
        }

        var request = new HttpContextWafRequest(context);
        var wafEvent = new WafEvent(
            time.GetUtcNow(), WafEventKind.Banned, request.ClientIp, request.Method, request.Host, request.Path, RouteName: null,
            RuleName: string.Empty, StatusCodes.Status403Forbidden,
            string.Create(CultureInfo.InvariantCulture, $"{TrafficClassifier.BannedDetailPrefix}{ban.Until:u}: {ban.Reason}."));
        RequestLogFeature.Record(context, wafEvent);
        events.Publish(wafEvent);

        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling((ban.Until - time.GetUtcNow()).TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        return VisitorTexts.WritePlainAsync(context, WafMiddleware.ForbiddenMessage);
    }
}

/// <summary>Pipeline registration of the ban check.</summary>
public static class BanApplicationBuilderExtensions
{
    /// <summary>403 for banned addresses. Place right after client-IP resolution.</summary>
    public static IApplicationBuilder UseBans(this IApplicationBuilder app) => app.UseMiddleware<BanMiddleware>();
}
