using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using FASoft.Waf.Engine;
using Yarp.ReverseProxy.Model;

namespace FASoft.Waf.Proxy;

/// <summary>
/// Per-request state of the request log: when the request started and the most important WAF event. The WAF
/// reports its events here (<see cref="Record(HttpContext, WafEvent)"/>).
/// </summary>
public sealed class RequestLogFeature(DateTimeOffset startedAt, long startTimestamp)
{
    public DateTimeOffset StartedAt { get; } = startedAt;

    public long StartTimestamp { get; } = startTimestamp;

    public WafEventKind? Event { get; private set; }

    public string? RuleName { get; private set; }

    public string? Detail { get; private set; }

    /// <summary>The anomaly score of attack detection, when it found something.</summary>
    public int? Score { get; private set; }

    /// <summary>Every attack finding (<see cref="FASoft.Waf.Engine.Detection.LoggedFindings"/>), when attack detection found something.</summary>
    public string? Findings { get; private set; }

    /// <summary>Why no backend answered, e.g. "Backend timeout"; null when one did.</summary>
    public string? BackendError { get; private set; }

    /// <summary>Time spent forwarding to backends (all attempts); null when the request was not forwarded.</summary>
    public TimeSpan? BackendTime { get; private set; }

    /// <summary>Adds the time of one forwarding attempt (a failover can make several).</summary>
    public void AddBackendTime(TimeSpan time) => BackendTime = (BackendTime ?? TimeSpan.Zero) + time;

    /// <summary>Records on the request's log feature that no backend answered, if request logging is on.</summary>
    public static void RecordBackendError(HttpContext context, string text)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Features.Get<RequestLogFeature>() is { } feature)
        {
            feature.BackendError = text;
        }
    }

    /// <summary>Keeps <paramref name="wafEvent"/> when it is more important than the event recorded so far.</summary>
    public void Record(WafEvent wafEvent)
    {
        ArgumentNullException.ThrowIfNull(wafEvent);

        if (Event is { } current && Importance(current) >= Importance(wafEvent.Kind))
        {
            return;
        }

        Event = wafEvent.Kind;
        RuleName = string.IsNullOrEmpty(wafEvent.RuleName) ? null : wafEvent.RuleName;
        Detail = wafEvent.Detail;
        Score = wafEvent.Score;
        Findings = wafEvent.Findings;
    }

    /// <summary>Records <paramref name="wafEvent"/> on the request's log feature, if request logging is on.</summary>
    public static void Record(HttpContext context, WafEvent wafEvent)
    {
        ArgumentNullException.ThrowIfNull(context);
        context.Features.Get<RequestLogFeature>()?.Record(wafEvent);
    }

    /// <summary>Decisions first, then "would have blocked", then log-only matches.</summary>
    private static int Importance(WafEventKind kind) => kind switch
    {
        WafEventKind.FailClosed or WafEventKind.RuleBlocked or WafEventKind.AttackBlocked or WafEventKind.RateLimited or WafEventKind.BodyTooLarge
            or WafEventKind.Challenged or WafEventKind.ChallengePassed or WafEventKind.ChallengeFailed or WafEventKind.Banned or WafEventKind.ContractRefused
            or WafEventKind.TokenRefused or WafEventKind.GraphQlRefused => 3,
        WafEventKind.RuleDetected or WafEventKind.AttackDetected or WafEventKind.RateLimitDetected or WafEventKind.BodyTooLargeDetected
            or WafEventKind.ContractDetected or WafEventKind.TokenDetected or WafEventKind.GraphQlDetected => 2,
        _ => 1,
    };
}

/// <summary>
/// Records every public request in the request log and the traffic counts when its response is complete. Never
/// delays a request: the entry is handed to <see cref="IRequestLog"/>, which only queues it, and to
/// <see cref="IRequestMetrics"/>, which only increments a counter in memory.
/// </summary>
public sealed class RequestLoggingMiddleware(
    RequestDelegate next, IRequestLog log, IRequestMetrics metrics, LiveTraffic live, TimeProvider time, IClientLocations locations,
    ISearchEngineVerifier crawlers, AutoBans? bans = null, WafMeters? meters = null, IEventExport? export = null,
    FASoft.Waf.Engine.Discovery.IApiDiscovery? discovery = null)
{
    public const int MaxHostLength = 255;
    public const int MaxPathLength = 2048;
    public const int MaxDetailLength = 1000;

    /// <summary>Longest destination stored (the events.db column): the address, with the target label when there is one.</summary>
    public const int MaxDestinationLength = 300;

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var feature = new RequestLogFeature(time.GetUtcNow(), time.GetTimestamp());
        context.Features.Set(feature);
        var failed = false;
        try
        {
            await next(context).ConfigureAwait(false);
        }
        catch
        {
            failed = true;
            throw;
        }
        finally
        {
            var entry = CreateEntry(context, feature, failed, time.GetElapsedTime(feature.StartTimestamp));
            var origin = TrafficCounter.UnknownCountry;
            if (IPAddress.TryParse(entry.ClientIp, out var client))
            {
                locations.Observe(client); // queues a lookup when the address is new; returns at once
                crawlers.Observe(client, context.Request.Headers.UserAgent.ToString()); // only for a User-Agent of a known crawler
                var location = locations.Find(client);
                if (location?.CountryCode is { } country)
                {
                    entry = entry with { Country = country }; // for the request log's country filter
                    origin = country;
                }
                else if (location?.IsLocal == true)
                {
                    origin = TrafficCounter.LocalCountry;
                }

                // A blocked request counts towards a ban (step 72); the one that starts it says so in the request log.
                if (bans?.Observe(client, entry.Action) is { } ban)
                {
                    var started = AutoBans.StartedDetail(ban);
                    entry = entry with { Detail = Truncate(entry.Detail is null ? started : $"{entry.Detail} · {started}", MaxDetailLength) };
                }
            }

            metrics.Record(entry, failed);
            if (meters is not null)
            {
                // The Prometheus / OpenTelemetry counters (step 75): no allocation for a request that is not refused.
                var (kind, name) = TrafficClassifier.Classify(entry, failed);
                meters.Record(entry, kind, name, origin);
            }

            live.Record(entry, failed, origin); // the live window; per second only while a dashboard watches
            log.Write(entry);
            export?.Offer(entry); // syslog and SIEMs (step 76): a filter check and a queue write, never blocking

            // API discovery (step 82): requests the API answered; a queue write, never blocking.
            if (discovery is not null && entry.Action == RequestAction.Forwarded && !failed && entry.RouteName is { } route
                && context.Features.Get<DiscoveryFeature>() is { } learned)
            {
                discovery.Observe(learned.Observation(context, route, entry.StatusCode, entry.Timestamp, DiscoveryFeature.NetworkOf(context.Connection.RemoteIpAddress)));
            }
        }
    }

    internal static RequestLogEntry CreateEntry(HttpContext context, RequestLogFeature feature, bool failed, TimeSpan elapsed)
    {
        var route = HttpContextWafRequest.GetRouteName(context);
        var proxied = context.Features.Get<IReverseProxyFeature>()?.ProxiedDestination?.Model.Config;
        var destination = proxied is null ? null : YarpConfigMapper.DescribeDestination(proxied);
        var status = failed && !context.Response.HasStarted ? StatusCodes.Status500InternalServerError : context.Response.StatusCode;

        var action = feature.Event switch
        {
            WafEventKind.RuleBlocked or WafEventKind.AttackBlocked or WafEventKind.BodyTooLarge or WafEventKind.ContractRefused
                or WafEventKind.TokenRefused or WafEventKind.GraphQlRefused => RequestAction.Blocked,
            WafEventKind.RateLimited => RequestAction.RateLimited,
            WafEventKind.FailClosed => RequestAction.FailClosed,
            WafEventKind.Challenged => RequestAction.Challenged,
            WafEventKind.ChallengePassed => RequestAction.ChallengePassed,
            WafEventKind.ChallengeFailed => RequestAction.ChallengeFailed,
            WafEventKind.Banned => RequestAction.Banned,
            _ when context.Items.ContainsKey(HttpsEnforcementMiddleware.RedirectedItemKey) => RequestAction.Redirected,
            _ when context.Items.ContainsKey(RouteAccessMiddleware.RequiredItemKey) => RequestAction.AccessRequired,
            _ when feature.BackendError is not null => RequestAction.BackendUnavailable,
            _ when destination is not null => RequestAction.Forwarded,
            _ when route is not null => RequestAction.BackendUnavailable,
            _ when status == StatusCodes.Status404NotFound => RequestAction.NoRoute,
            _ => RequestAction.Answered,
        };

        return new RequestLogEntry(
            feature.StartedAt,
            (context.Connection.RemoteIpAddress ?? System.Net.IPAddress.None).ToString(),
            context.Request.Method,
            Truncate(context.Request.Host.Host, MaxHostLength)!,
            Truncate(context.Request.Path.HasValue ? context.Request.Path.Value! : "/", MaxPathLength)!,
            route,
            action,
            feature.Event,
            feature.RuleName,
            Truncate(feature.BackendError is null ? feature.Detail : feature.Detail is null ? feature.BackendError : $"{feature.BackendError} · {feature.Detail}", MaxDetailLength),
            Truncate(destination, MaxDestinationLength),
            status,
            Math.Round(elapsed.TotalMilliseconds, 3),
            feature.BackendTime is { } backend ? Math.Round(backend.TotalMilliseconds, 3) : null,
            Score: feature.Score,
            Findings: feature.Findings);
    }

    private static string? Truncate(string? text, int max) =>
        text is null || text.Length <= max ? text : text[..(max - 1)] + "…";
}

/// <summary>Pipeline registration for request logging.</summary>
public static class RequestLoggingApplicationBuilderExtensions
{
    /// <summary>Logs every request. Place first in the public pipeline, so even fail-closed answers are logged.</summary>
    public static IApplicationBuilder UseRequestLogging(this IApplicationBuilder app) =>
        app.UseMiddleware<RequestLoggingMiddleware>();
}
