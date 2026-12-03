using System.Net;

namespace FASoft.Waf.Engine;

/// <summary>Kind of security event.</summary>
public enum WafEventKind
{
    /// <summary>A Block rule rejected the request (HTTP 403).</summary>
    RuleBlocked,

    /// <summary>A Block rule matched in detection-only mode; the request was let through.</summary>
    RuleDetected,

    /// <summary>A LogOnly rule matched.</summary>
    RuleLogged,

    /// <summary>An attack was detected and the request rejected (HTTP 403).</summary>
    AttackBlocked,

    /// <summary>An attack was detected in detection-only mode; the request was let through.</summary>
    AttackDetected,

    /// <summary>A request exceeded a rate limit and was rejected (HTTP 429).</summary>
    RateLimited,

    /// <summary>A request exceeded a rate limit in detection-only mode and was let through.</summary>
    RateLimitDetected,

    /// <summary>The WAF could not judge the request (unavailable or failed); it was rejected (HTTP 503).</summary>
    FailClosed,

    /// <summary>The body was larger than the inspection limit and the route refuses such bodies (HTTP 413).</summary>
    BodyTooLarge,

    /// <summary>As <see cref="BodyTooLarge"/>, in detection-only mode; the request was let through.</summary>
    BodyTooLargeDetected,

    /// <summary>The body was larger than the inspection limit; the first part was inspected, the request forwarded and logged.</summary>
    BodyTooLargeLogged,

    /// <summary>
    /// Attack detection found something, but the anomaly score stayed below the threshold (step 67): forwarded and logged.
    /// </summary>
    AttackBelowThreshold,

    /// <summary>
    /// A Challenge rule or rate limit asked the client to pass the browser check (step 71): a browser is sent to the
    /// check page (302), another client refused with 403 or 429. Rule name: the rule or limit.
    /// </summary>
    Challenged,

    /// <summary>The client solved the browser check and got a pass (step 71).</summary>
    ChallengePassed,

    /// <summary>The client sent a wrong, expired, reused or foreign answer to the browser check (step 71, 403).</summary>
    ChallengeFailed,

    /// <summary>The client address is banned (step 72): refused with 403 without inspecting the request.</summary>
    Banned,

    /// <summary>
    /// The request breaks the API contract of its route (step 79): refused with 400, 415, or 404/403 for an unknown
    /// endpoint. Rule name: the operation ("POST /pets" or "unknown endpoint"); detail: the reason.
    /// </summary>
    ContractRefused,

    /// <summary>As <see cref="ContractRefused"/>, in Log only mode (or detection-only): forwarded and logged as "would be refused".</summary>
    ContractDetected,

    /// <summary>
    /// The response breaks the API contract (step 79.2, always log only): a status, content type or field the operation
    /// does not describe, such as a <c>passwordHash</c> that leaks. Status: the response's.
    /// </summary>
    ContractResponse,

    /// <summary>
    /// The request has no valid bearer token for its route (step 80): refused with 401, 403 (a valid token without a
    /// required scope, role or claim) or 503 (the provider's keys were never read). Rule name: the short reason, e.g.
    /// <c>expired</c>; detail: the reason in a sentence with the token's subject, never the token.
    /// </summary>
    TokenRefused,

    /// <summary>As <see cref="TokenRefused"/>, in Log only mode (or detection-only): forwarded and logged as "would be refused".</summary>
    TokenDetected,

    /// <summary>
    /// A GraphQL request over its route's limits (step 81): refused with 400. Rule name: the operation's name (or
    /// "anonymous"); detail: the reason, e.g. <c>depth 14 &gt; 10</c> or <c>introspection blocked</c>.
    /// </summary>
    GraphQlRefused,

    /// <summary>As <see cref="GraphQlRefused"/>, in Log only mode (or detection-only): forwarded and logged as "would be refused".</summary>
    GraphQlDetected,
}

/// <summary>A security event, e.g. a request rejected by a rule.</summary>
/// <param name="Timestamp">When it happened.</param>
/// <param name="Kind">What happened.</param>
/// <param name="ClientIp">Resolved client IP.</param>
/// <param name="Method">HTTP method.</param>
/// <param name="Host">Host name.</param>
/// <param name="Path">URL path.</param>
/// <param name="RouteName">Matched route, if any.</param>
/// <param name="RuleName">Rule, rate limit or signature responsible; empty for fail-closed events.</param>
/// <param name="StatusCode">Status code sent (200 when the request was let through).</param>
/// <param name="Detail">Extra information, e.g. attack category, location and matching snippet.</param>
/// <param name="Score">Attack events: the anomaly score (step 67).</param>
/// <param name="Findings">Attack events: every finding, as <see cref="Detection.LoggedFindings.Serialize"/> wrote them.</param>
public sealed record WafEvent(
    DateTimeOffset Timestamp,
    WafEventKind Kind,
    IPAddress ClientIp,
    string Method,
    string Host,
    string Path,
    string? RouteName,
    string RuleName,
    int StatusCode,
    string? Detail = null,
    int? Score = null,
    string? Findings = null);

/// <summary>
/// Receives security events. Implementations must be fast and must not throw; slow work (e.g. writing to a
/// database) belongs on a background queue.
/// </summary>
public interface IWafEventSink
{
    void Publish(WafEvent wafEvent);
}
