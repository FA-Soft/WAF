using System.Globalization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Engine.RateLimiting;
using FASoft.Waf.Engine.Tokens;

namespace FASoft.Waf.Proxy;

/// <summary>
/// Judges every public request with the active <see cref="WafEngine"/>, in this order:
/// <list type="number">
/// <item>Rules: Block → 403; Challenge → the browser check (step 71); an explicit Allow skips the remaining checks but the token.</item>
/// <item>The route's bearer token (step 80) → 401, 403 without a required scope, or 503 while the provider's keys are not
/// read. It is identity, not filtering: an Allow rule does not skip it.</item>
/// <item>The route's GraphQL limits (step 81) → 400 with a GraphQL error body; an Allow rule skips them.</item>
/// <item>Rate limits → 429 with Retry-After, or the browser check; they can count GraphQL operations.</item>
/// <item>The route's API contract (step 79) → 400, 415, or 404/403 for an unknown endpoint.</item>
/// <item>Attack detection (path, query, headers, optionally the body) → 403. A request the contract accepts is still
/// inspected: a valid string can hold an injection.</item>
/// </list>
/// Fails closed: without an active engine, or when evaluation throws, the request gets 503 and is never
/// forwarded. In detection-only mode blocks are reported but not enforced.
/// </summary>
public sealed partial class WafMiddleware(
    RequestDelegate next, WafEngineHolder engines, IWafEventSink events, TimeProvider time, ILogger<WafMiddleware> logger,
    FASoft.Waf.Engine.Discovery.IApiDiscovery? discovery = null)
{
    /// <summary>Body of 403 responses. Deliberately generic: no rule names or reasons for attackers.</summary>
    public const string ForbiddenMessage = "Forbidden. The request was blocked by the web application firewall.";

    /// <summary>Body of 429 responses (in English; visitors get it in their language).</summary>
    public const string TooManyRequestsMessage = "Too many requests. Please slow down.";

    /// <summary>Body of 413 responses, when a route refuses bodies larger than its inspection limit.</summary>
    public const string BodyTooLargeMessage = "Request too large. The web application firewall cannot inspect a body of this size.";

    /// <summary>Body of 400 responses to a request that breaks the route's API contract (step 79).</summary>
    public const string ContractMessage = "Bad request. The request does not match what this API accepts.";

    /// <summary>Body of 415 responses: the API does not accept the request's content type.</summary>
    public const string UnsupportedMediaTypeMessage = "Unsupported media type. This API does not accept this type of content.";

    /// <summary>Body of 404 responses to an endpoint the API contract does not have.</summary>
    public const string NotFoundMessage = "Not found.";

    /// <summary>The message of the JSON answer to a client that must pass the browser check but is not a browser.</summary>
    public const string BrowserCheckMessage = "A browser check is needed. Open this address in a web browser.";

    /// <summary>Body of 401 responses to a request without a valid bearer token (step 80): no details for the client.</summary>
    public const string UnauthorizedMessage = "Unauthorized. A valid access token is required.";

    /// <summary>The message of the GraphQL error body of a request over its route's GraphQL limits (step 81).</summary>
    public const string GraphQlRefusedMessage = "Query refused by the gateway";

    /// <summary>Body of 403 responses to a valid token without a required scope, role or claim.</summary>
    public const string InsufficientScopeMessage = "Forbidden. The access token does not grant access to this resource.";

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        // Judge with the engine of the same configuration as the routes this request was routed by, so a
        // configuration swap can never pair new routes with old rules (or vice versa).
        var engine = engines.Resolve(HttpContextWafRequest.GetConfigTag(context));
        if (engine is null)
        {
            await FailClosedGuardMiddleware.RespondUnavailableAsync(context, events, time, engines.UnavailableReason).ConfigureAwait(false);
            return;
        }

        bool proceed;
        var request = new HttpContextWafRequest(context);
        try
        {
            proceed = await JudgeAsync(context, request, engine).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            return; // client went away; nothing to answer
        }
#pragma warning disable CA1031 // Fail closed on ANY evaluation error: never forward an unchecked request.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogEvaluationFailed(logger, ex, context.Request.Method, context.Request.Path);
            if (!context.Response.HasStarted)
            {
                await FailClosedGuardMiddleware.RespondUnavailableAsync(context, events, time, "WAF evaluation failed.").ConfigureAwait(false);
            }

            return;
        }

        if (proceed)
        {
            // API discovery (step 82): before the token or claims are changed, so the credentials the client sent count.
            var learn = discovery is not null && engine.DiscoveryFor(request.RouteName) is { } routeDiscovery
                ? await StartLearningAsync(context, request, engine, routeDiscovery).ConfigureAwait(false)
                : null;

            // The browser check's pass is the gateway's own; the backend never sees it.
            GatewayPages.RemoveCookies(context.Request, pair => pair.StartsWith(ChallengePasses.CookieName + "=", StringComparison.Ordinal));
            if (engine.TokenPolicyFor(request.RouteName) is { } tokenPolicy)
            {
                PassClaims(context.Request, tokenPolicy, request.Token);
            }

            // Outside the try: errors while proxying are backend errors (502), not WAF failures.
            Func<Task> forward = engine.ContractFor(request.RouteName) is { } contract && contract.Match(request) is { Exempt: false, Operation: { Responses.Count: > 0 } operation }
                ? () => ForwardAndCheckResponseAsync(context, request, engine, operation)
                : () => next(context);
            if (learn is not null && context.Items.ContainsKey(SampleItemKey))
            {
                var inner = forward;
                forward = () => ForwardAndSampleAsync(context, learn, inner);
            }
            if (engine.GraphQlPolicyFor(request.RouteName) is { HideFieldSuggestions: true } graphQl && graphQl.IsEndpoint(request.Path))
            {
                await ForwardWithoutSuggestionsAsync(context, engine.BodyPolicyFor(request.RouteName).MaxBodyBytes, forward).ConfigureAwait(false);
            }
            else
            {
                await forward().ConfigureAwait(false);
            }
        }
    }

    private const string SampleItemKey = "waf.discovery.sample";

    /// <summary>
    /// Sets up what API discovery learns of a forwarded request (step 82): whether it had credentials, whether the route's
    /// contract has it, and on routes that learn shapes, for a few requests per second, the JSON body.
    /// </summary>
    private async Task<DiscoveryFeature> StartLearningAsync(HttpContext context, HttpContextWafRequest request, WafEngine engine, FASoft.Waf.Core.Routing.RouteDiscoveryOptions options)
    {
        var contract = engine.ContractFor(request.RouteName);
        var operation = contract?.Match(request).Operation;
        var feature = new DiscoveryFeature
        {
            HasCredentials = DiscoveryFeature.CredentialsIn(context.Request),
            InContract = contract is null ? null : operation is not null,
            Deprecated = operation?.Deprecated == true,
            Stable = options.Stable,
        };
        context.Features.Set(feature);
        if (options.LearnShapes && discovery!.TakeShapeSample(request.RouteName!))
        {
            context.Items[SampleItemKey] = true;
            if (DiscoveryFeature.IsJson(DiscoveryFeature.MediaType(context.Request.ContentType)))
            {
                var body = request.ReadBody;
                if (body is null && MayHaveBody(context.Request))
                {
                    body = await RequestBodyReader.ReadAsync(context.Request, FASoft.Waf.Engine.Discovery.JsonShapes.MaxBytes, context.RequestAborted).ConfigureAwait(false);
                }

                if (body is { IsTruncated: false } && body.Content.Length is > 0 and <= FASoft.Waf.Engine.Discovery.JsonShapes.MaxBytes
                    && string.IsNullOrEmpty(body.ContentEncoding))
                {
                    feature.RequestJson = body.Content.ToArray();
                }
            }
        }

        return feature;
    }

    /// <summary>Forwards the request and keeps a copy of its JSON response (up to 64 KB) for API discovery to learn its shape.</summary>
    private static async Task ForwardAndSampleAsync(HttpContext context, DiscoveryFeature feature, Func<Task> forward)
    {
        var original = context.Response.Body;
        using var tee = new ResponseTee(original, FASoft.Waf.Engine.Discovery.JsonShapes.MaxBytes);
        context.Response.Body = tee;
        try
        {
            await forward().ConfigureAwait(false);
        }
        finally
        {
            context.Response.Body = original;
        }

        if (!tee.Truncated && tee.Copy.Length > 0 && context.Response.Headers.ContentEncoding.Count == 0
            && DiscoveryFeature.IsJson(DiscoveryFeature.MediaType(context.Response.ContentType)))
        {
            feature.ResponseJson = tee.Copy.ToArray();
        }
    }

    /// <summary>
    /// Forwards a request to a GraphQL endpoint whose field suggestions are hidden (step 81.2): the backend is asked for an
    /// uncompressed response, and its JSON (up to the inspection limit) reaches the client without "Did you mean …?".
    /// </summary>
    private static async Task ForwardWithoutSuggestionsAsync(HttpContext context, int limit, Func<Task> forward)
    {
        context.Request.Headers.Remove("Accept-Encoding");
        var original = context.Response.Body;
        using var filter = new SuggestionFilter(context.Response, original, limit);
        context.Response.Body = filter;
        try
        {
            await forward().ConfigureAwait(false);
        }
        finally
        {
            context.Response.Body = original;
        }

        await filter.CompleteAsync(context.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>
    /// Forwards the request and checks the response against the operation's responses in the API contract (step 79.2,
    /// log only): the response goes to the client unchanged and at once; a copy of its first part (up to the route's
    /// inspection limit) is checked when it is complete, and a problem is logged ("response breaks the API contract").
    /// </summary>
    private async Task ForwardAndCheckResponseAsync(HttpContext context, HttpContextWafRequest request, WafEngine engine, FASoft.Waf.Engine.Contracts.ContractOperation operation)
    {
        var original = context.Response.Body;
        using var tee = new ResponseTee(original, engine.BodyPolicyFor(request.RouteName).MaxBodyBytes);
        context.Response.Body = tee;
        try
        {
            await next(context).ConfigureAwait(false);
        }
        finally
        {
            context.Response.Body = original;
        }

        try
        {
            var encoding = context.Response.Headers.ContentEncoding;
            var problem = FASoft.Waf.Engine.Contracts.ApiContract.CheckResponse(
                operation, context.Response.StatusCode, context.Response.ContentType, tee.Copy, tee.Truncated, encoding.Count == 0 ? null : encoding.ToString());
            if (problem is not null)
            {
                Publish(request, WafEventKind.ContractResponse, operation.Display, context.Response.StatusCode, problem);
            }
        }
#pragma warning disable CA1031 // A check of a response that was already sent must never fail the request.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogResponseCheckFailed(logger, ex, operation.Display);
        }
    }

    /// <summary>Returns true when the request may be forwarded; otherwise the response has been written.</summary>
    private async Task<bool> JudgeAsync(HttpContext context, HttpContextWafRequest request, WafEngine engine)
    {

        // 1. Rules.
        var decision = engine.Rules.Evaluate(request);
        foreach (var match in decision.Matches)
        {
            if (match.Action == RuleAction.LogOnly)
            {
                Publish(request, WafEventKind.RuleLogged, match.RuleName, StatusCodes.Status200OK, IpListDetail(engine, match.RuleName, request));
            }
            else if (match.DetectionOnly)
            {
                Publish(request, WafEventKind.RuleDetected, match.RuleName, StatusCodes.Status200OK, IpListDetail(engine, match.RuleName, request));
            }
        }

        if (decision.IsBlocked)
        {
            Publish(request, WafEventKind.RuleBlocked, decision.DecidingRule!.RuleName, StatusCodes.Status403Forbidden,
                IpListDetail(engine, decision.DecidingRule.RuleName, request));
            await RespondForbiddenAsync(context).ConfigureAwait(false);
            return false;
        }

        if (decision.IsChallenged)
        {
            var rule = decision.DecidingRule!;
            var status = rule.NonBrowserAnswer == ChallengeFallback.TooManyRequests ? StatusCodes.Status429TooManyRequests : StatusCodes.Status403Forbidden;
            await RespondChallengeAsync(context, request, rule.RuleName, status, retryAfter: null).ConfigureAwait(false);
            return false;
        }

        // 2. The route's bearer token (step 80): identity, so an Allow rule does not skip it.
        if (engine.TokenPolicyFor(request.RouteName) is { } tokenPolicy
            && !await CheckTokenAsync(context, request, engine, tokenPolicy).ConfigureAwait(false))
        {
            return false;
        }

        if (decision.DecidingRule is not null)
        {
            return true; // explicit Allow rule: trusted, skip rate limits and attack detection
        }

        // 3. The route's GraphQL limits (step 81): the request is read here, before the rate limits, which can count its
        //    operations; its body is read once, for these limits, the API contract and attack detection.
        var policy = engine.BodyPolicyFor(request.RouteName);
        RequestBody? body = null;
        var bodyRead = false;
        FASoft.Waf.Engine.GraphQl.GraphQlCheck? graphQl = null;
        if (engine.GraphQlPolicyFor(request.RouteName) is { } graphQlPolicy && graphQlPolicy.Applies(request))
        {
            if (MayHaveBody(context.Request))
            {
                body = await RequestBodyReader.ReadAsync(context.Request, policy.MaxBodyBytes, context.RequestAborted).ConfigureAwait(false);
                request.ReadBody = body;
                bodyRead = true;
            }

            graphQl = graphQlPolicy.Check(request, body);
            if (graphQl is { AskForQuery: true, Problem: null } && graphQlPolicy.Mode == FASoft.Waf.Core.Routing.GraphQlMode.Enforce && !engine.DetectionOnly)
            {
                await RespondPersistedQueryNotFoundAsync(context).ConfigureAwait(false);
                return false;
            }

            if (graphQl?.Problem is { } problem)
            {
                if (graphQlPolicy.Mode == FASoft.Waf.Core.Routing.GraphQlMode.Enforce && !engine.DetectionOnly)
                {
                    Publish(request, WafEventKind.GraphQlRefused, graphQl.OperationName, StatusCodes.Status400BadRequest, problem);
                    await RespondGraphQlRefusedAsync(context).ConfigureAwait(false);
                    return false;
                }

                Publish(request, WafEventKind.GraphQlDetected, graphQl.OperationName, StatusCodes.Status200OK, problem);
            }

            request.GraphQlOperations = graphQl?.Operations;
        }

        // 4. Rate limits.
        var rate = engine.RateLimiter.Check(request);
        if (rate.Outcome == RateLimitOutcome.Limited)
        {
            Publish(request, WafEventKind.RateLimited, rate.RuleName!, StatusCodes.Status429TooManyRequests);
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            context.Response.Headers.RetryAfter = ((int)rate.RetryAfter.TotalSeconds).ToString(CultureInfo.InvariantCulture);
            await VisitorTexts.WritePlainAsync(context, TooManyRequestsMessage).ConfigureAwait(false);
            return false;
        }

        if (rate.Outcome == RateLimitOutcome.Challenge)
        {
            await RespondChallengeAsync(context, request, rate.RuleName!, StatusCodes.Status429TooManyRequests, rate.RetryAfter).ConfigureAwait(false);
            return false;
        }

        if (rate.Outcome == RateLimitOutcome.WouldLimit)
        {
            Publish(request, WafEventKind.RateLimitDetected, rate.RuleName!, StatusCodes.Status200OK);
        }

        // The body, by the route's settings (or the global ones): read once, for the API contract and attack detection.
        var contract = engine.ContractFor(request.RouteName);
        var inspects = engine.Detector.InspectsAnything(request);
        if (!bodyRead && (policy.InspectBody && inspects || contract is not null) && MayHaveBody(context.Request))
        {
            body = await RequestBodyReader.ReadAsync(context.Request, policy.MaxBodyBytes, context.RequestAborted).ConfigureAwait(false);
            request.ReadBody = body;
        }

        // 5. The route's API contract (step 79): what the API accepts, before looking for attacks in it.
        if (contract is not null && contract.Check(request, body) is { } violation)
        {
            if (violation.Refuse && contract.Mode == FASoft.Waf.Core.Routing.ApiContractMode.Enforce && !engine.DetectionOnly)
            {
                Publish(request, WafEventKind.ContractRefused, violation.Operation, violation.StatusCode, violation.Reason);
                context.Response.StatusCode = violation.StatusCode;
                await VisitorTexts.WritePlainAsync(context, violation.StatusCode switch
                {
                    StatusCodes.Status415UnsupportedMediaType => UnsupportedMediaTypeMessage,
                    StatusCodes.Status404NotFound => NotFoundMessage,
                    StatusCodes.Status403Forbidden => ForbiddenMessage,
                    _ => ContractMessage,
                }).ConfigureAwait(false);
                return false;
            }

            Publish(request, WafEventKind.ContractDetected, violation.Operation, StatusCodes.Status200OK, violation.Reason);
        }

        // 6. Attack detection (nothing to do when every category is off or excluded for this request).
        if (!inspects)
        {
            return true;
        }

        if (!policy.InspectBody)
        {
            body = null; // read for the contract only: the route does not inspect bodies
        }

        if (body is not null && policy.WhenBodyTooLarge != BodyTooLargeAction.InspectFirstPart && AttackDetector.IsTooLarge(body, policy.MaxBodyBytes))
        {
            var tooLarge = string.Create(CultureInfo.InvariantCulture, $"Body larger than the inspection limit of {policy.MaxBodyBytes:N0} bytes.");
            if (policy.WhenBodyTooLarge == BodyTooLargeAction.LogOnly)
            {
                Publish(request, WafEventKind.BodyTooLargeLogged, BodyInspectionPolicy.RuleName, StatusCodes.Status200OK, tooLarge + " Only that part was inspected.");
            }
            else if (engine.DetectionOnly)
            {
                Publish(request, WafEventKind.BodyTooLargeDetected, BodyInspectionPolicy.RuleName, StatusCodes.Status200OK, tooLarge);
            }
            else
            {
                Publish(request, WafEventKind.BodyTooLarge, BodyInspectionPolicy.RuleName, StatusCodes.Status413PayloadTooLarge, tooLarge);
                context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                await VisitorTexts.WritePlainAsync(context, BodyTooLargeMessage).ConfigureAwait(false);
                return false;
            }
        }

        // Detection-only mode is for tuning: every finding. Otherwise inspection stops once the request is blocked.
        var result = engine.Detector.Analyze(request, body, policy, complete: engine.DetectionOnly, graphQl: graphQl is { Problem: null } ? graphQl : null);
        if (result.Deciding is not { } finding)
        {
            return true;
        }

        // Cookie values are session secrets and some headers carry credentials or API keys: name the cookie or header,
        // but never record (part of) its value.
        string Snippet(AttackFinding f) => f.Location switch
        {
            RequestLocation.Cookie => "(cookie value not logged)",
            RequestLocation.Header when f.Name is not null && engine.SecretHeaders.Contains(f.Name) => "(header value not logged)",
            _ => f.Snippet,
        };
        var detail = $"{finding.Category} in {finding.Location}{(finding.Name is null ? string.Empty : $" '{finding.Name}'")}: {Snippet(finding)}";
        var findings = LoggedFindings.Serialize(result.Findings, Snippet);

        // The score reaches the threshold: block, unless the gateway is in detection-only mode.
        if (result.Blocks && !engine.DetectionOnly)
        {
            Publish(request, WafEventKind.AttackBlocked, finding.SignatureId, StatusCodes.Status403Forbidden, detail, result.Score, findings);
            await RespondForbiddenAsync(context).ConfigureAwait(false);
            return false;
        }

        // Detection-only mode, or categories in "log only" mode that would make it reach the threshold: "would block".
        // Below the threshold: logged, so the findings can be seen when tuning.
        var kind = result.WouldBlock ? WafEventKind.AttackDetected : WafEventKind.AttackBelowThreshold;
        Publish(request, kind, finding.SignatureId, StatusCodes.Status200OK, detail, result.Score, findings);
        return true;
    }

    /// <summary>
    /// Checks the route's bearer token (step 80). Returns false when the request was refused (401, 403 or 503, with
    /// <c>WWW-Authenticate</c> and no details for the client); the request log gets the reason and the token's subject.
    /// </summary>
    private async Task<bool> CheckTokenAsync(HttpContext context, HttpContextWafRequest request, WafEngine engine, RouteTokenPolicy policy)
    {
        var keys = context.RequestServices?.GetService(typeof(IdentityProviderKeys)) as IdentityProviderKeys ?? new IdentityProviderKeys(time);
        var check = await policy.CheckAsync(request, keys, time.GetUtcNow()).ConfigureAwait(false);
        request.Token = check;
        if (check.Passes)
        {
            request.TokenSubject = check.Subject;
            return true;
        }

        if (policy.Mode != FASoft.Waf.Core.Routing.RouteTokenMode.Enforce || engine.DetectionOnly)
        {
            Publish(request, WafEventKind.TokenDetected, check.Reason, StatusCodes.Status200OK, check.Detail);
            return true;
        }

        Publish(request, WafEventKind.TokenRefused, check.Reason, check.StatusCode, check.Detail);
        context.Response.StatusCode = check.StatusCode;
        context.Response.Headers.CacheControl = "no-store";
        if (check.Challenge is { } challenge)
        {
            context.Response.Headers.WWWAuthenticate = challenge;
        }

        if (check.Outcome == TokenOutcome.Unavailable)
        {
            context.Response.Headers.RetryAfter = FailClosedGuardMiddleware.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        }

        await VisitorTexts.WritePlainAsync(context, check.Outcome switch
        {
            TokenOutcome.Forbidden => InsufficientScopeMessage,
            TokenOutcome.Unavailable => FailClosedGuardMiddleware.UnavailableMessage,
            _ => UnauthorizedMessage,
        }).ConfigureAwait(false);
        return false;
    }

    /// <summary>
    /// Before forwarding on a route with a token: the claim headers the client sent are removed (they cannot be forged),
    /// those of a valid token are set, and the token is removed when the route says so.
    /// </summary>
    private static void PassClaims(HttpRequest request, RouteTokenPolicy policy, TokenCheck? check)
    {
        foreach (var name in policy.ClaimHeaderNames)
        {
            request.Headers.Remove(name);
        }

        if (check is not { Outcome: TokenOutcome.Valid })
        {
            return;
        }

        foreach (var (name, value) in check.Headers)
        {
            request.Headers[name] = value;
        }

        if (policy.RemoveToken)
        {
            switch (policy.Source)
            {
                case FASoft.Waf.Core.Routing.TokenSource.Header:
                    request.Headers.Remove(policy.SourceName!);
                    break;
                case FASoft.Waf.Core.Routing.TokenSource.Cookie:
                    var cookie = policy.SourceName + "=";
                    GatewayPages.RemoveCookies(request, pair => pair.StartsWith(cookie, StringComparison.Ordinal));
                    break;
                default:
                    request.Headers.Remove("Authorization");
                    break;
            }
        }
    }

    /// <summary>"Client address on IP list 'spamhaus-drop'" when an IP list made the rule match (step 70); null otherwise.</summary>
    private static string? IpListDetail(WafEngine engine, string ruleName, HttpContextWafRequest request) =>
        engine.Rules.IpListOf(ruleName, request) is { } list ? IpListDetailPrefix + list + "'" : null;

    /// <summary>The start of the detail of a rule event caused by an IP list; the traffic counts read the list name from it.</summary>
    public const string IpListDetailPrefix = TrafficClassifier.IpListDetailPrefix;

    private static bool MayHaveBody(HttpRequest request) =>
        !HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method) && !HttpMethods.IsOptions(request.Method)
        && !HttpMethods.IsTrace(request.Method);

    /// <summary>
    /// The browser check (step 71). A browser asking for a page is sent to it (302) and comes back to the same address,
    /// or, for a form it posted, to the page that showed the form (a POST is never replayed). Anything else gets
    /// <paramref name="status"/> with a short JSON body.
    /// </summary>
    private Task RespondChallengeAsync(HttpContext context, HttpContextWafRequest request, string ruleName, int status, TimeSpan? retryAfter)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (GatewayPages.WantsPage(context.Request))
        {
            var returnUrl = HttpMethods.IsGet(context.Request.Method) || HttpMethods.IsHead(context.Request.Method)
                ? GatewayPages.SafeReturn(context.Request.Path + context.Request.QueryString, "/")
                : GatewayPages.SameSiteReferrer(context.Request, "/");
            Publish(request, WafEventKind.Challenged, ruleName, StatusCodes.Status302Found);
            context.Response.StatusCode = StatusCodes.Status302Found;
            context.Response.Headers.Location = ChallengeEndpoints.PageFor(returnUrl);
            return Task.CompletedTask;
        }

        Publish(request, WafEventKind.Challenged, ruleName, status);
        context.Response.StatusCode = status;
        if (retryAfter is { } wait)
        {
            context.Response.Headers.RetryAfter = ((int)wait.TotalSeconds).ToString(CultureInfo.InvariantCulture);
        }

        var language = VisitorTexts.LanguageOf(context.Request);
        VisitorTexts.MarkLanguage(context.Response, language);
        context.Response.ContentType = "application/json; charset=utf-8";
        return context.Response.WriteAsync(
            System.Text.Json.JsonSerializer.Serialize(new
            {
                error = "browser check required",
                message = VisitorTexts.Get(language, BrowserCheckMessage),
                challenge = ChallengeEndpoints.Path,
            }),
            context.RequestAborted);
    }

    /// <summary>
    /// The answer of a GraphQL server to the hash of an automatic persisted query it does not know (Apollo APQ): the client
    /// sends the request again with the query, which the gateway then checks (step 81.2).
    /// </summary>
    private static Task RespondPersistedQueryNotFoundAsync(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.ContentType = "application/json; charset=utf-8";
        context.Response.Headers.CacheControl = "no-store";
        return context.Response.WriteAsync("""{"errors":[{"message":"PersistedQueryNotFound","extensions":{"code":"PERSISTED_QUERY_NOT_FOUND"}}]}""", context.RequestAborted);
    }

    /// <summary>400 with a GraphQL-shaped body, so GraphQL clients show the refusal like any other error; no details.</summary>
    private static Task RespondGraphQlRefusedAsync(HttpContext context)
    {
        var language = VisitorTexts.LanguageOf(context.Request);
        VisitorTexts.MarkLanguage(context.Response, language);
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        context.Response.ContentType = "application/json; charset=utf-8";
        return context.Response.WriteAsync(
            System.Text.Json.JsonSerializer.Serialize(new { errors = new[] { new { message = VisitorTexts.Get(language, GraphQlRefusedMessage) } } }),
            context.RequestAborted);
    }

    private static Task RespondForbiddenAsync(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return VisitorTexts.WritePlainAsync(context, ForbiddenMessage);
    }

    private void Publish(HttpContextWafRequest request, WafEventKind kind, string ruleName, int status, string? detail = null, int? score = null, string? findings = null)
    {
        var wafEvent = new WafEvent(
            time.GetUtcNow(), kind, request.ClientIp, request.Method, request.Host, request.Path, request.RouteName, ruleName, status, detail, score, findings);
        RequestLogFeature.Record(request.Context, wafEvent);
        events.Publish(wafEvent);
    }

    [LoggerMessage(EventId = 301, Level = LogLevel.Warning, Message = "The response check of {Operation} against the API contract failed; the response was not affected.")]
    private static partial void LogResponseCheckFailed(ILogger logger, Exception exception, string operation);

    [LoggerMessage(EventId = 300, Level = LogLevel.Error, Message = "WAF evaluation failed for {Method} {Path}; the request was refused (fail-closed).")]
    private static partial void LogEvaluationFailed(ILogger logger, Exception exception, string method, PathString path);
}

/// <summary>
/// Refuses all public traffic with 503 while no WAF engine is active (fail-closed). The admin listener
/// is handled before this guard and stays reachable.
/// </summary>
public sealed class FailClosedGuardMiddleware(RequestDelegate next, WafEngineHolder engines, IWafEventSink events, TimeProvider time)
{
    /// <summary>Body of 503 responses.</summary>
    public const string UnavailableMessage = "Service unavailable. The web application firewall is not ready.";

    /// <summary>Retry-After for 503 responses, in seconds.</summary>
    public const int RetryAfterSeconds = 30;

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        return engines.Current is null
            ? RespondUnavailableAsync(context, events, time, engines.UnavailableReason)
            : next(context);
    }

    internal static Task RespondUnavailableAsync(HttpContext context, IWafEventSink events, TimeProvider time, string? reason)
    {
        var request = new HttpContextWafRequest(context);
        var wafEvent = new WafEvent(
            time.GetUtcNow(), WafEventKind.FailClosed, request.ClientIp, request.Method, request.Host, request.Path,
            RouteName: null, RuleName: string.Empty, StatusCodes.Status503ServiceUnavailable, reason);
        RequestLogFeature.Record(context, wafEvent);
        events.Publish(wafEvent);

        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        context.Response.Headers.RetryAfter = RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        return VisitorTexts.WritePlainAsync(context, UnavailableMessage);
    }
}

/// <summary>Default event sink: writes security events to the application log.</summary>
public sealed partial class LoggingWafEventSink : IWafEventSink, IDisposable
{
    /// <summary>
    /// Most WAF events written to the application log per minute; the rest are counted and summarized in one line.
    /// Every request, blocked or not, is still in the request log (events.db). Without this cap an attack flood would
    /// write one line per blocked request: the console logger blocks callers once its queue is full (slowing all
    /// traffic, not only the attack), and journald or the Windows Event Log would take thousands of writes a second.
    /// </summary>
    public const int MaxLinesPerMinute = 60;

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);

    private readonly ILogger<LoggingWafEventSink> _logger;
    private readonly TimeProvider _time;
    private readonly Lock _lock = new();
    private DateTimeOffset _windowStart = DateTimeOffset.MinValue;
    private int _written;
    private long _suppressed;
    private DateTimeOffset _suppressedSince;
    private ITimer? _flushTimer;

    public LoggingWafEventSink(ILogger<LoggingWafEventSink> logger, TimeProvider time)
    {
        _logger = logger;
        _time = time;
    }

    public void Publish(WafEvent wafEvent)
    {
        ArgumentNullException.ThrowIfNull(wafEvent);

        var now = _time.GetUtcNow();
        (long Count, DateTimeOffset Since) summary = default;
        bool write;
        lock (_lock)
        {
            if (now - _windowStart >= Window)
            {
                summary = TakeSuppressed();
                _windowStart = now;
                _written = 0;
            }

            write = _written < MaxLinesPerMinute;
            if (write)
            {
                _written++;
            }
            else if (_suppressed++ == 0)
            {
                // Also written when the flood stops: at the end of this window, or with the next event after it.
                _suppressedSince = now;
                var due = _windowStart + Window - now;
                _flushTimer ??= _time.CreateTimer(_ => FlushSuppressed(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
                _flushTimer.Change(due > TimeSpan.Zero ? due : TimeSpan.Zero, Timeout.InfiniteTimeSpan);
            }
        }

        // Outside the lock: a logger may block.
        if (summary.Count > 0)
        {
            LogSuppressed(_logger, summary.Count, summary.Since, MaxLinesPerMinute);
        }

        if (write)
        {
            LogEvent(_logger, wafEvent.Kind, wafEvent.RuleName, wafEvent.ClientIp, wafEvent.Method, wafEvent.Host, wafEvent.Path, wafEvent.StatusCode, wafEvent.Detail ?? string.Empty);
        }
    }

    /// <summary>Writes the summary of events not written yet (at the end of a window and on shutdown).</summary>
    public void FlushSuppressed()
    {
        (long Count, DateTimeOffset Since) summary;
        lock (_lock)
        {
            summary = TakeSuppressed();
        }

        if (summary.Count > 0)
        {
            LogSuppressed(_logger, summary.Count, summary.Since, MaxLinesPerMinute);
        }
    }

    public void Dispose()
    {
        _flushTimer?.Dispose();
        FlushSuppressed();
    }

    private (long Count, DateTimeOffset Since) TakeSuppressed()
    {
        var taken = (_suppressed, _suppressedSince);
        _suppressed = 0;
        return taken;
    }

    [LoggerMessage(EventId = 200, Level = LogLevel.Warning,
        Message = "{Kind} '{RuleName}': {ClientIp} {Method} {Host}{Path} -> {StatusCode} {Detail}")]
    private static partial void LogEvent(ILogger logger, WafEventKind kind, string ruleName, System.Net.IPAddress clientIp, string method, string host, string path, int statusCode, string detail);

    [LoggerMessage(EventId = 201, Level = LogLevel.Warning,
        Message = "{Count} more WAF events since {Since:u} are not in this log (at most {Limit} a minute are written here); every request is in the request log.")]
    private static partial void LogSuppressed(ILogger logger, long count, DateTimeOffset since, int limit);
}

/// <summary>Pipeline registration for the WAF middleware.</summary>
public static class WafApplicationBuilderExtensions
{
    /// <summary>503 for public traffic while no WAF engine is active. Place after client-IP resolution.</summary>
    public static IApplicationBuilder UseFailClosedGuard(this IApplicationBuilder app) =>
        app.UseMiddleware<FailClosedGuardMiddleware>();

    /// <summary>Rules, rate limits and attack detection. Place after client-IP resolution and routing.</summary>
    public static IApplicationBuilder UseWaf(this IApplicationBuilder app) =>
        app.UseMiddleware<WafMiddleware>();
}
