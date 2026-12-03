using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Core.Routing;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.Web;

/// <summary>Form model of the "Test a request" page.</summary>
internal sealed class TestRequestModel : IValidatableObject
{
    [Required(ErrorMessage = "Choose a method.")]
    public string Method { get; set; } = "GET";

    [Required(ErrorMessage = "Enter a host name, e.g. www.example.com.")]
    public string Host { get; set; } = "www.example.com";

    [Required(ErrorMessage = "Enter a path; it starts with /, e.g. /admin.")]
    public string Path { get; set; } = "/";

    public string? Query { get; set; }

    [Required(ErrorMessage = "Enter the client's IP address, e.g. 203.0.113.10.")]
    public string ClientIp { get; set; } = "203.0.113.10";

    /// <summary>Country of the simulated client (two letters); empty: its location is not known.</summary>
    public string? Country { get; set; }

    /// <summary>Region of the simulated client.</summary>
    public string? Region { get; set; }

    /// <summary>Network number (ASN) of the simulated client.</summary>
    public string? Asn { get; set; }

    /// <summary>The simulated client is a known proxy.</summary>
    public bool IsProxy { get; set; }

    /// <summary>The simulated client is a verified search engine crawler (step 71).</summary>
    public bool VerifiedSearchEngine { get; set; }

    /// <summary>The simulated visitor already passed the browser check (step 71).</summary>
    public bool HasChallengePass { get; set; }

    /// <summary>Route the request is assumed to match; empty for "no route".</summary>
    public string? Route { get; set; }

    /// <summary>One header per line: <c>Name: value</c>.</summary>
    public string? Headers { get; set; }

    public string? ContentType { get; set; }

    public string? Body { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!string.IsNullOrEmpty(Path) && Path[0] != '/')
        {
            yield return new ValidationResult("The path must start with /, e.g. /admin.", [nameof(Path)]);
        }

        if (!string.IsNullOrEmpty(ClientIp) && !StrictIpAddress.TryParse(ClientIp.Trim(), out _))
        {
            yield return new ValidationResult("This is not a valid IP address. Use e.g. 203.0.113.10 or 2001:db8::1.", [nameof(ClientIp)]);
        }

        if (!string.IsNullOrWhiteSpace(Country) && !CountryCodes.IsValid(Country.Trim()))
        {
            yield return new ValidationResult("Enter a two-letter country code, e.g. BE, or leave it empty.", [nameof(Country)]);
        }

        if (!string.IsNullOrWhiteSpace(Asn) && !uint.TryParse(Asn.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
        {
            yield return new ValidationResult("Enter the network number (ASN) as digits, e.g. 15169, or leave it empty.", [nameof(Asn)]);
        }

        var line = 0;
        foreach (var header in (Headers ?? string.Empty).Split('\n'))
        {
            line++;
            if (header.Trim().Length > 0 && header.IndexOf(':', StringComparison.Ordinal) <= 0)
            {
                yield return new ValidationResult($"Header line {line} needs the form 'Name: value'.", [nameof(Headers)]);
            }
        }
    }
}

/// <summary>What the WAF would do with a test request, in plain language.</summary>
/// <param name="Blocked">True when the request would be rejected.</param>
/// <param name="Summary">One sentence, e.g. "Blocked by rule 'no-admin'."</param>
/// <param name="Details">Further observations (log-only matches, detection-only blocks, …).</param>
/// <param name="Detection">What attack detection found: every finding, the score and the threshold (step 67).</param>
/// <param name="Challenged">True when the visitor would first get the browser check (step 71).</param>
internal sealed record TestRequestResult(bool Blocked, string Summary, IReadOnlyList<string> Details, DetectionResult? Detection = null, bool Challenged = false);

/// <summary>
/// Runs a test request through the active WAF engine without sending it anywhere: rules and attack detection
/// are evaluated exactly as for real traffic; rate limits are not counted.
/// </summary>
internal static class RequestTester
{
    /// <param name="access">The sign-in settings of the route the request is assumed to match, if it has any.</param>
    /// <param name="keys">The identity providers' keys, to check the route's token (step 80); not checked when null.</param>
    /// <param name="now">The time the token is checked at; now when null.</param>
    public static TestRequestResult Run(
        WafEngine engine, TestRequestModel model, RouteAccessOptions? access = null, FASoft.Waf.Engine.Tokens.IdentityProviderKeys? keys = null, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(model);

        var request = new SimulatedRequest(model);
        var details = new List<string>();

        var decision = engine.Rules.Evaluate(request);
        foreach (var match in decision.Matches)
        {
            if (match.Action == RuleAction.LogOnly)
            {
                details.Add(Text.T("Rule '{0}' matched and would be logged.", match.RuleName));
            }
            else if (match.DetectionOnly && match.Action == RuleAction.Challenge)
            {
                details.Add(Text.T("Rule '{0}' would ask for the browser check, but it is in detection-only mode: logged, not enforced.", match.RuleName));
            }
            else if (match.DetectionOnly)
            {
                details.Add(Text.T("Rule '{0}' would block this request, but it is in detection-only mode: logged, not blocked.", match.RuleName));
            }
            else if (match.Passed && request.HasChallengePass)
            {
                details.Add(Text.T("Rule '{0}' asks for the browser check; this visitor has a valid pass, so the other rules are checked.", match.RuleName));
            }
        }

        if (decision.IsBlocked)
        {
            return new TestRequestResult(true, Text.T("Blocked (403) by rule '{0}'.", decision.DecidingRule!.RuleName), details);
        }

        if (decision.IsChallenged)
        {
            var rule = decision.DecidingRule!;
            details.Add(rule.NonBrowserAnswer == ChallengeFallback.TooManyRequests
                ? Text.T("A client that is not a browser (an API client, a script) would get 429 with a JSON body.")
                : Text.T("A client that is not a browser (an API client, a script) would get 403 with a JSON body."));
            return new TestRequestResult(false, Text.T("Would be challenged by rule '{0}': a browser is sent to the browser check first, and gets through with a valid pass.", rule.RuleName), details, Challenged: true);
        }

        // The route's token (step 80), as the WAF checks it: after the rules, also for an Allow rule. The check is in memory
        // (the keys are already read), so waiting for it here does not block on anything.
        if (keys is not null && engine.TokenPolicyFor(request.RouteName) is { } tokenPolicy)
        {
            var check = tokenPolicy.CheckAsync(request, keys, now ?? DateTimeOffset.UtcNow).GetAwaiter().GetResult();
            switch (check.Outcome)
            {
                case FASoft.Waf.Engine.Tokens.TokenOutcome.Open:
                    details.Add(Text.T("This path needs no token on this route."));
                    break;
                case FASoft.Waf.Engine.Tokens.TokenOutcome.Valid:
                    details.Add(Text.T("The token is valid for this route. {0}", Text.Message(check.Detail)));
                    break;
                default:
                    if (tokenPolicy.Mode == FASoft.Waf.Core.Routing.RouteTokenMode.Enforce && !engine.DetectionOnly)
                    {
                        details.Add(Text.Message(check.Detail));
                        return new TestRequestResult(true, Text.T("Refused ({0}): no valid token for this route ({1}).", check.StatusCode, check.Reason), details);
                    }

                    details.Add(Text.T("The token would refuse this request ({0}, {1}), but it is in log-only mode or detection-only is on: logged, not refused. {2}",
                        check.StatusCode, check.Reason, Text.Message(check.Detail)));
                    break;
            }
        }

        if (decision.DecidingRule is not null)
        {
            return new TestRequestResult(false, Text.T("Allowed by rule '{0}'. Attack detection and rate limits are skipped for this request.", decision.DecidingRule.RuleName), details);
        }

        var policy = engine.BodyPolicyFor(request.RouteName);
        var bytes = string.IsNullOrEmpty(model.Body) ? null : Encoding.UTF8.GetBytes(model.Body);
        var body = bytes is null || !policy.InspectBody
            ? null
            : new RequestBody(model.ContentType ?? "text/plain", bytes.AsMemory(0, Math.Min(bytes.Length, policy.MaxBodyBytes)), IsTruncated: bytes.Length > policy.MaxBodyBytes);
        // The route's GraphQL limits (step 81), as the WAF checks them: before the rate limits and attack detection.
        FASoft.Waf.Engine.GraphQl.GraphQlCheck? graphQl = null;
        if (engine.GraphQlPolicyFor(request.RouteName) is { } graphQlPolicy)
        {
            var graphQlBody = bytes is null ? null
                : new RequestBody(model.ContentType ?? "application/json", bytes.AsMemory(0, Math.Min(bytes.Length, policy.MaxBodyBytes)), IsTruncated: bytes.Length > policy.MaxBodyBytes);
            graphQl = graphQlPolicy.Check(request, graphQlBody);
            if (graphQl?.Problem is { } problem)
            {
                if (graphQlPolicy.Mode == FASoft.Waf.Core.Routing.GraphQlMode.Enforce && !engine.DetectionOnly)
                {
                    return new TestRequestResult(true, Text.T("Refused (400) by the GraphQL limits of the route: {0}.", problem), details);
                }

                details.Add(Text.T("The GraphQL limits would refuse this request ({0}), but they are in log-only mode or detection-only is on: logged, not refused.", problem));
            }
            else if (graphQl is not null)
            {
                details.Add(Text.T("A GraphQL request within the route's limits ({0}): its arguments and variables are inspected one by one.", graphQl.OperationName));
            }
        }

        if (bytes is not null && !policy.InspectBody)
        {
            details.Add(Text.T("The body is not inspected: body inspection is off for this route."));
        }

        if (body is not null && engine.Detector.InspectsAnything(request) && AttackDetector.IsTooLarge(body, policy.MaxBodyBytes))
        {
            switch (policy.WhenBodyTooLarge)
            {
                case BodyTooLargeAction.Refuse when !engine.DetectionOnly:
                    return new TestRequestResult(true, Text.T("Refused (413): the body is larger than the inspection limit of {0} bytes.", policy.MaxBodyBytes), details);
                case BodyTooLargeAction.Refuse:
                    details.Add(Text.T("The body is larger than the inspection limit of {0} bytes: it would be refused, but detection-only mode is on.", policy.MaxBodyBytes));
                    break;
                case BodyTooLargeAction.LogOnly:
                    details.Add(Text.T("The body is larger than the inspection limit of {0} bytes: only the first part is inspected, and that is logged.", policy.MaxBodyBytes));
                    break;
                default:
                    details.Add(Text.T("The body is larger than the inspection limit of {0} bytes: only the first part is inspected.", policy.MaxBodyBytes));
                    break;
            }
        }

        var detection = engine.Detector.Analyze(request, body, policy, complete: true, explainExclusions: true, graphQl: graphQl is { Problem: null } ? graphQl : null);
        foreach (var skipped in detection.Skipped)
        {
            var exclusion = engine.Detector.Settings.Exclusions[skipped.ExclusionIndex];
            var found = skipped.Finding;
            var at = found.Name is null ? found.Location.ToString() : $"{found.Location} '{found.Name}'";
            details.Add(Text.T("Skipped by exclusion {0} ({1} on {2}): {3} in {4} (signature {5}).",
                skipped.ExclusionIndex + 1, Describe.ExclusionScope(exclusion), exclusion.PathPrefix, Category(found.Category), at, found.SignatureId));
        }

        if (detection.Deciding is { } finding)
        {
            var where = finding.Name is null ? finding.Location.ToString() : $"{finding.Location} '{finding.Name}'";
            details.Add(Text.T("{0} detected in {1} (signature {2}): {3}", Category(finding.Category), where, finding.SignatureId, finding.Snippet));
            details.Add(Text.T("Attack score {0}, threshold {1} (sensitivity level {2}).", detection.Score, detection.Threshold, policy.SensitivityLevel));
            if (detection.Blocks && !engine.DetectionOnly)
            {
                return new TestRequestResult(true, Text.T("Blocked (403): {0} detected.", Category(finding.Category).ToLowerInvariant()), details, detection);
            }

            if (detection.Blocks)
            {
                return new TestRequestResult(false, Text.T("Allowed: an attack was detected, but detection-only mode is on, so it would only be logged."), details, detection);
            }

            if (detection.WouldBlock)
            {
                return new TestRequestResult(false, Text.T("Allowed: {0} was detected, but that check is set to log only, so it would only be logged.", Category(finding.Category).ToLowerInvariant()), details, detection);
            }

            return new TestRequestResult(false, Text.T("Allowed: the attack score {0} is below the threshold of {1}, so it would only be logged.", detection.Score, detection.Threshold), details, detection);
        }

        details.Add(Text.T("Rate limits are not counted in a test; a real client could still get 429 when sending too many requests."));
        if (access is { Enabled: true } && !string.IsNullOrEmpty(model.Route))
        {
            details.Add(Describe.Access(access));
            return new TestRequestResult(false, Text.T("Allowed by the firewall, but this route needs a sign-in: the visitor must sign in as one of the chosen users first."), details);
        }

        return new TestRequestResult(false, model.Route is null or "" ? Text.T("Allowed by the firewall. No route matches, so the gateway would answer 404.") : Text.T("Allowed: the request would be forwarded."), details);
    }

    internal static string Category(AttackCategory category) => category switch
    {
        AttackCategory.SqlInjection => Text.T("SQL injection"),
        AttackCategory.CrossSiteScripting => Text.T("Cross-site scripting"),
        AttackCategory.PathTraversal => Text.T("Path traversal"),
        AttackCategory.CommandInjection => Text.T("Command injection"),
        AttackCategory.BadUserAgent => Text.T("Attack tool"),
        AttackCategory.JndiInjection => Text.T("JNDI lookup (Log4Shell)"),
        AttackCategory.TemplateInjection => Text.T("Template injection"),
        AttackCategory.NoSqlInjection => Text.T("NoSQL injection"),
        AttackCategory.HeaderInjection => Text.T("Header injection (CRLF)"),
        AttackCategory.XmlExternalEntity => Text.T("XML external entity"),
        AttackCategory.Deserialization => Text.T("Unsafe deserialization"),
        AttackCategory.ServerSideRequestForgery => Text.T("Server-side request forgery (SSRF)"),
        AttackCategory.RemoteFileInclusion => Text.T("Remote file inclusion"),
        AttackCategory.LdapInjection => Text.T("LDAP injection"),
        AttackCategory.MailInjection => Text.T("Mail command injection"),
        AttackCategory.ServerSideInclude => Text.T("Server-side include"),
        AttackCategory.Custom => Text.T("Custom signature"),
        _ => category.ToString(),
    };

    private sealed class SimulatedRequest(TestRequestModel model) : IWafRequest
    {
        private readonly Dictionary<string, string> _headers = ParseHeaders(model.Headers);

        public IPAddress ClientIp { get; } = StrictIpAddress.TryParse(model.ClientIp.Trim(), out var ip) ? ip : IPAddress.None;

        public string Host => model.Host.Trim();

        public string Path => model.Path.Trim();

        public string QueryString => (model.Query ?? string.Empty).Trim().TrimStart('?');

        public string Method => model.Method.Trim().ToUpperInvariant();

        public string? RouteName => string.IsNullOrEmpty(model.Route) ? null : model.Route;

        public string? GetHeader(string name) => _headers.TryGetValue(name, out var value) ? value : null;

        public IEnumerable<KeyValuePair<string, string>> Headers => _headers;

        /// <summary>
        /// The location entered on the page (also for an example address such as 203.0.113.10); without one, a local
        /// network address is local and any other address not known.
        /// </summary>
        public ClientLocation? Location { get; } = SimulatedLocation(model);

        public bool HasChallengePass => model.HasChallengePass;

        public bool? IsVerifiedSearchEngine => model.VerifiedSearchEngine;

        private static ClientLocation? SimulatedLocation(TestRequestModel model)
        {
            var country = string.IsNullOrWhiteSpace(model.Country) ? null : model.Country.Trim().ToUpperInvariant();
            var region = string.IsNullOrWhiteSpace(model.Region) ? null : model.Region.Trim();
            long? asn = long.TryParse(model.Asn?.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var number) ? number : null;
            if (country is null && region is null && asn is null && !model.IsProxy)
            {
                return StrictIpAddress.TryParse(model.ClientIp.Trim(), out var ip) && FASoft.Waf.Core.Net.LocalAddress.IsLocal(ip) ? ClientLocation.Local : null;
            }

            // As if looked up, so "is a proxy" is known.
            return new ClientLocation(country, Region: region, Asn: asn, IsProxy: model.IsProxy, LookedUpAt: DateTimeOffset.UnixEpoch);
        }

        private static Dictionary<string, string> ParseHeaders(string? text)
        {
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in (text ?? string.Empty).Split('\n'))
            {
                var colon = line.IndexOf(':', StringComparison.Ordinal);
                if (colon > 0)
                {
                    var name = line[..colon].Trim();
                    var value = line[(colon + 1)..].Trim();
                    headers[name] = headers.TryGetValue(name, out var existing) ? $"{existing}, {value}" : value;
                }
            }

            return headers;
        }
    }
}
