namespace FASoft.Waf.Core.Configuration;

/// <summary>
/// A WAF rule: when all its conditions match a request, its action is applied.
/// </summary>
/// <remarks>
/// Rules are evaluated in <see cref="Priority"/> order (lowest first, then by name); the first matching
/// Allow, Block or Challenge rule decides. LogOnly rules only record a match and evaluation continues; so does a
/// Challenge rule for a client that already passed the browser check (step 71).
/// </remarks>
public sealed class WafRule
{
    /// <summary>Unique rule name (letters, digits, '-', '_' and '.').</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional explanation shown in the UI and logs.</summary>
    public string? Description { get; set; }

    /// <summary>Disabled rules are kept but never evaluated.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Evaluation order: lower numbers run first.</summary>
    public int Priority { get; set; } = 100;

    /// <summary>What to do when the rule matches.</summary>
    public RuleAction Action { get; set; } = RuleAction.Block;

    /// <summary>
    /// Detection-only for this rule: a Block is logged but not enforced. The global
    /// <see cref="GatewaySettings.DetectionOnly"/> setting applies to all rules.
    /// </summary>
    public bool DetectionOnly { get; set; }

    /// <summary>
    /// <see cref="RuleAction.Challenge"/> only: the answer for a client that cannot run the browser check (it does not
    /// accept <c>text/html</c>: an API client or a fetch call). Null means <see cref="ChallengeFallback.Forbidden"/>.
    /// </summary>
    public ChallengeFallback? NonBrowserAnswer { get; set; }

    /// <summary>Names of the routes this rule applies to. Empty means all routes.</summary>
    public IList<string> Routes { get; } = [];

    /// <summary>Conditions; all of them must match (AND). At least one is required.</summary>
    public IList<RuleCondition> Conditions { get; } = [];
}

/// <summary>A test on one part of the request.</summary>
public sealed class RuleCondition
{
    /// <summary>The part of the request to test.</summary>
    public ConditionField Field { get; set; }

    /// <summary>Header name; required when <see cref="Field"/> is <see cref="ConditionField.Header"/>.</summary>
    public string? HeaderName { get; set; }

    /// <summary>How to compare.</summary>
    public ConditionOperator Operator { get; set; }

    /// <summary>Values to compare with; the condition matches when any value matches (OR).</summary>
    public IList<string> Values { get; } = [];

    /// <summary>Compare text case-sensitively (default: case-insensitive).</summary>
    public bool CaseSensitive { get; set; }

    /// <summary>Invert the result: the condition matches when none of the values match.</summary>
    public bool Negate { get; set; }

    /// <summary>
    /// Location fields only (<see cref="ConditionField.Country"/>, <see cref="ConditionField.Region"/>,
    /// <see cref="ConditionField.Asn"/>, <see cref="ConditionField.IsProxy"/>): whether the condition matches while the
    /// client's location is not known yet (a new address is looked up in the background). Default false: nothing is
    /// blocked by mistake; true is strict (an "only these countries" rule also refuses unknown addresses). Local network
    /// addresses never match a location condition, whatever this and <see cref="Negate"/> say.
    /// </summary>
    public bool MatchUnknownLocation { get; set; }
}

/// <summary>What a matching rule does.</summary>
public enum RuleAction
{
    /// <summary>Let the request through and stop evaluating further rules.</summary>
    Allow,

    /// <summary>Reject the request (HTTP 403) and stop evaluating further rules.</summary>
    Block,

    /// <summary>Only record the match; evaluation continues with the next rule.</summary>
    LogOnly,

    /// <summary>
    /// Ask the client to prove it runs a real browser (a proof-of-work page at <c>/.waf/challenge</c>, step 71). A client
    /// with a valid pass continues with the next rule; one without gets the check, or the
    /// <see cref="WafRule.NonBrowserAnswer"/> when it is not a browser.
    /// </summary>
    Challenge,
}

/// <summary>What a Challenge rule answers a client that cannot run the browser check.</summary>
public enum ChallengeFallback
{
    /// <summary>403 Forbidden with a JSON body saying a browser check is needed.</summary>
    Forbidden,

    /// <summary>429 Too Many Requests with a JSON body saying a browser check is needed.</summary>
    TooManyRequests,
}

/// <summary>The part of a request a condition tests.</summary>
public enum ConditionField
{
    /// <summary>The client IP address (after trusted-proxy resolution).</summary>
    ClientIp,

    /// <summary>The Host header, without port.</summary>
    Host,

    /// <summary>The URL path, e.g. <c>/admin/users</c>.</summary>
    Path,

    /// <summary>The query string without the leading '?'.</summary>
    QueryString,

    /// <summary>The HTTP method, e.g. GET.</summary>
    Method,

    /// <summary>A request header, named by <see cref="RuleCondition.HeaderName"/>.</summary>
    Header,

    /// <summary>The User-Agent header.</summary>
    UserAgent,

    /// <summary>The country of the client: ISO 3166-1 alpha-2 code (<c>BE</c>), from its location (ip2location.io or the offline country file).</summary>
    Country,

    /// <summary>The region of the client's location, for example <c>Flanders</c> (ip2location.io).</summary>
    Region,

    /// <summary>The number of the client's network (autonomous system, for example <c>15169</c>; ip2location.io).</summary>
    Asn,

    /// <summary>Whether the client is a known proxy, VPN or anonymizer: <c>true</c> or <c>false</c> (ip2location.io).</summary>
    IsProxy,

    /// <summary>
    /// The client address is on one of the IP lists named in the values (subscriptions of
    /// <see cref="GatewayConfiguration.IpLists"/>, step 70). Operator: Equals.
    /// </summary>
    IpList,

    /// <summary>
    /// Whether the client is a search engine crawler (Googlebot, Bingbot, …) whose address was verified by a reverse
    /// and forward DNS lookup: <c>true</c> or <c>false</c> (step 71). Operator: Equals. A client that is not verified
    /// (yet) is not a known search engine.
    /// </summary>
    VerifiedSearchEngine,
}

/// <summary>Helpers for <see cref="ConditionField"/>.</summary>
public static class ConditionFields
{
    /// <summary>True for the fields that test the client's location.</summary>
    public static bool IsLocation(this ConditionField field) =>
        field is ConditionField.Country or ConditionField.Region or ConditionField.Asn or ConditionField.IsProxy;
}

/// <summary>How a condition compares the request value with its values.</summary>
public enum ConditionOperator
{
    /// <summary>Exact match.</summary>
    Equals,

    /// <summary>The request value starts with the value.</summary>
    StartsWith,

    /// <summary>The request value ends with the value.</summary>
    EndsWith,

    /// <summary>The request value contains the value.</summary>
    Contains,

    /// <summary>Regular expression (.NET non-backtracking engine: no backreferences or lookarounds).</summary>
    Regex,

    /// <summary>The client IP is in one of the IP addresses or CIDR ranges.</summary>
    InCidr,
}
