using FASoft.Waf.Core.Configuration;

namespace FASoft.Waf.Engine;

/// <summary>
/// An immutable, pre-compiled set of WAF rules. Create one with <see cref="Compile"/>; swap it in with
/// <see cref="RuleSetProvider"/>. Safe for concurrent use.
/// </summary>
/// <remarks>
/// Evaluation order: priority (lowest first), then name. The first matching Allow, Block or Challenge rule decides.
/// LogOnly rules record a match and evaluation continues. A Block or Challenge rule in detection-only mode (per rule,
/// or globally) is recorded as a would-be block and evaluation continues as if it had not matched. A Challenge rule
/// for a client with a valid pass, or for the gateway's own pages under <c>/.waf/</c>, is recorded and evaluation
/// continues too (step 71).
/// When no rule decides, the request is allowed.
/// </remarks>
public sealed class CompiledRuleSet
{
    private readonly CompiledRule[] _rules;

    private CompiledRuleSet(CompiledRule[] rules, bool detectionOnly)
    {
        _rules = rules;
        DetectionOnly = detectionOnly;
    }

    /// <summary>A rule set without rules: every request is allowed.</summary>
    public static CompiledRuleSet Empty { get; } = new([], detectionOnly: false);

    /// <summary>Global detection-only mode.</summary>
    public bool DetectionOnly { get; }

    /// <summary>Names of the enabled rules in evaluation order.</summary>
    public IReadOnlyList<string> RuleNames => [.. _rules.Select(r => r.Name)];

    /// <summary>Compiles the rules and global settings of a configuration.</summary>
    /// <exception cref="ArgumentException">The configuration is not valid.</exception>
    public static CompiledRuleSet Compile(GatewayConfiguration configuration) => Compile(configuration, null);

    /// <param name="configuration">The configuration.</param>
    /// <param name="lists">Where IP list conditions find their lists (step 70); none when null.</param>
    /// <exception cref="ArgumentException">The configuration is not valid.</exception>
    public static CompiledRuleSet Compile(GatewayConfiguration configuration, IIpListSource? lists)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var errors = GatewayConfigurationValidator.Validate(configuration);
        if (errors.Count > 0)
        {
            throw new ArgumentException("The configuration is not valid: " + string.Join(" ", errors), nameof(configuration));
        }

        var rules = configuration.Rules
            .Where(r => r.Enabled)
            .OrderBy(r => r.Priority)
            .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .Select(r => new CompiledRule(r, lists))
            .ToArray();

        return new CompiledRuleSet(rules, configuration.Settings.DetectionOnly);
    }

    public WafDecision Evaluate(IWafRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        List<RuleMatch>? matches = null;

        foreach (var rule in _rules)
        {
            if (!rule.AppliesTo(request.RouteName) || !rule.Matches(request))
            {
                continue;
            }

            switch (rule.Action)
            {
                case RuleAction.LogOnly:
                    (matches ??= []).Add(rule.Match(detectionOnly: false));
                    break;

                case RuleAction.Block or RuleAction.Challenge when rule.DetectionOnly || DetectionOnly:
                    (matches ??= []).Add(rule.Match(detectionOnly: true));
                    break;

                case RuleAction.Challenge when IsGatewayPage(request.Path) || request.HasChallengePass:
                    (matches ??= []).Add(rule.PassedMatch);
                    break;

                case RuleAction.Challenge:

                case RuleAction.Block:
                case RuleAction.Allow:
                    var deciding = rule.Match(detectionOnly: false);
                    (matches ??= []).Add(deciding);
                    var verdict = rule.Action switch
                    {
                        RuleAction.Block => WafVerdict.Block,
                        RuleAction.Challenge => WafVerdict.Challenge,
                        _ => WafVerdict.Allow,
                    };
                    return new WafDecision(verdict, deciding, matches);
            }
        }

        return matches is null ? WafDecision.AllowedByDefault : new WafDecision(WafVerdict.Allow, null, matches);
    }

    /// <summary>
    /// The prefix of the gateway's own pages (route sign-in, browser check). A Challenge never applies to them: the
    /// visitor could otherwise never reach the check itself.
    /// </summary>
    public const string GatewayPathPrefix = "/.waf/";

    /// <summary>True for a path under <see cref="GatewayPathPrefix"/>.</summary>
    public static bool IsGatewayPage(string path) =>
        path is not null && path.StartsWith(GatewayPathPrefix, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The IP list that made rule <paramref name="ruleName"/> match <paramref name="request"/> (step 70), for the request
    /// log; null when the rule has no IP list condition the client is on.
    /// </summary>
    public string? IpListOf(string ruleName, IWafRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        foreach (var rule in _rules)
        {
            if (rule.Name == ruleName)
            {
                return rule.IpListOf(request);
            }
        }

        return null;
    }

    private sealed class CompiledRule
    {
        private readonly CompiledCondition[] _conditions;
        private readonly HashSet<string>? _routes;
        private readonly RuleMatch _match;
        private readonly RuleMatch _detectionOnlyMatch;

        public CompiledRule(WafRule rule, IIpListSource? lists)
        {
            Name = rule.Name;
            Action = rule.Action;
            DetectionOnly = rule.DetectionOnly;
            _conditions = [.. rule.Conditions.Select(c => CompiledCondition.Compile(c, lists))];
            _routes = rule.Routes.Count == 0 ? null : new HashSet<string>(rule.Routes, StringComparer.OrdinalIgnoreCase);
            var fallback = rule.NonBrowserAnswer ?? ChallengeFallback.Forbidden;
            _match = new RuleMatch(Name, Action, DetectionOnly: false, fallback);
            _detectionOnlyMatch = new RuleMatch(Name, Action, DetectionOnly: true, fallback);
            PassedMatch = new RuleMatch(Name, Action, DetectionOnly: false, fallback, Passed: true);
        }

        public string Name { get; }

        public RuleAction Action { get; }

        public bool DetectionOnly { get; }

        /// <summary>The match of a Challenge rule the client already passed, or a gateway page.</summary>
        public RuleMatch PassedMatch { get; }

        public string? IpListOf(IWafRequest request)
        {
            foreach (var condition in _conditions)
            {
                if (condition is IpListCondition list && list.ListOf(request) is { } name)
                {
                    return name;
                }
            }

            return null;
        }

        public bool AppliesTo(string? routeName) =>
            _routes is null || (routeName is not null && _routes.Contains(routeName));

        public bool Matches(IWafRequest request)
        {
            foreach (var condition in _conditions)
            {
                if (!condition.Matches(request))
                {
                    return false;
                }
            }

            return true;
        }

        public RuleMatch Match(bool detectionOnly) => detectionOnly ? _detectionOnlyMatch : _match;
    }
}
