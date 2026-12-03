using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.Engine.RateLimiting;

namespace FASoft.Waf.Engine;

/// <summary>
/// Everything the WAF needs to judge a request, built from one configuration: trusted proxies, rules,
/// rate limits and attack detection. Immutable; replaced as a whole via <see cref="WafEngineHolder"/>, so a
/// request is always judged by one consistent configuration.
/// </summary>
public sealed class WafEngine
{
    private WafEngine(string configTag, CompiledRuleSet rules, RateLimiter rateLimiter, AttackDetector detector, TrustedProxies trustedProxies, bool detectionOnly, string hstsHeader)
    {
        HstsHeader = hstsHeader;
        ConfigTag = configTag;
        Rules = rules;
        TrustedProxies = trustedProxies;
        RateLimiter = rateLimiter;
        Detector = detector;
        DetectionOnly = detectionOnly;
    }

    /// <summary>
    /// Identifies the configuration this engine was built from. The proxy routes of the same configuration
    /// carry the same tag, so a request can be judged by the engine that matches the routes it was routed by.
    /// </summary>
    public string ConfigTag { get; }

    public CompiledRuleSet Rules { get; }

    public RateLimiter RateLimiter { get; }

    public AttackDetector Detector { get; }

    /// <summary>Proxies allowed to report the client IP (X-Forwarded-For).</summary>
    public TrustedProxies TrustedProxies { get; }

    /// <summary>Global detection-only mode: blocks are logged, not enforced.</summary>
    public bool DetectionOnly { get; }

    /// <summary>The Strict-Transport-Security value for routes that enable HSTS (from <c>Settings.Hsts</c>).</summary>
    public string HstsHeader { get; }

    /// <summary>The browser check of Challenge rules and rate limits (step 71; <c>Settings.Challenge</c> or the defaults).</summary>
    public ChallengeSettings Challenge { get; private init; } = new();

    /// <summary>The connection limits (step 72; <c>Settings.Connections</c> or the defaults).</summary>
    public ConnectionSettings Connections { get; private init; } = new();

    /// <summary>Whether the sign-in sessions of protected routes are kept across restarts (step 73).</summary>
    public bool KeepsSignInsAcrossRestarts { get; private init; } = true;

    /// <summary>Automatic bans (step 72); null when they are off.</summary>
    public AutoBanSettings? AutoBan { get; private init; }

    /// <summary>
    /// The client networks of enabled Allow rules (their client IP conditions that are not negated): never banned
    /// automatically (step 72).
    /// </summary>
    public IReadOnlyList<System.Net.IPNetwork> AllowedNetworks { get; private init; } = [];

    /// <exception cref="ArgumentException">The configuration is not valid.</exception>
    /// <param name="packSignatures">The signatures of the installed signature pack (step 69); none when null.</param>
    /// <param name="ipLists">Where IP list conditions find their lists (step 70); none when null.</param>
    public static WafEngine Build(
        GatewayConfiguration configuration, TimeProvider? timeProvider = null, string configTag = "", IReadOnlyList<PackSignature>? packSignatures = null,
        IIpListSource? ipLists = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(configTag);

        return new WafEngine(
            configTag,
            CompiledRuleSet.Compile(configuration, ipLists),
            new RateLimiter(configuration, timeProvider, ipLists),
            new AttackDetector(configuration.Settings.AttackDetection,
                configuration.Routes.SelectMany(r => r.Destinations).Select(d => d.Address)
                    .Concat(configuration.Targets.Select(t => t.Address)).Where(a => !string.IsNullOrEmpty(a)),
                packSignatures, timeProvider),
            TrustedProxies.Parse(configuration.Settings.TrustedProxies),
            configuration.Settings.DetectionOnly,
            configuration.Settings.Hsts.HeaderValue())
        {
            SecretHeaders = ConfigurationSecrets.HeaderNames(configuration).Union(AlwaysSecretHeaders, StringComparer.OrdinalIgnoreCase)
                .Union(configuration.Routes.Select(r => r.Token).Where(t => t?.Source == FASoft.Waf.Core.Routing.TokenSource.Header).Select(t => t!.SourceName!))
                .ToHashSet(StringComparer.OrdinalIgnoreCase),
            GlobalBodyPolicy = BodyInspectionPolicy.For(configuration.Settings.AttackDetection, null),
            Challenge = configuration.Settings.ChallengeOrDefault,
            Connections = configuration.Settings.ConnectionsOrDefault,
            KeepsSignInsAcrossRestarts = configuration.Settings.KeepsSignInsAcrossRestarts,
            AutoBan = configuration.Settings.AutoBan is { Enabled: true } autoBan ? autoBan : null,
            AllowedNetworks = [.. configuration.Rules
                .Where(r => r.Enabled && r.Action == RuleAction.Allow)
                .SelectMany(r => r.Conditions)
                .Where(c => c.Field == ConditionField.ClientIp && c.Operator == ConditionOperator.InCidr && !c.Negate)
                .SelectMany(c => c.Values)
                .Select(v => StrictCidr.TryParse(v, out var network, out _) ? network : (System.Net.IPNetwork?)null)
                .OfType<System.Net.IPNetwork>()],
            _routeBodyPolicies = configuration.Routes
                .Where(r => r.Inspection is { IsEmpty: false })
                .ToDictionary(r => r.Name, r => BodyInspectionPolicy.For(configuration.Settings.AttackDetection, r.Inspection), StringComparer.OrdinalIgnoreCase),
            _contracts = CompileContracts(configuration),
            _tokens = configuration.Routes
                .Where(r => r.Token is { Mode: not FASoft.Waf.Core.Routing.RouteTokenMode.Off })
                .Select(r => (r.Name, r.Token!, Provider: configuration.IdentityProviders.FirstOrDefault(p => string.Equals(p.Name, r.Token!.Provider, StringComparison.OrdinalIgnoreCase))))
                .Where(r => r.Provider is not null)
                .ToDictionary(r => r.Name, r => new Tokens.RouteTokenPolicy(r.Name, r.Item2, r.Provider!), StringComparer.OrdinalIgnoreCase),
            _graphQl = CompileGraphQl(configuration),
            _discovery = configuration.Routes.Where(r => r.Discovery is not null)
                .ToDictionary(r => r.Name, r => r.Discovery!, StringComparer.OrdinalIgnoreCase),
        };
    }

    private Dictionary<string, Tokens.RouteTokenPolicy> _tokens = new(StringComparer.OrdinalIgnoreCase);

    private Dictionary<string, FASoft.Waf.Core.Routing.RouteDiscoveryOptions> _discovery = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The API discovery settings of <paramref name="routeName"/> (step 82); null when it does not learn its endpoints.</summary>
    public FASoft.Waf.Core.Routing.RouteDiscoveryOptions? DiscoveryFor(string? routeName) =>
        routeName is not null && _discovery.TryGetValue(routeName, out var discovery) ? discovery : null;

    private Dictionary<string, GraphQl.GraphQlPolicy> _graphQl = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The GraphQL endpoints of the routes (step 81), compiled now. A schema that cannot be used refuses the configuration
    /// (an <see cref="ArgumentException"/> naming the route), also when the checks are off, so a broken schema is never kept.
    /// </summary>
    private static Dictionary<string, GraphQl.GraphQlPolicy> CompileGraphQl(GatewayConfiguration configuration)
    {
        var policies = new Dictionary<string, GraphQl.GraphQlPolicy>(StringComparer.OrdinalIgnoreCase);
        foreach (var route in configuration.Routes.Where(r => r.GraphQl is not null))
        {
            GraphQl.GraphQlPolicy policy;
            try
            {
                policy = new GraphQl.GraphQlPolicy(route.GraphQl!);
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException($"Route '{route.Name}': {ex.Message.Split(" (Parameter", 2)[0]}", ex);
            }

            if (policy.Mode != FASoft.Waf.Core.Routing.GraphQlMode.Off)
            {
                policies[route.Name] = policy;
            }
        }

        return policies;
    }

    /// <summary>The GraphQL endpoint of <paramref name="routeName"/> (step 81); null when it has none (or its checks are off).</summary>
    public GraphQl.GraphQlPolicy? GraphQlPolicyFor(string? routeName) =>
        routeName is not null && _graphQl.TryGetValue(routeName, out var policy) ? policy : null;

    /// <summary>The token <paramref name="routeName"/> requires (step 80); null when it requires none (or the check is off).</summary>
    public Tokens.RouteTokenPolicy? TokenPolicyFor(string? routeName) =>
        routeName is not null && _tokens.TryGetValue(routeName, out var policy) ? policy : null;

    /// <summary>
    /// The API contracts of the routes (step 79), compiled now. A document that cannot be used refuses the configuration
    /// (an <see cref="ArgumentException"/>), also when its contract is switched off, so a broken document is never kept.
    /// </summary>
    private static Dictionary<string, Contracts.ApiContract> CompileContracts(GatewayConfiguration configuration)
    {
        var contracts = new Dictionary<string, Contracts.ApiContract>(StringComparer.OrdinalIgnoreCase);
        foreach (var route in configuration.Routes.Where(r => r.Api is not null))
        {
            var contract = Contracts.ApiContractCompiler.CompileOrThrow(route.Name, route.Api!);
            if (route.Api!.Mode != FASoft.Waf.Core.Routing.ApiContractMode.Off)
            {
                contracts[route.Name] = contract;
            }
        }

        return contracts;
    }

    private Dictionary<string, Contracts.ApiContract> _contracts = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The API contract a request of <paramref name="routeName"/> is checked against; null when there is none (or it is off).</summary>
    public Contracts.ApiContract? ContractFor(string? routeName) =>
        routeName is not null && _contracts.TryGetValue(routeName, out var contract) ? contract : null;

    private Dictionary<string, BodyInspectionPolicy> _routeBodyPolicies = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The body inspection settings of <c>Settings.AttackDetection</c>, for requests without a route of their own.</summary>
    public BodyInspectionPolicy GlobalBodyPolicy { get; private init; } = BodyInspectionPolicy.Default;

    /// <summary>How the bodies of <paramref name="routeName"/>'s requests are inspected: its own settings, else the global ones.</summary>
    public BodyInspectionPolicy BodyPolicyFor(string? routeName) =>
        routeName is not null && _routeBodyPolicies.TryGetValue(routeName, out var policy) ? policy : GlobalBodyPolicy;

    /// <summary>Headers that carry credentials in any configuration; their values are never logged.</summary>
    public static IReadOnlySet<string> AlwaysSecretHeaders { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Auth-Token",
    };

    /// <summary>
    /// Headers whose values are never logged, not even the part an attack finding quotes: <see cref="AlwaysSecretHeaders"/>
    /// and every header named in a header condition of this configuration (API keys; see <see cref="ConfigurationSecrets"/>).
    /// </summary>
    public IReadOnlySet<string> SecretHeaders { get; private init; } = AlwaysSecretHeaders;
}

/// <summary>
/// Holds the active <see cref="WafEngine"/>, and the previous one for requests that were routed just before
/// a swap. When no engine is active (not built yet, or marked unavailable after a failure) public traffic
/// must be refused: the gateway fails closed.
/// </summary>
public sealed class WafEngineHolder
{
    private State _state = new(null, null, "The WAF engine has not been started yet.");

    /// <summary>The active engine, or null when the WAF is unavailable.</summary>
    public WafEngine? Current => Volatile.Read(ref _state).Engine;

    /// <summary>
    /// Raised when the WAF becomes unavailable (false) or available again (true), on the thread that changed it. Not for
    /// a new engine replacing an active one. Handlers must be quick and must not throw.
    /// </summary>
    public event Action<bool>? AvailabilityChanged;

    /// <summary>Why the WAF is unavailable; null while an engine is active.</summary>
    public string? UnavailableReason => Volatile.Read(ref _state).Reason;

    /// <summary>
    /// The engine built from the configuration with <paramref name="configTag"/> (the active or the previous
    /// one); the active engine when the tag is unknown or null (e.g. no route matched). Null while unavailable.
    /// </summary>
    public WafEngine? Resolve(string? configTag)
    {
        var state = Volatile.Read(ref _state);
        if (state.Engine is null)
        {
            return null;
        }

        return configTag is not null && state.Previous is { } previous && previous.ConfigTag == configTag && state.Engine.ConfigTag != configTag
            ? previous
            : state.Engine;
    }

    /// <summary>Activates <paramref name="engine"/>; the engine it replaces stays available via <see cref="Resolve"/>.</summary>
    public void Activate(WafEngine engine)
    {
        ArgumentNullException.ThrowIfNull(engine);

        var current = Volatile.Read(ref _state).Engine;

        // A new configuration keeps the counters of the rate limits it did not change (step 73), so a configuration
        // change gives no client a fresh allowance.
        if (current is not null && !ReferenceEquals(current, engine) && current.RateLimiter.HasLimits && engine.RateLimiter.HasLimits)
        {
            engine.RateLimiter.Import(current.RateLimiter.Export());
        }

        Volatile.Write(ref _state, new State(engine, current, null));
        if (current is null)
        {
            AvailabilityChanged?.Invoke(true);
        }
    }

    /// <summary>Takes the engine out of service: from now on public traffic gets 503.</summary>
    public void MarkUnavailable(string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        var wasAvailable = Volatile.Read(ref _state).Engine is not null;
        Volatile.Write(ref _state, new State(null, null, reason));
        if (wasAvailable)
        {
            AvailabilityChanged?.Invoke(false);
        }
    }

    private sealed record State(WafEngine? Engine, WafEngine? Previous, string? Reason);
}

/// <summary>How request bodies are inspected for one route (or globally): the global settings with the route's own on top.</summary>
/// <param name="InspectBody">Inspect bodies at all.</param>
/// <param name="MaxBodyBytes">Largest part of a body that is inspected, after decompression.</param>
/// <param name="WhenBodyTooLarge">What happens to a larger body.</param>
/// <param name="SensitivityLevel">Which signatures are used (1 to 4, step 67).</param>
/// <param name="Threshold">Anomaly score at which a request is blocked (step 67).</param>
public sealed record BodyInspectionPolicy(
    bool InspectBody, int MaxBodyBytes, BodyTooLargeAction WhenBodyTooLarge,
    int SensitivityLevel = AttackDetectionSettings.MinSensitivityLevel, int Threshold = AttackDetectionSettings.DefaultThreshold,
    bool InspectBase64 = true)
{
    /// <summary>The "rule" name of body-size events in the request log and the traffic counts.</summary>
    public const string RuleName = "body-too-large";

    /// <summary>The defaults of <see cref="AttackDetectionSettings"/>.</summary>
    public static BodyInspectionPolicy Default { get; } = For(new AttackDetectionSettings(), null);

    /// <summary>The effective policy: every value the route sets, the global setting for the rest.</summary>
    public static BodyInspectionPolicy For(AttackDetectionSettings global, FASoft.Waf.Core.Routing.RouteInspectionOptions? route)
    {
        ArgumentNullException.ThrowIfNull(global);
        return new BodyInspectionPolicy(
            route?.InspectBody ?? global.InspectBody,
            route?.MaxBodyBytes ?? global.MaxBodyBytes,
            route?.WhenBodyTooLarge ?? global.WhenBodyTooLarge,
            route?.SensitivityLevel ?? global.SensitivityLevel,
            route?.Threshold ?? global.Threshold,
            route?.InspectBase64 ?? global.InspectBase64);
    }
}
