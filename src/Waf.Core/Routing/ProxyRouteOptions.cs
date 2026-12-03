namespace FASoft.Waf.Core.Routing;

/// <summary>
/// A route: which requests it matches and which backend(s) they are forwarded to.
/// Bound from the <c>Gateway:Routes</c> configuration section (a list).
/// </summary>
public sealed class ProxyRouteOptions
{
    /// <summary>The configuration section holding the list of routes.</summary>
    public const string SectionName = "Gateway:Routes";

    /// <summary>Unique route name (letters, digits, '-', '_' and '.').</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Disabled routes are kept in the configuration but not used: their requests get 404.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Which requests this route handles.</summary>
    public RouteMatchOptions Match { get; set; } = new();

    /// <summary>
    /// Backends to forward to. More than one primary spreads the load across them; failover destinations
    /// (<see cref="ProxyDestinationOptions.Failover"/>) only get traffic while no primary is healthy.
    /// </summary>
    public IList<ProxyDestinationOptions> Destinations { get; } = [];

    /// <summary>
    /// Forward the client's original Host header (default). Needed by backends that select a site by
    /// host name, such as IIS. When false, the backend receives its own address as Host.
    /// </summary>
    public bool PreserveHost { get; set; } = true;

    /// <summary>
    /// Accept any TLS certificate from HTTPS backends, e.g. a self-signed certificate on a local IIS.
    /// Off by default; only enable for backends you control on a trusted network.
    /// </summary>
    public bool AllowInvalidBackendCertificate { get; set; }

    /// <summary>Active health check settings. Passive health checks are always on.</summary>
    public RouteHealthCheckOptions HealthCheck { get; set; } = new();

    /// <summary>HTTPS enforcement: redirect plain HTTP and send HSTS. Both off by default (plain HTTP routes work).</summary>
    public RouteHttpsOptions Https { get; set; } = new();

    /// <summary>Body inspection for this route, where it differs from the global settings; null: as the global settings.</summary>
    public RouteInspectionOptions? Inspection { get; set; }

    /// <summary>
    /// Who may open the route: when enabled, visitors must sign in as one of the listed users or a member of one of the
    /// listed teams. Off by default (the route is public).
    /// </summary>
    public RouteAccessOptions Access { get; set; } = new();

    /// <summary>The contract of the API behind the route (its OpenAPI description, step 79); null: none.</summary>
    public RouteApiOptions? Api { get; set; }

    /// <summary>The bearer token the route requires from an identity provider (step 80); null: none.</summary>
    public RouteTokenOptions? Token { get; set; }

    /// <summary>The GraphQL API behind the route: its endpoint paths and limits (step 81); null: none.</summary>
    public RouteGraphQlOptions? GraphQl { get; set; }

    /// <summary>API discovery: an inventory of the endpoints learned from the route's traffic (step 82); null: off.</summary>
    public RouteDiscoveryOptions? Discovery { get; set; }

    /// <summary>
    /// Optional short text for visitors when no backend answers, e.g. "Planned maintenance until 14:00". Shown in the
    /// error response, in every format.
    /// </summary>
    public string? ErrorMessage { get; set; }

    /// <summary>
    /// Optional translations of <see cref="ErrorMessage"/> for visitors whose browser prefers Dutch, French or German:
    /// language code (<c>nl</c>, <c>fr</c>, <c>de</c>) → text. Other visitors get the English <see cref="ErrorMessage"/>.
    /// </summary>
    public IDictionary<string, string>? ErrorMessageTranslations { get; set; }
}

/// <summary>
/// Access to a route: a sign-in for chosen users and teams, and for how long it lasts. Users and teams are referenced
/// by name (they live in the account database of the machine, not in the configuration); a name that does not exist
/// grants nothing.
/// </summary>
public sealed class RouteAccessOptions
{
    /// <summary>The default time without requests after which the access ends.</summary>
    public const int DefaultIdleMinutes = 5;

    public const int MinIdleMinutes = 1;
    public const int MaxIdleMinutes = 60;
    public const int MinMaxHours = 1;
    public const int MaxMaxHours = 12;

    /// <summary>The longest user or team name.</summary>
    public const int MaxNameLength = 64;

    /// <summary>The route needs a sign-in. Off: the route is public.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Sign in through an OpenID Connect identity provider (step 80.2) instead of with the gateway's own users and
    /// teams; null: with the gateway's users and teams.
    /// </summary>
    public RouteAccessProviderOptions? IdentityProvider { get; set; }

    /// <summary>User names that may open the route.</summary>
    public IList<string> Users { get; } = [];

    /// <summary>Team names whose members may open the route.</summary>
    public IList<string> Teams { get; } = [];

    /// <summary>
    /// Time of no communication: the access ends when nothing was sent through the route for this many minutes
    /// (1 to 60, default 5). 0: no limit on idle time (then <see cref="MaxHours"/> must be set).
    /// </summary>
    public int IdleMinutes { get; set; } = DefaultIdleMinutes;

    /// <summary>
    /// Maximum open time: the access ends this many hours after signing in, however active the user is (1 to 12).
    /// 0 (default): no fixed period. With both set, whichever comes first ends the access.
    /// </summary>
    public int MaxHours { get; set; }
}

/// <summary>
/// The sign-in of a route through an OpenID Connect identity provider (step 80.2): who of the provider's users may open
/// the route. With no groups, roles or e-mail domains, every user the provider signs in may.
/// </summary>
public sealed class RouteAccessProviderOptions
{
    public const int MaxItems = 50;

    public const int MaxValueLength = 200;

    /// <summary>The identity provider's name (the configuration's <c>IdentityProviders</c>).</summary>
    public string Provider { get; set; } = string.Empty;

    /// <summary>Group ids (the <c>groups</c> claim; in Entra ID the group's object id): a member of one of them may enter.</summary>
    public IList<string> Groups { get; } = [];

    /// <summary>App roles (the <c>roles</c> claim): a user with one of them may enter.</summary>
    public IList<string> Roles { get; } = [];

    /// <summary>E-mail domains, e.g. <c>contoso.com</c>: a user whose e-mail address (or user name) is in one of them may enter.</summary>
    public IList<string> EmailDomains { get; } = [];

    /// <summary>Signing out also signs out at the provider (its <c>end_session_endpoint</c>).</summary>
    public bool SignOutAtProvider { get; set; }

    /// <summary>True when every user the provider signs in may enter.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool AllowsEveryone => Groups.Count == 0 && Roles.Count == 0 && EmailDomains.Count == 0;

    /// <summary>The problems of these options; <paramref name="providers"/>: the providers that have a client ID.</summary>
    public IEnumerable<string> Validate(string label, IReadOnlyDictionary<string, bool> providers)
    {
        ArgumentNullException.ThrowIfNull(providers);
        if (string.IsNullOrWhiteSpace(Provider) || !providers.TryGetValue(Provider, out var hasClient))
        {
            yield return $"{label}: there is no identity provider '{Provider}' for the sign-in (add it on the Identity providers page first).";
        }
        else if (!hasClient)
        {
            yield return $"{label}: identity provider '{Provider}' has no client ID, which the sign-in needs (enter it on the Identity providers page).";
        }

        foreach (var (name, values) in new[] { ("group", Groups), ("role", Roles), ("e-mail domain", EmailDomains) })
        {
            if (values.Count > MaxItems)
            {
                yield return $"{label}: at most {MaxItems} of each {name} of the sign-in.";
            }

            foreach (var value in values)
            {
                if (string.IsNullOrWhiteSpace(value) || value.Length > MaxValueLength || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
                {
                    yield return $"{label}: '{value}' is not a valid {name} of the sign-in (one word, at most {MaxValueLength} characters).";
                }
            }
        }

        foreach (var domain in EmailDomains.Where(d => !string.IsNullOrWhiteSpace(d)))
        {
            if (!ProxyRouteValidator.IsValidAddress(domain.TrimStart('@')) || !domain.TrimStart('@').Contains('.', StringComparison.Ordinal))
            {
                yield return $"{label}: '{domain}' is not an e-mail domain such as contoso.com.";
            }
        }
    }
}

/// <summary>How a route enforces HTTPS.</summary>
/// <summary>
/// How this route's requests are inspected (bodies, sensitivity level and threshold), where it differs from
/// <c>Settings.AttackDetection</c>. Every value left empty (null) follows the global setting.
/// </summary>
public sealed class RouteInspectionOptions
{
    /// <summary>Inspect request bodies (true), do not (false), or as the global setting (null).</summary>
    public bool? InspectBody { get; set; }

    /// <summary>Largest part of a body that is inspected, in bytes; null: the global setting.</summary>
    public int? MaxBodyBytes { get; set; }

    /// <summary>What happens to a larger body; null: the global setting.</summary>
    public FASoft.Waf.Core.Configuration.BodyTooLargeAction? WhenBodyTooLarge { get; set; }

    /// <summary>Sensitivity level 1 to 4 for this route; null: the global setting.</summary>
    public int? SensitivityLevel { get; set; }

    /// <summary>Anomaly score at which this route's requests are blocked; null: the global setting.</summary>
    public int? Threshold { get; set; }

    /// <summary>Decode Base64 values and inspect them (step 84); null: the global setting.</summary>
    public bool? InspectBase64 { get; set; }

    /// <summary>True when nothing is set: the route follows the global settings.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsEmpty => InspectBody is null && MaxBodyBytes is null && WhenBodyTooLarge is null && SensitivityLevel is null && Threshold is null && InspectBase64 is null;
}

public sealed class RouteHttpsOptions
{
    /// <summary>
    /// Answer plain HTTP requests (port 80) with a permanent redirect (308) to the same URL over HTTPS. Needs a
    /// certificate for every host name of the route. Let's Encrypt challenges on port 80 still work.
    /// </summary>
    public bool RedirectHttp { get; set; }

    /// <summary>
    /// Send the Strict-Transport-Security header on HTTPS responses, so browsers use HTTPS only for the host name
    /// (see <c>Settings.Hsts</c> for how long). Browsers remember it: only enable it when HTTPS works for good.
    /// </summary>
    public bool Hsts { get; set; }
}

/// <summary>Request matching. All given conditions must match; omitted conditions match anything.</summary>
public sealed class RouteMatchOptions
{
    /// <summary>Host names, e.g. <c>api.example.com</c> or <c>*.example.com</c>. Empty matches any host.</summary>
    public IList<string> Hosts { get; } = [];

    /// <summary>
    /// Path prefix, matched on whole segments: <c>/api</c> matches <c>/api</c> and <c>/api/users</c>,
    /// not <c>/apix</c>. Default <c>/</c> matches every path. The path is forwarded unchanged.
    /// </summary>
    public string PathPrefix { get; set; } = "/";

    /// <summary>HTTP methods, e.g. <c>GET</c>, <c>POST</c>. Empty matches any method.</summary>
    public IList<string> Methods { get; } = [];
}

/// <summary>
/// A backend: either an address (<see cref="Scheme"/>, <see cref="Address"/>, <see cref="Port"/>), or a labelled port
/// of a named target (<see cref="Target"/> and <see cref="TargetPort"/>; then address and port stay empty).
/// </summary>
public sealed class ProxyDestinationOptions
{
    /// <summary><c>http</c> (default) or <c>https</c>. With a target, the target port's scheme is used.</summary>
    public string Scheme { get; set; } = "http";

    /// <summary>IP address (e.g. <c>10.0.0.5</c>, <c>fd00::10</c>) or host name. Empty with a target.</summary>
    public string Address { get; set; } = string.Empty;

    /// <summary>Backend port. 0 with a target.</summary>
    public int Port { get; set; }

    /// <summary>Name of a target in <c>Targets</c>, e.g. <c>nas</c>; together with <see cref="TargetPort"/>.</summary>
    public string? Target { get; set; }

    /// <summary>Label of one of the target's ports, e.g. <c>web</c>.</summary>
    public string? TargetPort { get; set; }

    /// <summary>
    /// Empty (the default): a primary destination. 1, 2, …: a failover destination, used in this order only while no
    /// primary is healthy (failovers with the same number share the load).
    /// </summary>
    public int? Failover { get; set; }

    /// <summary>True for a failover destination. Not part of the configuration JSON.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsFailover => Failover is not null;

    /// <summary>True when this destination names a target instead of an address. Not part of the configuration JSON.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool UsesTarget => !string.IsNullOrEmpty(Target) || !string.IsNullOrEmpty(TargetPort);
}

/// <summary>Active health checks: the gateway probes each backend periodically.</summary>
public sealed class RouteHealthCheckOptions
{
    /// <summary>Path to probe, e.g. <c>/health</c>. Active checks are off when empty.</summary>
    public string? Path { get; set; }

    /// <summary>Seconds between probes.</summary>
    public int IntervalSeconds { get; set; } = 10;

    /// <summary>Probe timeout in seconds.</summary>
    public int TimeoutSeconds { get; set; } = 5;
}
