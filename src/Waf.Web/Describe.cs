using System.Globalization;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Routing;

namespace FASoft.Waf.Web;

/// <summary>Plain-language descriptions of configuration items for the admin UI.</summary>
internal static class Describe
{
    /// <summary>e.g. "Requests for api.example.com under /api (GET, POST)" or "Every request".</summary>
    public static string Match(RouteMatchOptions match)
    {
        ArgumentNullException.ThrowIfNull(match);

        var hosts = match.Hosts.Count > 0 ? Join(match.Hosts, Text.T("or")) : null;
        var path = !string.IsNullOrEmpty(match.PathPrefix) && match.PathPrefix != "/" ? match.PathPrefix : null;
        var text = (hosts, path) switch
        {
            (null, null) => Text.T("Every request"),
            (_, null) => Text.T("Requests for {0}", hosts),
            (null, _) => Text.T("Requests under {0}", path),
            _ => Text.T("Requests for {0} under {1}", hosts, path),
        };
        return match.Methods.Count > 0 ? $"{text} ({string.Join(", ", match.Methods.Select(m => m.ToUpperInvariant()))})" : text;
    }

    /// <summary>
    /// e.g. "http://10.0.0.5:8080", or "nas · web (http://192.168.1.20:5000)" for a target destination (just the label
    /// when <paramref name="targets"/> is not given or does not know it); a list for several destinations.
    /// </summary>
    /// <param name="destinations">The destinations.</param>
    /// <param name="targets">The configuration's targets, to show the address a label stands for.</param>
    /// <param name="addresses">Where targets are right now (MAC addresses found); null: their configured addresses.</param>
    public static string Destinations(
        IEnumerable<ProxyDestinationOptions> destinations, IEnumerable<BackendTarget>? targets = null, ITargetAddressSource? addresses = null)
    {
        ArgumentNullException.ThrowIfNull(destinations);

        var known = targets?.ToList() ?? [];
        addresses ??= ConfiguredTargetAddresses.Instance;
        // Primaries first, then the failovers in the order they take over.
        return string.Join(", ", destinations.OrderBy(d => d.Failover ?? 0).Select(d =>
        {
            var text = Destination(d, known, addresses);
            return d.Failover is { } failover ? Text.T("{0} · failover {1}", text, failover) : text;
        }));
    }

    private static string Destination(ProxyDestinationOptions d, List<BackendTarget> known, ITargetAddressSource addresses)
    {
        if (!d.UsesTarget)
        {
            return Address(d.Scheme, d.Address, d.Port);
        }

        var label = TargetResolver.Label(d.Target, d.TargetPort);
        if (TargetResolver.Find(known, d.Target) is not { } target || TargetResolver.FindPort(target, d.TargetPort) is not { } port)
        {
            return label;
        }

        return addresses.CurrentAddress(target) is { Length: > 0 } address
            ? $"{label} ({Address(port.Scheme, address, port.Port)})"
            : Text.T("{0} (not found: no traffic)", label);
    }

    /// <summary>A moment as the admin UI shows it: "2026-11-24 10:42 UTC".</summary>
    /// <summary>e.g. "Sign-in: anna, Operations (team); ends after 5 minutes without requests or 4 hours".</summary>
    public static string Access(RouteAccessOptions access)
    {
        ArgumentNullException.ThrowIfNull(access);

        var who = access.IdentityProvider is { } signIn
            ? signIn.AllowsEveryone
                ? Text.T("every user of identity provider {0}", signIn.Provider)
                : Text.T("users of identity provider {0} in {1}", signIn.Provider,
                    string.Join(", ", signIn.Groups.Select(g => Text.T("group {0}", g)).Concat(signIn.Roles.Select(r => Text.T("role {0}", r))).Concat(signIn.EmailDomains.Select(d => "@" + d.TrimStart('@')))))
            : string.Join(", ", access.Users.Concat(access.Teams.Select(t => Text.T("{0} (team)", t))));
        var limits = new List<string>();
        if (access.IdleMinutes > 0)
        {
            limits.Add(Text.Plural(access.IdleMinutes, "{0} minute without requests", "{0} minutes without requests"));
        }

        if (access.MaxHours > 0)
        {
            limits.Add(Text.Plural(access.MaxHours, "{0} hour after signing in", "{0} hours after signing in"));
        }

        return Text.T("Sign-in: {0}; ends after {1}", who, string.Join(Text.T(" or "), limits));
    }

    public static string Time(DateTimeOffset moment) =>
        moment.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";

    /// <summary>e.g. "http://10.0.0.5:8080" or "http://[fd00::5]:8080".</summary>
    public static string Address(string scheme, string address, int port)
    {
        ArgumentNullException.ThrowIfNull(scheme);
        ArgumentNullException.ThrowIfNull(address);
        return string.Create(CultureInfo.InvariantCulture, $"{scheme.ToLowerInvariant()}://{(address.Contains(':', StringComparison.Ordinal) ? $"[{address}]" : address)}:{port}");
    }

    /// <summary>e.g. "the path starts with /admin" or "the client IP is not in 203.0.113.0/24".</summary>
    public static string Condition(RuleCondition condition)
    {
        ArgumentNullException.ThrowIfNull(condition);

        if (condition.Field == ConditionField.IpList)
        {
            var lists = Join(condition.Values.Select(v => $"'{v}'"), Text.T("or"));
            return condition.Negate ? Text.T("the client IP is not on the IP list {0}", lists) : Text.T("the client IP is on the IP list {0}", lists);
        }

        if (condition.Field == ConditionField.IsProxy)
        {
            var proxy = condition.Values.Any(v => v.Equals("true", StringComparison.OrdinalIgnoreCase)) != condition.Negate;
            return WithUnknown(condition, proxy ? Text.T("the client is a known proxy") : Text.T("the client is not a known proxy"));
        }

        if (condition.Field == ConditionField.VerifiedSearchEngine)
        {
            var crawler = condition.Values.Any(v => v.Equals("true", StringComparison.OrdinalIgnoreCase)) != condition.Negate;
            return crawler ? Text.T("the client is a verified search engine") : Text.T("the client is not a verified search engine");
        }

        var field = condition.Field switch
        {
            ConditionField.ClientIp => Text.T("the client IP"),
            ConditionField.Host => Text.T("the host"),
            ConditionField.Path => Text.T("the path"),
            ConditionField.QueryString => Text.T("the query string"),
            ConditionField.Method => Text.T("the method"),
            ConditionField.Header => Text.T("the {0} header", condition.HeaderName),
            ConditionField.UserAgent => Text.T("the user agent"),
            ConditionField.Country => Text.T("the country"),
            ConditionField.Region => Text.T("the region"),
            ConditionField.Asn => Text.T("the network (ASN)"),
            _ => condition.Field.ToString(),
        };

        var not = condition.Negate;
        var verb = condition.Operator switch
        {
            ConditionOperator.Equals => not ? Text.T("is not") : Text.T("is"),
            ConditionOperator.StartsWith => not ? Text.T("does not start with") : Text.T("starts with"),
            ConditionOperator.EndsWith => not ? Text.T("does not end with") : Text.T("ends with"),
            ConditionOperator.Contains => not ? Text.T("does not contain") : Text.T("contains"),
            ConditionOperator.Regex => not ? Text.T("does not match the pattern") : Text.T("matches the pattern"),
            ConditionOperator.InCidr => not ? Text.T("is not in") : Text.T("is in"),
            _ => condition.Operator.ToString(),
        };

        var values = condition.Field == ConditionField.Country ? condition.Values.Select(Countries.Name) : condition.Values.Select(Shorten);
        return WithUnknown(condition, Text.T("{0} {1} {2}", field, verb, Join(values, Text.T("or"))));
    }

    /// <summary>A location condition that also matches while the location is not known says so.</summary>
    private static string WithUnknown(RuleCondition condition, string text) =>
        condition.Field.IsLocation() && condition.MatchUnknownLocation ? Text.T("{0} (or not known yet)", text) : text;

    /// <summary>All conditions of a rule, e.g. "the path starts with /admin and the client IP is not in …".</summary>
    public static string Conditions(IEnumerable<RuleCondition> conditions)
    {
        ArgumentNullException.ThrowIfNull(conditions);

        var text = string.Join($" {Text.T("and")} ", conditions.Select(Condition));
        return text.Length == 0 ? Text.T("always") : char.ToUpper(text[0], CultureInfo.CurrentCulture) + text[1..];
    }

    /// <summary>e.g. "Block", "Block (detection only: logged, not enforced)".</summary>
    public static string Action(WafRule rule, bool globalDetectionOnly)
    {
        ArgumentNullException.ThrowIfNull(rule);

        return rule.Action switch
        {
            RuleAction.Allow => Text.T("Allow (skip further checks)"),
            RuleAction.LogOnly => Text.T("Log only"),
            RuleAction.Challenge when rule.DetectionOnly || globalDetectionOnly => Text.T("Challenge (detection only: logged, not enforced)"),
            RuleAction.Challenge when rule.NonBrowserAnswer == ChallengeFallback.TooManyRequests => Text.T("Challenge (browser check; other clients get 429)"),
            RuleAction.Challenge => Text.T("Challenge (browser check; other clients get 403)"),
            _ when rule.DetectionOnly || globalDetectionOnly => Text.T("Block (detection only: logged, not enforced)"),
            _ => Text.T("Block"),
        };
    }

    /// <summary>e.g. "100 requests per minute per client IP".</summary>
    public static string RateLimit(RateLimitRule limit)
    {
        ArgumentNullException.ThrowIfNull(limit);

        var window = limit.WindowSeconds switch
        {
            1 => Text.T("second"),
            60 => Text.T("minute"),
            3600 => Text.T("hour"),
            86_400 => Text.T("day"),
            _ => Text.T("{0} seconds", limit.WindowSeconds),
        };

        var per = limit.Key switch
        {
            RateLimitKey.ClientIp => Text.T("per client IP"),
            RateLimitKey.ClientIpAndRoute => Text.T("per client IP and route"),
            RateLimitKey.TokenSubject => Text.T("per signed-in user (token subject)"),
            _ => Text.T("per route for all clients together"),
        };

        var text = limit.GraphQlOperation is { } operation
            ? Text.Plural(limit.PermitLimit, "{0} GraphQL operation {3} per {1} {2}", "{0} GraphQL operations {3} per {1} {2}", window, per, operation)
            : limit.CountGraphQlOperations == true
                ? Text.Plural(limit.PermitLimit, "{0} GraphQL operation per {1} {2}", "{0} GraphQL operations per {1} {2}", window, per)
                : Text.Plural(limit.PermitLimit, "{0} request per {1} {2}", "{0} requests per {1} {2}", window, per);
        return limit.WhenOverLimit == RateLimitAnswer.Challenge ? Text.T("{0}, then a browser check", text) : text;
    }

    /// <summary>The attack categories that are switched on, in plain language.</summary>
    /// <summary>How many checks attack detection has: the five switches plus the categories with a mode.</summary>
    public static int DetectionCount => 5 + AttackDetectionSettings.ModeCategories.Count;

    public static IReadOnlyList<string> EnabledDetections(AttackDetectionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        if (!settings.Enabled)
        {
            return [];
        }

        var enabled = new List<string>();
        if (settings.SqlInjection) { enabled.Add(Text.T("SQL injection")); }
        if (settings.CrossSiteScripting) { enabled.Add(Text.T("Cross-site scripting")); }
        if (settings.PathTraversal) { enabled.Add(Text.T("Path traversal")); }
        if (settings.CommandInjection) { enabled.Add(Text.T("Command injection")); }
        if (settings.BadUserAgents) { enabled.Add(Text.T("Attack tools")); }
        foreach (var category in AttackDetectionSettings.ModeCategories)
        {
            var mode = settings.ModeOf(category);
            if (mode != DetectionMode.Off)
            {
                var label = RequestTesterLabel(category);
                enabled.Add(mode == DetectionMode.LogOnly ? Text.T("{0} (log only)", label) : label);
            }
        }

        return enabled;
    }

    /// <summary>e.g. "Add rule 'lock-admin'" or "Change setting: SQL injection detection".</summary>
    public static string ChangeTitle(ConfigurationChange change)
    {
        ArgumentNullException.ThrowIfNull(change);

        // Whole phrases per kind and section, so each language can order the words.
        var name = change.Name;
        return (change.Section, change.Kind) switch
        {
            (ConfigurationSection.Settings, ChangeKind.Added) => Text.T("Add setting: {0}", SettingLabel(name)),
            (ConfigurationSection.Settings, ChangeKind.Removed) => Text.T("Remove setting: {0}", SettingLabel(name)),
            (ConfigurationSection.Settings, _) => Text.T("Change setting: {0}", SettingLabel(name)),
            (ConfigurationSection.Route, ChangeKind.Added) => Text.T("Add route '{0}'", name),
            (ConfigurationSection.Route, ChangeKind.Removed) => Text.T("Remove route '{0}'", name),
            (ConfigurationSection.Route, _) => Text.T("Change route '{0}'", name),
            (ConfigurationSection.Rule, ChangeKind.Added) => Text.T("Add rule '{0}'", name),
            (ConfigurationSection.Rule, ChangeKind.Removed) => Text.T("Remove rule '{0}'", name),
            (ConfigurationSection.Rule, _) => Text.T("Change rule '{0}'", name),
            (ConfigurationSection.RateLimit, ChangeKind.Added) => Text.T("Add rate limit '{0}'", name),
            (ConfigurationSection.RateLimit, ChangeKind.Removed) => Text.T("Remove rate limit '{0}'", name),
            (ConfigurationSection.RateLimit, _) => Text.T("Change rate limit '{0}'", name),
            (ConfigurationSection.Target, ChangeKind.Added) => Text.T("Add target '{0}'", name),
            (ConfigurationSection.Target, ChangeKind.Removed) => Text.T("Remove target '{0}'", name),
            (ConfigurationSection.Target, _) => Text.T("Change target '{0}'", name),
            (ConfigurationSection.IpList, ChangeKind.Added) => Text.T("Subscribe to IP list '{0}'", name),
            (ConfigurationSection.IpList, ChangeKind.Removed) => Text.T("Unsubscribe from IP list '{0}'", name),
            (ConfigurationSection.IpList, _) => Text.T("Change IP list '{0}'", name),
            (ConfigurationSection.IdentityProvider, ChangeKind.Added) => Text.T("Add identity provider '{0}'", name),
            (ConfigurationSection.IdentityProvider, ChangeKind.Removed) => Text.T("Remove identity provider '{0}'", name),
            (ConfigurationSection.IdentityProvider, _) => Text.T("Change identity provider '{0}'", name),
            (_, ChangeKind.Added) => Text.T("Add certificate for {0}", name),
            (_, ChangeKind.Removed) => Text.T("Remove certificate for {0}", name),
            _ => Text.T("Change certificate for {0}", name),
        };
    }

    /// <summary>What the item does after the change (or did, when removed), in plain language.</summary>
    public static string ChangeDetail(ConfigurationChange change, GatewayConfiguration before, GatewayConfiguration after)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);

        var source = change.Kind == ChangeKind.Removed ? before : after;
        bool Named(string name) => string.Equals(name, change.Name, StringComparison.OrdinalIgnoreCase);

        switch (change.Section)
        {
            case ConfigurationSection.Settings:
                return $"{SettingValue(change.Name, change.Before)} → {SettingValue(change.Name, change.After)}";

            case ConfigurationSection.Route when source.Routes.FirstOrDefault(r => Named(r.Name)) is { } route:
                return $"{Match(route.Match)} → {Destinations(route.Destinations, source.Targets)}"
                    + (route.Access.Enabled ? "; " + Access(route.Access) : string.Empty)
                    + (route.Token is { } token ? "; " + Text.T("token: {0}", RouteTokenEditing.Summary(token)) : string.Empty)
                    + (route.GraphQl is { } graphQl ? "; " + GraphQl(graphQl) : string.Empty)
                    + (route.Discovery is { } discovery ? "; " + (discovery.LearnShapes ? Text.T("API discovery with shapes") : Text.T("API discovery")) + (discovery.Stable ? ", " + Text.T("stable") : string.Empty) : string.Empty);

            case ConfigurationSection.IdentityProvider when source.IdentityProviders.FirstOrDefault(p => Named(p.Name)) is { } provider:
                return Text.T("issuer {0}", provider.Issuer);

            case ConfigurationSection.IpList when source.IpLists.FirstOrDefault(l => Named(l.Name)) is { } list:
                return Text.T("{0}, refreshed every {1} hours", list.Url, list.RefreshHours);

            case ConfigurationSection.Target when source.Targets.FirstOrDefault(t => Named(t.Name)) is { } target:
                return $"{target.Address}: " + string.Join(", ", target.Ports.Select(p => $"{p.Name} {Address(p.Scheme, target.Address, p.Port)}"));

            case ConfigurationSection.Rule when source.Rules.FirstOrDefault(r => Named(r.Name)) is { } rule:
                return Text.T("{0} → {1} (priority {2})", Conditions(rule.Conditions), Action(rule, after.Settings.DetectionOnly), rule.Priority)
                    + Scope(rule.Routes);

            case ConfigurationSection.RateLimit when source.RateLimits.FirstOrDefault(l => Named(l.Name)) is { } limit:
                var text = RateLimit(limit);
                if (limit.Conditions.Count > 0)
                {
                    var conditions = Conditions(limit.Conditions);
                    text = Text.T("{0}, when {1}", text, char.ToLower(conditions[0], CultureInfo.CurrentCulture) + conditions[1..]);
                }

                return (limit.DetectionOnly ? Text.T("{0} (detection only: logged, not enforced)", text) : text) + Scope(limit.Routes);

            default:
                return string.Empty;
        }
    }

    /// <summary>The item's own description (rules and rate limits), or null.</summary>
    public static string? ChangeNote(ConfigurationChange change, GatewayConfiguration before, GatewayConfiguration after)
    {
        ArgumentNullException.ThrowIfNull(change);
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);

        var source = change.Kind == ChangeKind.Removed ? before : after;
        bool Named(string name) => string.Equals(name, change.Name, StringComparison.OrdinalIgnoreCase);
        return change.Section switch
        {
            ConfigurationSection.Rule => source.Rules.FirstOrDefault(r => Named(r.Name))?.Description,
            ConfigurationSection.RateLimit => source.RateLimits.FirstOrDefault(l => Named(l.Name))?.Description,
            _ => null,
        };
    }

    /// <summary>Long values (mostly regular expressions) are cut off; the editor shows them in full.</summary>
    private const int MaxValueLength = 60;

    private static string Shorten(string value) =>
        value.Length <= MaxValueLength ? value : value[..(MaxValueLength - 1)] + "…";

    private static string Scope(IList<string> routes) =>
        routes.Count == 0 ? string.Empty : Text.Plural(routes.Count, "; only on route {1}", "; only on routes {1}", string.Join(", ", routes));

    private static readonly Dictionary<string, string> SettingLabels = new(StringComparer.Ordinal)
    {
        ["DetectionOnly"] = Text.N("Detection-only mode"),
        ["TrustedProxies"] = Text.N("Trusted proxies"),
        ["RateLimitMaxTrackedClients"] = Text.N("Rate-limit counters kept in memory"),
        ["AttackDetection.Enabled"] = Text.N("Attack detection"),
        ["AttackDetection.SqlInjection"] = Text.N("SQL injection detection"),
        ["AttackDetection.CrossSiteScripting"] = Text.N("Cross-site scripting detection"),
        ["AttackDetection.PathTraversal"] = Text.N("Path traversal detection"),
        ["AttackDetection.CommandInjection"] = Text.N("Command injection detection"),
        ["AttackDetection.BadUserAgents"] = Text.N("Attack tool detection"),
        ["AttackDetection.JndiInjection"] = Text.N("JNDI lookup (Log4Shell) detection"),
        ["AttackDetection.TemplateInjection"] = Text.N("Template injection detection"),
        ["AttackDetection.NoSqlInjection"] = Text.N("NoSQL injection detection"),
        ["AttackDetection.HeaderInjection"] = Text.N("Header injection (CRLF) detection"),
        ["AttackDetection.XmlExternalEntity"] = Text.N("XML external entity detection"),
        ["AttackDetection.Deserialization"] = Text.N("Unsafe deserialization detection"),
        ["AttackDetection.ServerSideRequestForgery"] = Text.N("Server-side request forgery (SSRF) detection"),
        ["AttackDetection.RemoteFileInclusion"] = Text.N("Remote file inclusion detection"),
        ["AttackDetection.LdapInjection"] = Text.N("LDAP injection detection"),
        ["AttackDetection.MailInjection"] = Text.N("Mail command injection detection"),
        ["AttackDetection.ServerSideInclude"] = Text.N("Server-side include detection"),
        ["AttackDetection.InspectBase64"] = Text.N("Decode and inspect Base64 values"),
        ["AttackDetection.InspectBody"] = Text.N("Inspect request bodies"),
        ["AttackDetection.MaxBodyBytes"] = Text.N("Largest body inspected (bytes)"),
        ["AttackDetection.WhenBodyTooLarge"] = Text.N("Bodies larger than that"),
        ["AttackDetection.Threshold"] = Text.N("Attack score to block"),
        ["AttackDetection.SensitivityLevel"] = Text.N("Sensitivity level"),
        ["AttackDetection.Exclusions"] = Text.N("Detection exclusions"),
        ["AttackDetection.CustomSignatures"] = Text.N("Custom signatures"),
        ["AttackDetection.DisabledSignatures"] = Text.N("Signatures switched off"),
        ["AttackDetection.SignatureUpdates"] = Text.N("Signature updates"),
        ["AttackDetection.NewSignatureTestDays"] = Text.N("Test period of new signatures (days)"),
    };

    private static string SettingLabel(string path) =>
        SettingLabels.TryGetValue(path, out var label) ? Text.T(label) : path.Replace(".", " › ", StringComparison.Ordinal);

    private static string SettingValue(string path, string? json) => json switch
    {
        null => Text.T("(not set)"),
        "true" => Text.T("on"),
        "false" => Text.T("off"),
        "\"InspectFirstPart\"" => Text.T("inspect the first part"),
        "\"Refuse\"" => Text.T("refuse (413)"),
        // "LogOnly" is a choice of both WhenBodyTooLarge and the detection modes.
        "\"LogOnly\"" when path.EndsWith("WhenBodyTooLarge", StringComparison.Ordinal) => Text.T("inspect the first part and log"),
        "\"LogOnly\"" => Text.T("log only"),
        "\"Block\"" => Text.T("block"),
        "\"Check\"" => Text.T("check daily"),
        "\"Install\"" => Text.T("check daily and install"),
        "\"Off\"" => Text.T("off"),
        _ => json,
    };

    /// <summary>
    /// What an exclusion skips, in one line (step 68): "Signature xss-script-tag · body field 'content' · POST",
    /// "Cross-site scripting", "All checks".
    /// </summary>
    internal static string ExclusionScope(DetectionExclusion exclusion)
    {
        ArgumentNullException.ThrowIfNull(exclusion);

        var parts = new List<string>();
        if (exclusion.SignatureIds.Count > 0)
        {
            parts.Add(Text.T("signatures {0}", string.Join(", ", exclusion.SignatureIds)));
        }

        if (exclusion.Categories.Count > 0)
        {
            parts.Add(string.Join(", ", exclusion.Categories.Select(LogActions.Label)));
        }

        if (parts.Count == 0)
        {
            parts.Add(Text.T("all checks"));
        }

        if (exclusion.Locations.Count > 0 || exclusion.Names.Count > 0)
        {
            var where = exclusion.Locations.Count == 0 ? Text.T("anywhere") : string.Join(", ", exclusion.Locations.Select(LogActions.LocationLabel));
            parts.Add(exclusion.Names.Count == 0 ? Text.T("in {0}", where) : Text.T("in {0} named {1}", where, string.Join(", ", exclusion.Names)));
        }

        if (exclusion.Methods.Count > 0)
        {
            parts.Add(Text.T("for {0}", string.Join(", ", exclusion.Methods)));
        }

        var text = string.Join(" · ", parts);
        return char.ToUpper(text[0], System.Globalization.CultureInfo.CurrentCulture) + text[1..];
    }

    /// <summary>The name of an attack category, starting with a capital letter.</summary>
    private static string RequestTesterLabel(AttackCategory category) => category switch
    {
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

    private static string Join(IEnumerable<string> values, string conjunction)
    {
        var list = values.ToList();
        return list.Count switch
        {
            0 => string.Empty,
            1 => list[0],
            _ => $"{string.Join(", ", list.Take(list.Count - 1))} {conjunction} {list[^1]}",
        };
    }

    /// <summary>The GraphQL section of a route in words (step 81): its endpoint, main limits, and what part 2 adds.</summary>
    public static string GraphQl(FASoft.Waf.Core.Routing.RouteGraphQlOptions graphQl)
    {
        ArgumentNullException.ThrowIfNull(graphQl);
        var parts = new List<string>
        {
            Text.T("GraphQL at {0}: depth {1}, {2} aliases, {3} operations per request", string.Join(", ", graphQl.Paths), graphQl.MaxDepth, graphQl.MaxAliases, graphQl.MaxBatch),
        };
        if (graphQl.MaxCost is { } cost)
        {
            parts.Add(Text.T("cost at most {0}", cost.ToString("N0", CultureInfo.CurrentCulture)));
        }

        if (graphQl.Schema is not null)
        {
            parts.Add(Text.T("checked against the schema"));
        }

        if (graphQl.PersistedQueriesOnly)
        {
            parts.Add(Text.Plural(graphQl.PersistedQueries.Count, "only {0} persisted query", "only {0} persisted queries"));
        }

        if (graphQl.HideFieldSuggestions)
        {
            parts.Add(Text.T("field suggestions hidden"));
        }

        return string.Join(", ", parts);
    }
}
