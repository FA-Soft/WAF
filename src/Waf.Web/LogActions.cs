using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>What to do with a log entry; each opens a pre-filled editor (nothing is saved until the user saves).</summary>
internal enum LogAction
{
    /// <summary>A new route for the entry's host (for requests that matched no route).</summary>
    Route,

    /// <summary>A new rule matching the entry's path (and route).</summary>
    Rule,

    /// <summary>Block the entry's client IP: added to an existing IP block list, or a new one.</summary>
    Block,

    /// <summary>Allow a false positive: an Allow rule that runs before the rule that blocked the request.</summary>
    Allow,

    /// <summary>"Allow this here": an exclusion for exactly one attack finding (its place, name and signature).</summary>
    AllowFinding,
}

/// <summary>
/// Turns a log entry into configuration: pre-filled form models for the route, rule and exclusion editors, and the
/// actions that make sense for an entry.
/// </summary>
internal static class LogActions
{
    /// <summary>Query parameters the editors read: <c>?fromLog=42&amp;action=Block</c>.</summary>
    public const string FromLogParameter = "fromLog";

    public const string ActionParameter = "action";

    /// <summary>A client IP or network to block or rate-limit, from the Performance page: <c>?source=203.0.113.0/24</c>.</summary>
    public const string SourceParameter = "source";

    /// <summary>A country to block, from a request's page: <c>?country=CN</c>.</summary>
    public const string CountryParameter = "country";

    /// <summary>The country code of a <see cref="CountryParameter"/>, upper case; null when it is not one.</summary>
    public static string? ParseCountry(string? country) =>
        CountryCodes.IsValid(country?.Trim()) ? country!.Trim().ToUpperInvariant() : null;

    /// <summary>A link to a new rule that blocks requests from <paramref name="country"/>.</summary>
    public static string BlockCountryUrl(string country) =>
        $"rules/new?{ActionParameter}={LogAction.Block}&{CountryParameter}={Uri.EscapeDataString(country)}";

    /// <summary>A new rule that blocks requests from <paramref name="country"/>; nothing changes until it is saved.</summary>
    public static RuleFormModel NewCountryBlock(string country, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var model = RuleFormModel.ForNewRule(baseVersion, [.. configuration.Routes.Select(r => r.Name)], null);
        model.Name = UniqueName($"block-country-{country.ToLowerInvariant()}", configuration.Rules.Select(r => r.Name));
        model.Description = Text.T("Block requests from {0}. {1}", Countries.Name(country), Text.T("From the request log."));
        model.Action = RuleAction.Block;
        model.Conditions = [new ConditionFormModel { Field = ConditionField.Country, Operator = ConditionOperator.Equals, Values = country }];
        return model;
    }

    /// <summary>The address or network of a <see cref="SourceParameter"/>, normalised ("203.0.113.0/24"); null when it is neither.</summary>
    public static string? ParseSource(string? source)
    {
        if (string.IsNullOrWhiteSpace(source) || source.Length > 64)
        {
            return null;
        }

        if (System.Net.IPAddress.TryParse(source.Trim(), out var address) && !source.Contains('/', StringComparison.Ordinal))
        {
            return address.ToString();
        }

        return StrictCidr.TryParse(source.Trim(), out var network) ? network.ToString() : null;
    }

    /// <summary>
    /// Adds <paramref name="source"/> (an address or a network) to the IP list of a block list rule; false when the
    /// rule has no IP list or the list covers it already.
    /// </summary>
    public static bool AddToBlockList(RuleFormModel model, string source)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(source);

        var list = model.Conditions.FirstOrDefault(c => c.Field == ConditionField.ClientIp && c.Operator == ConditionOperator.InCidr && !c.Negate);
        if (list is null)
        {
            return false;
        }

        var network = System.Net.IPAddress.TryParse(source, out var single)
            ? new System.Net.IPNetwork(single, single.GetAddressBytes().Length * 8)
            : System.Net.IPNetwork.Parse(source);
        if (list.ValueList.Any(v => StrictCidr.TryParse(v, out var range, out _) && range.PrefixLength <= network.PrefixLength && range.Contains(network.BaseAddress)))
        {
            return false;
        }

        list.Values = string.IsNullOrWhiteSpace(list.Values) ? source : list.Values.TrimEnd() + Environment.NewLine + source;
        return true;
    }

    /// <summary>A new IP block list rule with <paramref name="source"/>, from the Performance page.</summary>
    public static RuleFormModel NewBlockList(string source, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var model = RuleFormModel.ForNewRule(baseVersion, [.. configuration.Routes.Select(r => r.Name)], "block-ips");
        model.Name = UniqueName(model.Name, configuration.Rules.Select(r => r.Name));
        model.Conditions[0].Values = source;
        model.Description = Text.T("Block these IP addresses and ranges. {0}", Text.T("From the Performance page."));
        return model;
    }

    /// <summary>A new rate limit for requests from <paramref name="source"/> (an address or a network), per client IP.</summary>
    public static RateLimitFormModel NewRateLimit(string source, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var model = RateLimitFormModel.ForNewLimit(baseVersion, configuration.Routes.Select(r => r.Name));
        model.Name = UniqueName($"limit-{Slug(source, "source")}", configuration.RateLimits.Select(l => l.Name));
        model.Description = Text.T("Requests from {0}, per client. {1}", source, Text.T("From the Performance page."));
        model.PermitLimit = 60;
        model.WindowAmount = 1;
        model.WindowUnitSeconds = 60;
        model.Key = RateLimitKey.ClientIp;
        model.Conditions = [new ConditionFormModel { Field = ConditionField.ClientIp, Operator = ConditionOperator.InCidr, Values = source }];
        return model;
    }

    /// <summary>A link to the editor for <paramref name="action"/> on <paramref name="entry"/>.</summary>
    public static string Url(RequestEvent entry, LogAction action, GatewayConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(configuration);

        var id = entry.Id.ToString(CultureInfo.InvariantCulture);
        return action switch
        {
            LogAction.Route => $"routes/new?{FromLogParameter}={id}",
            LogAction.Block when FindBlockList(configuration) is { } list => $"rules/{Uri.EscapeDataString(list.Name)}/edit?{FromLogParameter}={id}&{ActionParameter}=Block",
            LogAction.Allow when AttackCategoryOf(entry) is not null => $"detection/exclusions/new?{FromLogParameter}={id}",
            LogAction.AllowFinding => $"detection/exclusions/new?{FromLogParameter}={id}&{FindingParameter}={DecidingFindingIndex(entry)?.ToString(CultureInfo.InvariantCulture) ?? "0"}",
            _ => $"rules/new?{FromLogParameter}={id}&{ActionParameter}={action}",
        };
    }

    /// <summary>The actions offered for <paramref name="entry"/>, with button labels.</summary>
    public static IReadOnlyList<(LogAction Action, string Label, string Help)> Available(RequestEvent entry, GatewayConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(configuration);

        var actions = new List<(LogAction, string, string)>();
        if (DecidingFindingIndex(entry) is { } index && FASoft.Waf.Engine.Detection.LoggedFindings.Parse(entry.Findings)[index] is var finding)
        {
            actions.Add((LogAction.AllowFinding, Text.T("Allow this here"),
                Text.T("Skip only {0} in {1} on {2} and below; every other check stays on.", finding.Signature, Where(finding), entry.Path)));
        }

        if (entry.Event is "RuleBlocked" or "RuleDetected" or "AttackBlocked" or "AttackDetected" or "RateLimited" or "RateLimitDetected")
        {
            actions.Add((LogAction.Allow, Text.T("Allow this (false positive)"),
                AttackCategoryOf(entry) is { } category
                    ? Text.T("Switch off {0} detection for {1} and below.", Label(category), entry.Path)
                    : Text.T("Add an Allow rule for this client and path that runs before '{0}'.", entry.RuleName)));
        }

        if (entry.RouteName is null && entry.Action == "NoRoute")
        {
            actions.Add((LogAction.Route, Text.T("Create a route for {0}", entry.Host), Text.T("Send requests for this host to a backend.")));
        }

        actions.Add((LogAction.Block, Text.T("Block {0}", entry.ClientIp),
            FindBlockList(configuration) is { } list ? Text.T("Add the address to the IP block list '{0}'.", list.Name) : Text.T("Start an IP block list with this address.")));
        actions.Add((LogAction.Rule, Text.T("Create a rule for this path"), Text.T("A rule for requests to {0}; choose what it does.", entry.Path)));
        return actions;
    }

    /// <summary>A new route for the entry's host. The backend must still be entered.</summary>
    public static RouteFormModel NewRoute(RequestEvent entry, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(configuration);

        var model = RouteFormModel.ForNewRoute(baseVersion);
        model.Name = UniqueName(Slug(entry.Host, "site"), configuration.Routes.Select(r => r.Name));
        model.Hosts = entry.Host;
        model.PathPrefix = "/";
        return model;
    }

    /// <summary>A new rule for <paramref name="action"/> (Rule, Block or Allow) from the entry.</summary>
    public static RuleFormModel NewRule(RequestEvent entry, LogAction action, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(configuration);

        var routes = configuration.Routes.Select(r => r.Name).ToList();
        var names = configuration.Rules.Select(r => r.Name);
        var model = RuleFormModel.ForNewRule(baseVersion, routes);
        var note = Text.T("From the request log (request {0}).", entry.Id.ToString(CultureInfo.InvariantCulture));

        switch (action)
        {
            case LogAction.Block:
                model = RuleFormModel.ForNewRule(baseVersion, routes, "block-ips");
                model.Name = UniqueName(model.Name, names);
                model.Conditions[0].Values = entry.ClientIp;
                model.Description = Text.T("Block these IP addresses and ranges. {0}", note);
                return model;

            case LogAction.Allow:
                var blocking = configuration.Rules.FirstOrDefault(r => string.Equals(r.Name, entry.RuleName, StringComparison.OrdinalIgnoreCase));
                model.Name = UniqueName($"allow-{Slug(entry.RuleName ?? "request", "request")}-exception", names);
                model.Action = RuleAction.Allow;
                model.Description = Text.T("False positive of '{0}'. {1}", entry.RuleName, note);

                // Rules run lowest priority first: the exception must come before the rule that blocked. Allow also
                // skips rate limits, so for a rate limit any priority works.
                model.Priority = blocking is null ? 5 : Math.Max(0, blocking.Priority - 1);
                model.Conditions = entry.Event is "RateLimited" or "RateLimitDetected"
                    ? [new ConditionFormModel { Field = ConditionField.ClientIp, Operator = ConditionOperator.InCidr, Values = entry.ClientIp }]
                    :
                    [
                        new ConditionFormModel { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = entry.Path },
                        new ConditionFormModel { Field = ConditionField.ClientIp, Operator = ConditionOperator.InCidr, Values = entry.ClientIp },
                    ];
                break;

            default:
                model.Name = UniqueName($"rule-{Slug(entry.Path, "root")}", names);
                model.Action = RuleAction.Block;
                model.Description = note;
                model.Conditions = [new ConditionFormModel { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = entry.Path }];
                break;
        }

        foreach (var choice in model.RouteChoices)
        {
            choice.Selected = string.Equals(choice.Name, entry.RouteName, StringComparison.OrdinalIgnoreCase);
        }

        return model;
    }

    /// <summary>
    /// Adds the entry's client IP to an existing IP block list in the editor. Returns false when it is already listed.
    /// </summary>
    public static bool AddToBlockList(RuleFormModel model, RequestEvent entry)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(entry);

        var list = model.Conditions.FirstOrDefault(c => c.Field == ConditionField.ClientIp && c.Operator == ConditionOperator.InCidr && !c.Negate);
        if (list is null)
        {
            return false;
        }

        var address = System.Net.IPAddress.Parse(entry.ClientIp);
        if (list.ValueList.Any(v => StrictCidr.TryParse(v, out var range, out _) && range.Contains(address)))
        {
            return false;
        }

        list.Values = string.IsNullOrWhiteSpace(list.Values) ? entry.ClientIp : list.Values.TrimEnd() + Environment.NewLine + entry.ClientIp;
        return true;
    }

    /// <summary>The query parameter that names the finding of a log entry ("Allow this here").</summary>
    public const string FindingParameter = "finding";

    /// <summary>
    /// The finding of an attack entry that decided it: the first with the highest score among those that count (as the
    /// detector chose it); null when the entry has no findings (logged before step 67, or no attack).
    /// </summary>
    public static int? DecidingFindingIndex(RequestEvent entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.Event is not ("AttackBlocked" or "AttackDetected" or "AttackBelowThreshold"))
        {
            return null;
        }

        var findings = FASoft.Waf.Engine.Detection.LoggedFindings.Parse(entry.Findings);
        int? best = null;
        for (var i = 0; i < findings.Count; i++)
        {
            if (best is null || (findings[i].Counted && (!findings[best.Value].Counted || findings[i].Score > findings[best.Value].Score)))
            {
                best = i;
            }
        }

        return best;
    }

    /// <summary>"body field 'content'", "the path": where a logged finding was.</summary>
    public static string Where(FASoft.Waf.Engine.Detection.LoggedFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        var location = ExclusionFormModel.LocationOf(finding.Location) is { } known ? LocationLabel(known) : finding.Location;
        return finding.Name is null ? location : Text.T("{0} '{1}'", location, finding.Name);
    }

    /// <summary>A part of the request in plain words.</summary>
    public static string LocationLabel(ExclusionLocation location) => location switch
    {
        ExclusionLocation.Path => Text.T("the path"),
        ExclusionLocation.Query => Text.T("query parameter"),
        ExclusionLocation.Header => Text.T("header"),
        ExclusionLocation.Cookie => Text.T("cookie"),
        _ => Text.T("body field"),
    };

    /// <summary>
    /// "Allow this here" (step 68): an exclusion for exactly one finding of the entry: its path and route, its place
    /// in the request, its name and its signature; nothing wider.
    /// </summary>
    public static ExclusionFormModel NewFindingExclusion(RequestEvent entry, int findingIndex, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(configuration);

        var findings = FASoft.Waf.Engine.Detection.LoggedFindings.Parse(entry.Findings);
        if (findingIndex < 0 || findingIndex >= findings.Count)
        {
            return NewExclusion(entry, configuration, baseVersion);
        }

        var finding = findings[findingIndex];
        var model = ExclusionFormModel.ForNew(baseVersion, configuration.Routes.Select(r => r.Name));
        model.PathPrefix = entry.Path;
        model.Reason = Truncate(Text.T("False positive: {0} in {1} (request log {2}).", finding.Signature, Where(finding), entry.Id.ToString(CultureInfo.InvariantCulture)));
        foreach (var route in model.RouteChoices)
        {
            route.Selected = string.Equals(route.Name, entry.RouteName, StringComparison.OrdinalIgnoreCase);
        }

        if (ExclusionFormModel.LocationOf(finding.Location) is { } location)
        {
            model.Locations.First(l => l.Location == location).Selected = true;
        }

        model.Names = finding.Name;
        model.SignatureIds = finding.Signature;
        return model;
    }

    private static string Truncate(string text) => text.Length > ExclusionFormModel.MaxReasonLength ? text[..ExclusionFormModel.MaxReasonLength] : text;

    /// <summary>A detection exclusion for the entry's path and route, switching off the detected category.</summary>
    public static ExclusionFormModel NewExclusion(RequestEvent entry, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(configuration);

        var model = ExclusionFormModel.ForNew(baseVersion, configuration.Routes.Select(r => r.Name));
        model.PathPrefix = entry.Path;
        model.Reason = Text.T("False positive: {0} (request log {1}).", entry.Detail ?? entry.RuleName, entry.Id.ToString(CultureInfo.InvariantCulture));
        if (model.Reason.Length > ExclusionFormModel.MaxReasonLength)
        {
            model.Reason = model.Reason[..ExclusionFormModel.MaxReasonLength];
        }

        foreach (var route in model.RouteChoices)
        {
            route.Selected = string.Equals(route.Name, entry.RouteName, StringComparison.OrdinalIgnoreCase);
        }

        if (AttackCategoryOf(entry) is { } category)
        {
            model.Categories.First(c => c.Category == category).Selected = true;
        }

        return model;
    }

    /// <summary>The attack category of an attack-detection entry (its detail starts with it), or null.</summary>
    public static AttackCategory? AttackCategoryOf(RequestEvent entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        if (entry.Event is not ("AttackBlocked" or "AttackDetected") || entry.Detail is null)
        {
            return null;
        }

        var first = entry.Detail.Split(' ', 2)[0];
        return Enum.TryParse<AttackCategory>(first, out var category) && Enum.IsDefined(category) ? category : null;
    }

    /// <summary>The first enabled IP block list: a Block rule whose only condition is "client IP is in".</summary>
    public static WafRule? FindBlockList(GatewayConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        return configuration.Rules
            .Where(r => r.Enabled && r.Action == RuleAction.Block && r.Routes.Count == 0 && r.Conditions.Count == 1)
            .Where(r => r.Conditions[0] is { Field: ConditionField.ClientIp, Operator: ConditionOperator.InCidr, Negate: false })
            .OrderBy(r => r.Priority)
            .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault();
    }

    public static string Label(AttackCategory category) => category switch
    {
        AttackCategory.SqlInjection => Text.T("SQL injection"),
        AttackCategory.CrossSiteScripting => Text.T("cross-site scripting"),
        AttackCategory.PathTraversal => Text.T("path traversal"),
        AttackCategory.CommandInjection => Text.T("command injection"),
        AttackCategory.JndiInjection => Text.T("JNDI lookup (Log4Shell)"),
        AttackCategory.TemplateInjection => Text.T("template injection"),
        AttackCategory.NoSqlInjection => Text.T("NoSQL injection"),
        AttackCategory.HeaderInjection => Text.T("header injection (CRLF)"),
        AttackCategory.XmlExternalEntity => Text.T("XML external entity"),
        AttackCategory.Deserialization => Text.T("unsafe deserialization"),
        AttackCategory.ServerSideRequestForgery => Text.T("server-side request forgery (SSRF)"),
        AttackCategory.RemoteFileInclusion => Text.T("remote file inclusion"),
        AttackCategory.LdapInjection => Text.T("LDAP injection"),
        AttackCategory.MailInjection => Text.T("mail injection (SMTP/IMAP)"),
        AttackCategory.ServerSideInclude => Text.T("server-side includes (SSI)"),
        AttackCategory.Custom => Text.T("custom signature"),
        _ => Text.T("attack tool"),
    };

    /// <summary>"shop-example-org" for "shop.example.org"; letters, digits and '-' only, at most 40 characters.</summary>
    internal static string Slug(string text, string fallback)
    {
        var slug = new StringBuilder();
        foreach (var c in text.ToLowerInvariant())
        {
            slug.Append(c is (>= 'a' and <= 'z') or (>= '0' and <= '9') ? c : '-');
        }

        var result = string.Join('-', slug.ToString().Split('-', StringSplitOptions.RemoveEmptyEntries));
        result = result.Length > 40 ? result[..40].TrimEnd('-') : result;
        return result.Length == 0 ? fallback : result;
    }

    /// <summary><paramref name="name"/>, or name-2, name-3, … when it is taken.</summary>
    internal static string UniqueName(string name, IEnumerable<string> existing)
    {
        var taken = new HashSet<string>(existing, StringComparer.OrdinalIgnoreCase);
        var candidate = name;
        for (var i = 2; taken.Contains(candidate); i++)
        {
            candidate = $"{name}-{i.ToString(CultureInfo.InvariantCulture)}";
        }

        return candidate;
    }
}

/// <summary>One attack category checkbox of the exclusion editor.</summary>
public sealed class CategoryChoice
{
    public AttackCategory Category { get; set; }

    public bool Selected { get; set; }
}

public sealed class LocationChoice
{
    public ExclusionLocation Location { get; set; }

    public bool Selected { get; set; }
}

/// <summary>Form model of the detection exclusion editor ("allow a false positive").</summary>
internal sealed class ExclusionFormModel : IValidatableObject
{
    public const int MaxReasonLength = 300;

    public long BaseVersion { get; set; }

    [Required(ErrorMessage = "Enter a path, e.g. /cms/editor; use / for every path.")]
    public string PathPrefix { get; set; } = "/";

    [StringLength(MaxReasonLength, ErrorMessage = "Keep the reason under 300 characters.")]
    public string? Reason { get; set; }

    // The form binder sets lists to null when nothing was posted for them.
    public List<RouteChoice> RouteChoices { get => field; set => field = value ?? []; } = [];

    public List<CategoryChoice> Categories { get => field; set => field = value ?? []; } = [];

    /// <summary>Only in these parts of the request (none ticked: everywhere).</summary>
    public List<LocationChoice> Locations { get => field; set => field = value ?? []; } = [];

    /// <summary>Field, parameter, header or cookie names, one per line or separated by commas; <c>*</c> for any text.</summary>
    [StringLength(2000, ErrorMessage = "Keep the names under 2000 characters.")]
    public string? Names { get; set; }

    /// <summary>Signature ids, separated by commas or spaces.</summary>
    [StringLength(2000, ErrorMessage = "Keep the signatures under 2000 characters.")]
    public string? SignatureIds { get; set; }

    /// <summary>HTTP methods, separated by commas or spaces.</summary>
    [StringLength(200, ErrorMessage = "Keep the methods under 200 characters.")]
    public string? Methods { get; set; }

    public static ExclusionFormModel ForNew(long baseVersion, IEnumerable<string> routeNames) => new()
    {
        BaseVersion = baseVersion,
        RouteChoices = [.. routeNames.Select(r => new RouteChoice { Name = r })],
        Categories = [.. Enum.GetValues<AttackCategory>().Select(c => new CategoryChoice { Category = c })],
        Locations = [.. Enum.GetValues<ExclusionLocation>().Select(l => new LocationChoice { Location = l })],
    };

    /// <summary>The exclusion location of a logged finding's location ("QueryString" → Query).</summary>
    public static ExclusionLocation? LocationOf(string location) => location switch
    {
        "Path" => ExclusionLocation.Path,
        "QueryString" => ExclusionLocation.Query,
        "Header" => ExclusionLocation.Header,
        "Cookie" => ExclusionLocation.Cookie,
        "Body" => ExclusionLocation.Body,
        _ => null,
    };

    private static List<string> Split(string? text, params char[] separators) =>
        [.. (text ?? string.Empty).Split([.. separators, '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase)];

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (!string.IsNullOrWhiteSpace(PathPrefix) && PathPrefix.Trim()[0] != '/')
        {
            yield return new ValidationResult("The path must start with /, e.g. /cms/editor.", [nameof(PathPrefix)]);
        }

        if (Split(Names, ',').Any(n => n.Length > DetectionExclusion.MaxNameLength))
        {
            yield return new ValidationResult($"A name can be at most {DetectionExclusion.MaxNameLength} characters.", [nameof(Names)]);
        }

        var unknown = Split(SignatureIds, ',', ' ').Where(id => !FASoft.Waf.Engine.Detection.AttackDetector.SignatureIds.ContainsKey(id.ToLowerInvariant())).ToList();
        if (unknown.Count > 0)
        {
            yield return new ValidationResult($"Unknown signature: {string.Join(", ", unknown)}. Copy the id from the request log, e.g. xss-script-tag.", [nameof(SignatureIds)]);
        }

        if (Split(Methods, ',', ' ').Any(m => m.Length > 32 || !m.All(char.IsAsciiLetter)))
        {
            yield return new ValidationResult("Enter methods as words, e.g. POST or PUT.", [nameof(Methods)]);
        }
    }

    public DetectionExclusion ToExclusion()
    {
        var exclusion = new DetectionExclusion
        {
            PathPrefix = PathPrefix.Trim(),
            Reason = string.IsNullOrWhiteSpace(Reason) ? null : Reason.Trim(),
        };

        foreach (var route in RouteChoices.Where(r => r.Selected))
        {
            exclusion.Routes.Add(route.Name);
        }

        foreach (var category in Categories.Where(c => c.Selected))
        {
            exclusion.Categories.Add(category.Category);
        }

        foreach (var location in Locations.Where(l => l.Selected))
        {
            exclusion.Locations.Add(location.Location);
        }

        foreach (var name in Split(Names, ','))
        {
            exclusion.Names.Add(name);
        }

        foreach (var id in Split(SignatureIds, ',', ' '))
        {
            exclusion.SignatureIds.Add(id.ToLowerInvariant());
        }

        foreach (var method in Split(Methods, ',', ' '))
        {
            exclusion.Methods.Add(method.ToUpperInvariant());
        }

        return exclusion;
    }
}
