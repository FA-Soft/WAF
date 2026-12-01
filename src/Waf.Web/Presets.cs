using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Core.Net;
using FASoft.Waf.Core.Routing;

namespace FASoft.Waf.Web;

/// <summary>The inputs a preset asks for.</summary>
[Flags]
internal enum PresetInputs
{
    None = 0,
    PathPrefix = 1,
    AllowedIps = 2,
    PermitLimit = 4,
    DetectionOnly = 8,
    Routes = 16,
    Countries = 32,
    RefuseUnknown = 64,

    /// <summary>The route to copy, the users and teams, the idle time and the maximum open time of a sign-in.</summary>
    AccessSettings = 128,
}

/// <summary>Form model of the preset page: the preset's inputs plus the preview the user saw.</summary>
internal sealed class PresetFormModel
{
    /// <summary>"preview" or "apply"; set by the button that was pressed.</summary>
    public string? Command { get; set; }

    /// <summary>The <see cref="PresetPreview.Tag"/> the user saw; Apply only works when it is still the same.</summary>
    public string? PreviewTag { get; set; }

    public string? PathPrefix { get; set; }

    /// <summary>IP addresses and ranges, one per line (or separated by commas or spaces).</summary>
    public string? AllowedIps { get; set; }

    public int PermitLimit { get; set; }

    // Checkbox: an unticked box is not posted, so the default must be false.
    public bool DetectionOnly { get; set; }

    // The form binder sets lists to null when nothing was posted for them (e.g. there are no routes).
    public List<RouteChoice> RouteChoices { get => field; set => field = value ?? []; } = [];

    public IReadOnlyList<string> SelectedRoutes => [.. RouteChoices.Where(r => r.Selected).Select(r => r.Name)];

    /// <summary>Two-letter country codes, one per line (or separated by commas or spaces).</summary>
    public string? Countries { get; set; }

    // Checkbox: an unticked box is not posted, so the default must be false.
    public bool RefuseUnknown { get; set; }

    /// <summary>The route whose host and backends the protected path gets.</summary>
    public string? SourceRoute { get; set; }

    /// <summary>User names, one per line.</summary>
    public string? AccessUsers { get; set; }

    /// <summary>Team names, one per line.</summary>
    public string? AccessTeams { get; set; }

    public int? AccessIdleMinutes { get; set; } = RouteAccessOptions.DefaultIdleMinutes;

    public int? AccessMaxHours { get; set; }

    private static IReadOnlyList<string> Names(string? text) =>
        [.. (text ?? string.Empty).Split(['\n', '\r', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase)];

    public IReadOnlyList<string> AccessUserList => Names(AccessUsers);

    public IReadOnlyList<string> AccessTeamList => Names(AccessTeams);

    public IReadOnlyList<string> CountryList =>
        [.. (Countries ?? string.Empty).Split(['\n', '\r', ',', ' ', '\t', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(c => c.ToUpperInvariant()).Distinct(StringComparer.Ordinal)];

    public IReadOnlyList<string> IpList =>
        (AllowedIps ?? string.Empty).Split(['\n', '\r', ',', ' ', '\t', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

/// <summary>
/// A one-click preset: a ready-made change to the configuration (e.g. block common attacks). Applying it always
/// shows a preview of the exact changes first. Presets add or replace items by name, so applying one twice changes
/// nothing the second time.
/// </summary>
/// <param name="Id">Used in the URL: <c>presets/{id}</c>.</param>
/// <param name="Title">Short name.</param>
/// <param name="Summary">One sentence for the library.</param>
/// <param name="Details">What exactly it does, shown on the preset page.</param>
/// <param name="Inputs">The inputs the user fills in.</param>
/// <param name="Defaults">Fills the inputs of a new form.</param>
/// <param name="Apply">Changes the configuration (a copy); returns problems with the inputs, empty when they are fine.</param>
internal sealed record Preset(
    string Id,
    string Title,
    string Summary,
    string Details,
    PresetInputs Inputs,
    Action<PresetFormModel> Defaults,
    Func<PresetFormModel, GatewayConfiguration, IReadOnlyList<string>> Apply)
{
    public bool Asks(PresetInputs input) => (Inputs & input) == input;
}

/// <summary>What applying a preset would do to the running configuration.</summary>
/// <param name="Candidate">The configuration after applying; null when the inputs have problems.</param>
/// <param name="InputProblems">Problems with the user's inputs.</param>
/// <param name="ValidationErrors">Why the resulting configuration would be rejected.</param>
/// <param name="Changes">The differences with the running configuration.</param>
/// <param name="Tag">Identifies exactly this result, so Apply saves what the user saw and nothing else.</param>
internal sealed record PresetPreview(
    GatewayConfiguration? Candidate,
    IReadOnlyList<string> InputProblems,
    IReadOnlyList<string> ValidationErrors,
    IReadOnlyList<ConfigurationChange> Changes,
    string? Tag)
{
    public bool CanApply => Candidate is not null && InputProblems.Count == 0 && ValidationErrors.Count == 0 && Changes.Count > 0;
}

/// <summary>The one-click presets.</summary>
internal static class Presets
{
    /// <summary>
    /// Hidden files and leftovers that should never be public: version control and editor folders, .env files,
    /// backup copies (*.bak, *.old, …) and database or site dumps. Attack detection already catches some of these;
    /// the rule also covers the rest and keeps working when that detector is switched off or excluded.
    /// </summary>
    public const string SensitiveFilesPattern =
        @"(^|/)(\.git|\.svn|\.hg|\.bzr|\.env[^/]*|\.htaccess|\.htpasswd|\.DS_Store|\.idea|\.vscode)(/|$)"
        + @"|\.(bak|old|orig|swp)$"
        + @"|(^|/)(backup|dump|database|db)\.(sql|zip|tar|tgz|gz|7z|rar)$";

    /// <summary>The lists the "Block known bad networks" preset subscribes to (step 70).</summary>
    public static readonly string[] BadNetworkLists = ["spamhaus-drop", "spamhaus-drop-v6", "firehol-level1"];

    public static readonly IReadOnlyList<Preset> All =
    [
        new(
            "block-bad-networks",
            Text.N("Block known bad networks"),
            Text.N("Subscribe to Spamhaus DROP and FireHOL level 1 and block every client on them."),
            Text.N("Subscribes to the Spamhaus DROP lists (hijacked and criminal networks, IPv4 and IPv6) and FireHOL level 1 (a combination of lists with very few false positives), refreshed every 6 hours, and adds a rule that blocks clients on any of them. Local and private addresses are never blocked by these lists. The lists are downloaded within a minute; until then the rule blocks nothing."),
            PresetInputs.None,
            _ => { },
            (_, configuration) =>
            {
                foreach (var name in BadNetworkLists)
                {
                    if (configuration.IpLists.All(l => l.Name != name) && IpListCatalog.Find(name) is { } source)
                    {
                        configuration.IpLists.Add(new IpListSubscription { Name = source.Name, Url = source.Url, Description = source.Description });
                    }
                }

                var condition = new RuleCondition { Field = ConditionField.IpList, Operator = ConditionOperator.Equals };
                foreach (var name in BadNetworkLists)
                {
                    condition.Values.Add(name);
                }

                Upsert(configuration.Rules, Rule("block-bad-networks", Text.T("Clients on Spamhaus DROP or FireHOL level 1: known criminal and abusive networks."), 10, condition));
                return [];
            }),

        new(
            "block-common-attacks",
            Text.N("Block common attacks"),
            Text.N("Switch on every attack detector and block probes for hidden files and unusual methods."),
            Text.N("Switches on detection of SQL injection, cross-site scripting, path traversal, command injection and attack tools, sets JNDI lookups (Log4Shell), template injection, NoSQL injection, header injection, XML external entities, unsafe deserialization, server-side request forgery (SSRF) and remote file inclusion to blocking, and adds two rules: one blocks requests for hidden files and leftovers that should never be public (.git, .env, backup copies such as index.php.bak, dumps such as backup.zip), one blocks the TRACE and TRACK methods that are only used to probe servers."),
            PresetInputs.None,
            _ => { },
            (_, configuration) =>
            {
                var detection = configuration.Settings.AttackDetection;
                detection.Enabled = true;
                detection.SqlInjection = true;
                detection.CrossSiteScripting = true;
                detection.PathTraversal = true;
                detection.CommandInjection = true;
                detection.BadUserAgents = true;
                foreach (var category in AttackDetectionSettings.ModeCategories)
                {
                    detection.SetMode(category, DetectionMode.Block);
                }

                Upsert(configuration.Rules, Rule(
                    "block-sensitive-files", Text.T("Hidden files, backup copies and dumps must never be public."), 20,
                    new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.Regex, Values = { SensitiveFilesPattern } }));
                Upsert(configuration.Rules, Rule(
                    "block-unusual-methods", Text.T("TRACE and TRACK are only used to probe servers."), 20,
                    new RuleCondition { Field = ConditionField.Method, Operator = ConditionOperator.Equals, Values = { "TRACE", "TRACK" } }));
                return [];
            }),

        new(
            "lock-path",
            Text.N("Lock a path to your IP addresses"),
            Text.N("Only your own IP addresses may open a path such as /admin; everyone else gets 403."),
            Text.N("Adds a rule that blocks the path for every client IP that is not in your list. Enter your office or VPN addresses. Rules with a lower priority number, such as an IP allow list, still run first."),
            PresetInputs.PathPrefix | PresetInputs.AllowedIps | PresetInputs.DetectionOnly | PresetInputs.Routes,
            m => m.PathPrefix = "/admin",
            (m, configuration) =>
            {
                var problems = new List<string>();
                var path = CheckPath(m.PathPrefix, problems);
                var ips = m.IpList;
                if (ips.Count == 0)
                {
                    problems.Add(Text.T("Enter at least one IP address or range that may still open the path, e.g. 203.0.113.0/24."));
                }

                foreach (var ip in ips)
                {
                    if (!StrictCidr.TryParse(ip, out _, out var reason))
                    {
                        problems.Add(Text.T("'{0}': {1}.", ip, reason));
                    }
                }

                if (problems.Count > 0)
                {
                    return problems;
                }

                var ipCondition = new RuleCondition { Field = ConditionField.ClientIp, Operator = ConditionOperator.InCidr, Negate = true };
                foreach (var ip in ips)
                {
                    ipCondition.Values.Add(ip);
                }

                var rule = Rule(
                    LockRuleName(path), Text.T("Only our own IP addresses may open {0}.", path), 10,
                    new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = { path } },
                    ipCondition);
                rule.DetectionOnly = m.DetectionOnly;
                AddRoutes(rule.Routes, m);
                Upsert(configuration.Rules, rule);
                return [];
            }),

        new(
            "protect-path",
            Text.N("Protect a path with a sign-in"),
            Text.N("Only chosen users and teams may open a path such as /admin, after signing in; the access ends after a time."),
            Text.N("Adds a route for the path in front of an existing route, with the same host names and backends. Visitors of the path must sign in as one of the users, or a member of one of the teams, you enter; the access ends after the idle time (no requests) or the maximum open time since signing in, whichever comes first. The rest of the site stays as it is. Names that do not exist yet (Users and Teams pages) give nobody access."),
            PresetInputs.PathPrefix | PresetInputs.AccessSettings,
            m => m.PathPrefix = "/admin",
            (m, configuration) =>
            {
                var problems = new List<string>();
                var path = CheckPath(m.PathPrefix, problems);
                var source = configuration.Routes.FirstOrDefault(r => string.Equals(r.Name, m.SourceRoute, StringComparison.OrdinalIgnoreCase));
                if (source is null)
                {
                    problems.Add(Text.T("Choose the route whose backends the protected path should use."));
                }

                if (m.AccessUserList.Count == 0 && m.AccessTeamList.Count == 0)
                {
                    problems.Add(Text.T("Enter at least one user or team, or nobody could ever open the path."));
                }

                if (m.AccessIdleMinutes is null or 0 && m.AccessMaxHours is null or 0)
                {
                    problems.Add(Text.T("Set the idle time, the maximum open time or both."));
                }

                if (m.AccessIdleMinutes is < RouteAccessOptions.MinIdleMinutes or > RouteAccessOptions.MaxIdleMinutes)
                {
                    problems.Add(Text.T("The idle time is between 1 and 60 minutes."));
                }

                if (m.AccessMaxHours is < RouteAccessOptions.MinMaxHours or > RouteAccessOptions.MaxMaxHours)
                {
                    problems.Add(Text.T("The maximum open time is between 1 and 12 hours."));
                }

                if (problems.Count > 0)
                {
                    return problems;
                }

                var route = ProtectedRoute(source!, path, m);
                Upsert(configuration.Routes, route, r => r.Name);
                return [];
            }),

        new(
            "allow-countries",
            Text.N("Allow only some countries"),
            Text.N("Only visitors from the countries you choose may open a path or the whole site; everyone else gets 403."),
            Text.N("Adds a rule that blocks requests from every other country to the path (/ for the whole site). It needs client locations (the Client locations page) or the offline country file. Local network addresses are never blocked by it. The first requests of a new address arrive before its location is known: tick \"Also refuse unknown locations\" to block those too."),
            PresetInputs.PathPrefix | PresetInputs.Countries | PresetInputs.RefuseUnknown | PresetInputs.DetectionOnly | PresetInputs.Routes,
            m =>
            {
                m.PathPrefix = "/";
                m.Countries = "BE" + Environment.NewLine + "NL";
            },
            (m, configuration) =>
            {
                var problems = new List<string>();
                var path = CheckPath(m.PathPrefix, problems);
                var countries = m.CountryList;
                if (countries.Count == 0)
                {
                    problems.Add(Text.T("Enter at least one country code, e.g. BE."));
                }

                foreach (var code in countries)
                {
                    if (!CountryCodes.IsValid(code))
                    {
                        problems.Add(Text.T("'{0}' is not a country code (use the two letters of ISO 3166, e.g. BE, NL).", code));
                    }
                }

                if (problems.Count > 0)
                {
                    return problems;
                }

                var countryCondition = new RuleCondition
                {
                    Field = ConditionField.Country,
                    Operator = ConditionOperator.Equals,
                    Negate = true,
                    MatchUnknownLocation = m.RefuseUnknown,
                };
                foreach (var code in countries)
                {
                    countryCondition.Values.Add(code);
                }

                var rule = Rule(
                    CountryRuleName(path), Text.T("Only visitors from {0} may open {1}.", string.Join(", ", countries), path), 10,
                    new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = { path } },
                    countryCondition);
                rule.DetectionOnly = m.DetectionOnly;
                AddRoutes(rule.Routes, m);
                Upsert(configuration.Rules, rule);
                return [];
            }),

        new(
            ChallengeCountriesId,
            Text.N("Challenge visitors from other countries"),
            Text.N("Visitors from other countries must pass a short browser check before they can open a path, e.g. /login."),
            Text.N("Adds a rule that sends browsers from every other country to the browser check before they reach the path; after passing it they get through for an hour without being asked again. Clients that are not a browser (scripts, API clients) get 403. Verified search engines such as Googlebot are not challenged. It needs client locations (the Client locations page) or the offline country file; local network addresses are never challenged. Tick \"Also refuse unknown locations\" to also challenge addresses whose location is not known yet."),
            PresetInputs.PathPrefix | PresetInputs.Countries | PresetInputs.RefuseUnknown | PresetInputs.DetectionOnly | PresetInputs.Routes,
            m =>
            {
                m.PathPrefix = "/login";
                m.Countries = "BE" + Environment.NewLine + "NL";
            },
            (m, configuration) =>
            {
                var problems = new List<string>();
                var path = CheckPath(m.PathPrefix, problems);
                var countries = CheckCountries(m.CountryList, problems);
                if (problems.Count > 0)
                {
                    return problems;
                }

                var countryCondition = new RuleCondition
                {
                    Field = ConditionField.Country,
                    Operator = ConditionOperator.Equals,
                    Negate = true,
                    MatchUnknownLocation = m.RefuseUnknown,
                };
                foreach (var code in countries)
                {
                    countryCondition.Values.Add(code);
                }

                var rule = Rule(
                    "challenge-" + CountryRuleName(path), Text.T("Visitors from outside {0} pass a browser check before they open {1}.", string.Join(", ", countries), path), 15,
                    new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = { path } },
                    countryCondition,
                    new RuleCondition { Field = ConditionField.VerifiedSearchEngine, Operator = ConditionOperator.Equals, Values = { "false" } });
                rule.Action = RuleAction.Challenge;
                rule.DetectionOnly = m.DetectionOnly;
                AddRoutes(rule.Routes, m);
                Upsert(configuration.Rules, rule);
                return [];
            }),

        new(
            "block-proxies",
            Text.N("Block anonymous proxies"),
            Text.N("Refuse requests from addresses known as proxies, VPNs or anonymizers."),
            Text.N("Adds a rule that blocks clients whose location says they are a proxy, VPN or anonymizer. It needs client locations (the Client locations page) switched on; addresses that are not looked up yet pass."),
            PresetInputs.DetectionOnly | PresetInputs.Routes,
            _ => { },
            (m, configuration) =>
            {
                var rule = Rule(
                    "block-proxies", Text.T("Refuse known proxies, VPNs and anonymizers."), 20,
                    new RuleCondition { Field = ConditionField.IsProxy, Operator = ConditionOperator.Equals, Values = { "true" } });
                rule.DetectionOnly = m.DetectionOnly;
                AddRoutes(rule.Routes, m);
                Upsert(configuration.Rules, rule);
                return [];
            }),

        new(
            "protect-login",
            Text.N("Protect a login page"),
            Text.N("Slow down password guessing: limit login attempts per client IP."),
            Text.N("Adds a rate limit on POST requests to the login path, counted per client IP. A client that sends more attempts per minute than allowed gets 429 until it slows down."),
            PresetInputs.PathPrefix | PresetInputs.PermitLimit | PresetInputs.DetectionOnly | PresetInputs.Routes,
            m =>
            {
                m.PathPrefix = "/login";
                m.PermitLimit = 10;
            },
            (m, configuration) =>
            {
                var problems = new List<string>();
                var path = CheckPath(m.PathPrefix, problems);
                CheckLimit(m.PermitLimit, 1000, problems);
                if (problems.Count > 0)
                {
                    return problems;
                }

                var limit = Limit("login-attempts", Text.T("Slow down password guessing."), m);
                limit.Conditions.Add(new RuleCondition { Field = ConditionField.Method, Operator = ConditionOperator.Equals, Values = { "POST" } });
                limit.Conditions.Add(new RuleCondition { Field = ConditionField.Path, Operator = ConditionOperator.StartsWith, Values = { path } });
                Upsert(configuration.RateLimits, limit);
                return [];
            }),

        new(
            "limit-per-client",
            Text.N("Limit requests per client"),
            Text.N("Stop aggressive bots: each client IP gets a fair number of requests per minute."),
            Text.N("Adds a rate limit on all requests, counted per client IP (IPv6 per /64 network). People browsing a site stay far below 300 requests per minute; scrapers and floods do not."),
            PresetInputs.PermitLimit | PresetInputs.DetectionOnly | PresetInputs.Routes,
            m => m.PermitLimit = 300,
            (m, configuration) =>
            {
                var problems = new List<string>();
                CheckLimit(m.PermitLimit, 1_000_000, problems);
                if (problems.Count > 0)
                {
                    return problems;
                }

                Upsert(configuration.RateLimits, Limit("per-client", Text.T("Fair use per visitor."), m));
                return [];
            }),

        new(
            "challenge-over-limit",
            Text.N("Challenge instead of refusing over the rate limit"),
            Text.N("A client over the limit per minute must pass a browser check instead of getting 429 at once, so busy visitors are not shut out."),
            Text.N("Adds (or changes) the rate limit on all requests per client IP, the one of \"Limit requests per client\", so that a browser over the limit is sent to the browser check instead of getting 429. Bots and scripts cannot pass it and still get 429; so does a visitor who already passed the check and is still over the limit."),
            PresetInputs.PermitLimit | PresetInputs.DetectionOnly | PresetInputs.Routes,
            m => m.PermitLimit = 300,
            (m, configuration) =>
            {
                var problems = new List<string>();
                CheckLimit(m.PermitLimit, 1_000_000, problems);
                if (problems.Count > 0)
                {
                    return problems;
                }

                var limit = Limit("per-client", Text.T("Fair use per visitor; a browser over the limit gets the browser check."), m);
                limit.WhenOverLimit = RateLimitAnswer.Challenge;
                Upsert(configuration.RateLimits, limit);
                return [];
            }),

        new(
            InspectBodiesId,
            Text.N("Inspect request bodies"),
            Text.N("Check forms, JSON, multipart forms and uploads for attacks, not only the address and the headers."),
            Text.N("Switches on body inspection for every route that does not set its own. Only the first part of a body is inspected (64 KB unless changed); images and other binary uploads are skipped. Most attacks on forms and APIs are in the body."),
            PresetInputs.None,
            _ => { },
            (_, configuration) =>
            {
                configuration.Settings.AttackDetection.Enabled = true;
                configuration.Settings.AttackDetection.InspectBody = true;
                return [];
            }),

        new(
            "refuse-uninspectable-bodies",
            Text.N("Refuse bodies that cannot be inspected"),
            Text.N("For APIs that only take small JSON: a body larger than the inspection limit is refused (413) instead of partly inspected."),
            Text.N("Tick the routes it is for; with none ticked it applies to every route that does not set its own. Body inspection is switched on for them too. Do not use it for routes that take uploads or other large bodies: those would be refused."),
            PresetInputs.Routes,
            _ => { },
            (m, configuration) =>
            {
                if (m.SelectedRoutes.Count == 0)
                {
                    configuration.Settings.AttackDetection.InspectBody = true;
                    configuration.Settings.AttackDetection.WhenBodyTooLarge = BodyTooLargeAction.Refuse;
                    return [];
                }

                foreach (var name in m.SelectedRoutes)
                {
                    if (configuration.Routes.FirstOrDefault(r => string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase)) is { } route)
                    {
                        route.Inspection ??= new RouteInspectionOptions();
                        route.Inspection.InspectBody = true;
                        route.Inspection.WhenBodyTooLarge = BodyTooLargeAction.Refuse;
                    }
                }

                return [];
            }),
    ];

    /// <summary>The preset that switches body inspection on (the dashboard links to it while inspection is off).</summary>
    public const string InspectBodiesId = "inspect-request-bodies";

    public static Preset? Find(string? id) =>
        id is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>A new form with the preset's defaults; no routes ticked.</summary>
    public static PresetFormModel NewModel(Preset preset, IEnumerable<string> routeNames)
    {
        ArgumentNullException.ThrowIfNull(preset);

        var model = new PresetFormModel { RouteChoices = [.. routeNames.Select(r => new RouteChoice { Name = r })] };
        preset.Defaults(model);
        return model;
    }

    /// <summary>Applies <paramref name="preset"/> to a copy of <paramref name="running"/> and compares the result.</summary>
    public static PresetPreview Preview(Preset preset, PresetFormModel model, GatewayConfiguration running)
    {
        ArgumentNullException.ThrowIfNull(preset);
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(running);

        var candidate = ConfigurationEditing.Clone(running);
        var problems = preset.Apply(model, candidate);
        if (problems.Count > 0)
        {
            return new PresetPreview(null, problems, [], [], null);
        }

        var json = GatewayConfigurationJson.Serialize(candidate);
        var tag = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(json)))[..16];
        return new PresetPreview(candidate, [], GatewayConfigurationValidator.Validate(candidate), ConfigurationDiff.Compare(running, candidate), tag);
    }

    /// <summary>"lock-admin" for /admin, "lock-site" for /.</summary>
    public static string LockRuleName(string path)
    {
        ArgumentNullException.ThrowIfNull(path);

        var slug = new StringBuilder();
        foreach (var c in path.ToLowerInvariant())
        {
            slug.Append(c is (>= 'a' and <= 'z') or (>= '0' and <= '9') ? c : '-');
        }

        var text = string.Join('-', slug.ToString().Split('-', StringSplitOptions.RemoveEmptyEntries));
        return text.Length == 0 ? "lock-site" : "lock-" + (text.Length > 50 ? text[..50].TrimEnd('-') : text);
    }

    /// <summary>"countries-site" for /, "countries-admin" for /admin.</summary>
    /// <summary>The id of the "Challenge visitors from other countries" preset (step 71).</summary>
    public const string ChallengeCountriesId = "challenge-countries";

    /// <summary>The valid country codes of <paramref name="countries"/>; problems for none and for invalid ones.</summary>
    private static IReadOnlyList<string> CheckCountries(IReadOnlyList<string> countries, List<string> problems)
    {
        if (countries.Count == 0)
        {
            problems.Add(Text.T("Enter at least one country code, e.g. BE."));
        }

        foreach (var code in countries)
        {
            if (!CountryCodes.IsValid(code))
            {
                problems.Add(Text.T("'{0}' is not a country code (use the two letters of ISO 3166, e.g. BE, NL).", code));
            }
        }

        return countries;
    }

    public static string CountryRuleName(string path)
    {
        var name = LockRuleName(path);
        return "countries-" + (name == "lock-site" ? "site" : name["lock-".Length..]);
    }

    /// <summary>"website-admin" for route website and /admin; "website-protected" for /.</summary>
    public static string ProtectedRouteName(string source, string path)
    {
        var name = LockRuleName(path);
        var suffix = name == "lock-site" ? "protected" : name["lock-".Length..];
        var full = source + "-" + suffix;
        return full.Length > 100 ? full[..100].TrimEnd('-') : full;
    }

    /// <summary>A copy of <paramref name="source"/> for <paramref name="path"/>, with the sign-in of the preset.</summary>
    private static ProxyRouteOptions ProtectedRoute(ProxyRouteOptions source, string path, PresetFormModel m)
    {
        var route = new ProxyRouteOptions
        {
            Name = ProtectedRouteName(source.Name, path),
            Enabled = source.Enabled,
            PreserveHost = source.PreserveHost,
            AllowInvalidBackendCertificate = source.AllowInvalidBackendCertificate,
            Https = new RouteHttpsOptions { RedirectHttp = source.Https.RedirectHttp, Hsts = source.Https.Hsts },
            HealthCheck = new RouteHealthCheckOptions { Path = source.HealthCheck.Path, IntervalSeconds = source.HealthCheck.IntervalSeconds, TimeoutSeconds = source.HealthCheck.TimeoutSeconds },
            ErrorMessage = source.ErrorMessage,
            ErrorMessageTranslations = source.ErrorMessageTranslations is null ? null : new Dictionary<string, string>(source.ErrorMessageTranslations, StringComparer.Ordinal),
        };
        route.Match.PathPrefix = path;
        foreach (var host in source.Match.Hosts)
        {
            route.Match.Hosts.Add(host);
        }

        foreach (var method in source.Match.Methods)
        {
            route.Match.Methods.Add(method);
        }

        foreach (var destination in source.Destinations)
        {
            route.Destinations.Add(new ProxyDestinationOptions
            {
                Scheme = destination.Scheme, Address = destination.Address, Port = destination.Port,
                Target = destination.Target, TargetPort = destination.TargetPort, Failover = destination.Failover,
            });
        }

        route.Access.Enabled = true;
        foreach (var user in m.AccessUserList)
        {
            route.Access.Users.Add(user);
        }

        foreach (var team in m.AccessTeamList)
        {
            route.Access.Teams.Add(team);
        }

        route.Access.IdleMinutes = m.AccessIdleMinutes ?? 0;
        route.Access.MaxHours = m.AccessMaxHours ?? 0;
        return route;
    }

    private static string CheckPath(string? path, List<string> problems)
    {
        var trimmed = (path ?? string.Empty).Trim();
        if (trimmed.Length == 0 || trimmed[0] != '/')
        {
            problems.Add(Text.T("The path must start with /, e.g. /admin."));
        }

        return trimmed;
    }

    private static void CheckLimit(int limit, int max, List<string> problems)
    {
        if (limit < 1 || limit > max)
        {
            problems.Add(Text.T("Allow between 1 and {0} requests per minute.", max.ToString("N0", CultureInfo.CurrentCulture)));
        }
    }

    private static WafRule Rule(string name, string description, int priority, params RuleCondition[] conditions)
    {
        var rule = new WafRule { Name = name, Description = description, Priority = priority, Action = RuleAction.Block };
        foreach (var condition in conditions)
        {
            rule.Conditions.Add(condition);
        }

        return rule;
    }

    private static RateLimitRule Limit(string name, string description, PresetFormModel model)
    {
        var limit = new RateLimitRule
        {
            Name = name,
            Description = description,
            PermitLimit = model.PermitLimit,
            WindowSeconds = 60,
            Key = RateLimitKey.ClientIp,
            DetectionOnly = model.DetectionOnly,
        };
        AddRoutes(limit.Routes, model);
        return limit;
    }

    private static void AddRoutes(IList<string> routes, PresetFormModel model)
    {
        foreach (var route in model.SelectedRoutes)
        {
            routes.Add(route);
        }
    }

    private static void Upsert(IList<WafRule> rules, WafRule rule) => Upsert(rules, rule, r => r.Name);

    private static void Upsert(IList<RateLimitRule> limits, RateLimitRule limit) => Upsert(limits, limit, l => l.Name);

    /// <summary>Replaces the item with the same name (keeping its place), or adds it.</summary>
    private static void Upsert<T>(IList<T> items, T item, Func<T, string> name)
    {
        for (var i = 0; i < items.Count; i++)
        {
            if (string.Equals(name(items[i]), name(item), StringComparison.OrdinalIgnoreCase))
            {
                items[i] = item;
                return;
            }
        }

        items.Add(item);
    }
}
