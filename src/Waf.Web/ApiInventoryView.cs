using System.Text.RegularExpressions;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine.Discovery;

namespace FASoft.Waf.Web;

/// <summary>The filters of the API inventory page (step 82).</summary>
public enum InventoryFilter
{
    All,

    /// <summary>First seen in the last 7 days.</summary>
    New,

    /// <summary>Not called for 30 days.</summary>
    Stale,

    /// <summary>Some calls had no credentials.</summary>
    WithoutCredentials,

    Sensitive,

    /// <summary>The route has an API contract and this endpoint is not in it: a shadow API.</summary>
    NotInContract,

    Zombie,

    /// <summary>A notice that is not reviewed yet: new on a stable route, or answered a call without credentials unexpectedly.</summary>
    Notices,
}

/// <summary>A badge of an endpoint on the inventory page.</summary>
public enum InventoryBadge
{
    New,
    WithoutCredentials,
    Sensitive,
    NotInContract,
    Zombie,
}

/// <summary>What the API inventory page shows of an endpoint (step 82): badges, filters, and the pre-filled block rule.</summary>
public static partial class ApiInventoryView
{
    public const int NewDays = 7;
    public const int StaleDays = 30;

    /// <summary>The badges of <paramref name="endpoint"/> among all endpoints of its route.</summary>
    public static IReadOnlyList<InventoryBadge> Badges(EndpointData endpoint, IReadOnlyList<EndpointData> all, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(all);
        var badges = new List<InventoryBadge>();
        if (endpoint.FirstSeen >= now.AddDays(-NewDays))
        {
            badges.Add(InventoryBadge.New);
        }

        if (endpoint.WithoutCredentials > 0)
        {
            badges.Add(InventoryBadge.WithoutCredentials);
        }

        if (endpoint.HasSensitiveData)
        {
            badges.Add(InventoryBadge.Sensitive);
        }

        if (endpoint.InContract == false)
        {
            badges.Add(InventoryBadge.NotInContract);
        }

        if (ZombieReason(endpoint, all, now) is not null)
        {
            badges.Add(InventoryBadge.Zombie);
        }

        return badges;
    }

    /// <summary>
    /// Why the endpoint is a zombie API, in English; null when it is not: deprecated in the contract but still called, not
    /// called for 30 days, or an older version (<c>/v1/</c>) still called while a newer one (<c>/v2/</c>) exists.
    /// </summary>
    public static string? ZombieReason(EndpointData endpoint, IReadOnlyList<EndpointData> all, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(all);
        if (endpoint.Deprecated)
        {
            return Text.N("deprecated in the API contract, but still called");
        }

        if (endpoint.LastSeen < now.AddDays(-StaleDays))
        {
            return Text.N("not called for 30 days");
        }

        if (Version().Match(endpoint.Template) is { Success: true } version)
        {
            var number = int.Parse(version.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
            foreach (var other in all)
            {
                if (other.Method == endpoint.Method && Version().Match(other.Template) is { Success: true } newer
                    && int.Parse(newer.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) > number
                    && Version().Replace(other.Template, "/v*/") == Version().Replace(endpoint.Template, "/v*/"))
                {
                    return Text.N("an older version: a newer one exists");
                }
            }
        }

        return null;
    }

    public static bool Matches(EndpointData endpoint, IReadOnlyList<EndpointData> all, InventoryFilter filter, DateTimeOffset now) => filter switch
    {
        InventoryFilter.New => endpoint.FirstSeen >= now.AddDays(-NewDays),
        InventoryFilter.Stale => endpoint.LastSeen < now.AddDays(-StaleDays),
        InventoryFilter.WithoutCredentials => endpoint.WithoutCredentials > 0,
        InventoryFilter.Sensitive => endpoint.HasSensitiveData,
        InventoryFilter.NotInContract => endpoint.InContract == false,
        InventoryFilter.Zombie => ZombieReason(endpoint, all, now) is not null,
        InventoryFilter.Notices => HasNotice(endpoint),
        _ => true,
    };

    /// <summary>A notice that is not reviewed yet: new on a stable route, or an unexpected answer to a call without credentials.</summary>
    public static bool HasNotice(EndpointData endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        return !endpoint.Reviewed && (endpoint.NewOnStableAt is not null || endpoint.UnexpectedAnonymousAt is not null);
    }

    /// <summary>Calls in the last <paramref name="days"/> days.</summary>
    public static long CallsInLast(EndpointData endpoint, int days, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        var first = EndpointInventory.Day(now) - days + 1;
        return endpoint.Days.Where(d => d.Key >= first).Sum(d => d.Value);
    }

    /// <summary>A regular expression for the paths of a template: <c>/orders/{id}/lines</c> → <c>^/orders/[^/]+/lines/?$</c>.</summary>
    public static string PathPattern(string template)
    {
        ArgumentNullException.ThrowIfNull(template);
        var parts = template.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.StartsWith('{') && p.EndsWith('}') ? "[^/]+" : Regex.Escape(p));
        return "^/" + string.Join('/', parts) + "/?$";
    }

    /// <summary>The words of a template before its first parameter (<c>/orders/</c>), to search the request log with.</summary>
    public static string LogSearch(string template)
    {
        ArgumentNullException.ThrowIfNull(template);
        var brace = template.IndexOf('{', StringComparison.Ordinal);
        return brace < 0 ? template : template[..brace];
    }

    /// <summary>A new rule that blocks one endpoint of a route, for the rule editor.</summary>
    internal static RuleFormModel NewEndpointBlock(string route, string method, string template, GatewayConfiguration configuration, long baseVersion)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var model = RuleFormModel.ForNewRule(baseVersion, [.. configuration.Routes.Select(r => r.Name)], null);
        var slug = Regex.Replace(template.ToLowerInvariant(), "[^a-z0-9]+", "-").Trim('-');
        var name = $"block-{method.ToLowerInvariant()}-{(slug.Length == 0 ? "root" : slug)}";
        model.Name = LogActions.UniqueName(name.Length > 60 ? name[..60].TrimEnd('-') : name, configuration.Rules.Select(r => r.Name));
        model.Description = Text.T("Block {0} {1}. {2}", method, template, Text.T("From the API inventory."));
        model.Action = RuleAction.Block;
        foreach (var choice in model.RouteChoices)
        {
            choice.Selected = string.Equals(choice.Name, route, StringComparison.OrdinalIgnoreCase);
        }

        model.Conditions =
        [
            new ConditionFormModel { Field = ConditionField.Method, Operator = ConditionOperator.Equals, Values = method },
            new ConditionFormModel { Field = ConditionField.Path, Operator = ConditionOperator.Regex, Values = PathPattern(template) },
        ];
        return model;
    }

    [GeneratedRegex(@"/v(\d{1,3})/", RegexOptions.CultureInvariant)]
    private static partial Regex Version();
}
