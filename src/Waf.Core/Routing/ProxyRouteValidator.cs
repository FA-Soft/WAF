using FASoft.Waf.Core.Net;

namespace FASoft.Waf.Core.Routing;

/// <summary>
/// Validates route configuration and returns plain-language errors.
/// </summary>
public static class ProxyRouteValidator
{
    private const int MaxHealthCheckSeconds = 3600;

    /// <summary>The highest failover number (failover 1 is tried first).</summary>
    public const int MaxFailover = 99;

    /// <summary>The longest visitor message of a route (<see cref="ProxyRouteOptions.ErrorMessage"/>).</summary>
    public const int MaxErrorMessageLength = 300;

    public static IReadOnlyList<string> Validate(IReadOnlyList<ProxyRouteOptions> routes)
    {
        ArgumentNullException.ThrowIfNull(routes);

        var errors = new List<string>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < routes.Count; i++)
        {
            var route = routes[i];
            var label = string.IsNullOrWhiteSpace(route.Name) ? $"Route #{i + 1}" : $"Route '{route.Name}'";

            if (string.IsNullOrWhiteSpace(route.Name))
            {
                errors.Add($"{label}: a name is required.");
            }
            else if (!IsValidName(route.Name))
            {
                errors.Add($"{label}: the name may only contain letters, digits, '-', '_' and '.'.");
            }
            else if (!names.Add(route.Name))
            {
                errors.Add($"{label}: the name is used by more than one route.");
            }

            ValidateMatch(label, route.Match, errors);
            ValidateDestinations(label, route.Destinations, errors);
            ValidateHealthCheck(label, route.HealthCheck, errors);

            if (route.ErrorMessage is { } message && (message.Length > MaxErrorMessageLength || message.Any(char.IsControl)))
            {
                errors.Add($"{label}: the message for visitors must be one line of at most {MaxErrorMessageLength} characters.");
            }

            ValidateErrorMessageTranslations(label, route, errors);
            ValidateAccess(label, route.Access, errors);
            if (route.Api is { } api)
            {
                errors.AddRange(api.Validate(label));
            }

            if (route.GraphQl is { } graphQl)
            {
                errors.AddRange(graphQl.Validate(label));
            }

            if (route.Inspection?.MaxBodyBytes is { } maxBody && maxBody is < 1 or > FASoft.Waf.Core.Configuration.GatewayConfigurationValidator.MaxInspectedBodyBytes)
            {
                errors.Add($"{label}: the largest body inspected must be between 1 and {FASoft.Waf.Core.Configuration.GatewayConfigurationValidator.MaxInspectedBodyBytes} bytes (10 MB).");
            }

            if (route.Inspection?.Threshold is { } threshold
                && threshold is < FASoft.Waf.Core.Configuration.AttackDetectionSettings.MinThreshold or > FASoft.Waf.Core.Configuration.AttackDetectionSettings.MaxThreshold)
            {
                errors.Add($"{label}: the attack score threshold must be between {FASoft.Waf.Core.Configuration.AttackDetectionSettings.MinThreshold} and {FASoft.Waf.Core.Configuration.AttackDetectionSettings.MaxThreshold}.");
            }

            if (route.Inspection?.SensitivityLevel is { } level
                && level is < FASoft.Waf.Core.Configuration.AttackDetectionSettings.MinSensitivityLevel or > FASoft.Waf.Core.Configuration.AttackDetectionSettings.MaxSensitivityLevel)
            {
                errors.Add($"{label}: the sensitivity level must be between {FASoft.Waf.Core.Configuration.AttackDetectionSettings.MinSensitivityLevel} and {FASoft.Waf.Core.Configuration.AttackDetectionSettings.MaxSensitivityLevel}.");
            }

            if (route.Inspection?.WhenBodyTooLarge is { } action && !Enum.IsDefined(action))
            {
                errors.Add($"{label}: unknown choice for bodies larger than the inspection limit.");
            }
        }

        return errors;
    }

    private static void ValidateAccess(string label, RouteAccessOptions? access, List<string> errors)
    {
        if (access is null)
        {
            return;
        }

        if (access.IdleMinutes != 0 && (access.IdleMinutes < RouteAccessOptions.MinIdleMinutes || access.IdleMinutes > RouteAccessOptions.MaxIdleMinutes))
        {
            errors.Add($"{label}: the idle time of the sign-in must be between {RouteAccessOptions.MinIdleMinutes} and {RouteAccessOptions.MaxIdleMinutes} minutes.");
        }

        if (access.MaxHours != 0 && (access.MaxHours < RouteAccessOptions.MinMaxHours || access.MaxHours > RouteAccessOptions.MaxMaxHours))
        {
            errors.Add($"{label}: the maximum open time of the sign-in must be between {RouteAccessOptions.MinMaxHours} and {RouteAccessOptions.MaxMaxHours} hours.");
        }

        foreach (var name in access.Users.Concat(access.Teams))
        {
            if (string.IsNullOrWhiteSpace(name) || name.Length > RouteAccessOptions.MaxNameLength || name.Any(char.IsControl))
            {
                errors.Add($"{label}: a user or team name of the sign-in must be 1 to {RouteAccessOptions.MaxNameLength} characters, on one line.");
                break;
            }
        }

        if (!access.Enabled)
        {
            return;
        }

        if (access.IdentityProvider is not null)
        {
            if (access.Users.Count > 0 || access.Teams.Count > 0)
            {
                errors.Add($"{label}: a sign-in through an identity provider cannot also name gateway users or teams; choose one.");
            }
        }
        else if (access.Users.Count == 0 && access.Teams.Count == 0)
        {
            errors.Add($"{label}: the sign-in needs at least one user or team, or nobody could ever open the route.");
        }

        if (access.IdleMinutes == 0 && access.MaxHours == 0)
        {
            errors.Add($"{label}: set the idle time, the maximum open time or both for the sign-in.");
        }
    }

    /// <summary>True for a non-empty name of letters, digits, '-', '_' and '.' (route and rule names).</summary>
    public static bool IsValidName(string? name) =>
        !string.IsNullOrEmpty(name) && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    /// <summary>
    /// True for an IP address in strict notation or a DNS host name. Rejects legacy numeric forms such as
    /// <c>10</c> or <c>0x0A000001</c>, which URI parsing would silently turn into an IP address.
    /// </summary>
    public static bool IsValidAddress(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return false;
        }

        if (StrictIpAddress.TryParse(address, out _))
        {
            return true;
        }

        return Uri.TryCreate($"http://{address}/", UriKind.Absolute, out var uri)
            && uri.HostNameType == UriHostNameType.Dns
            && string.Equals(uri.Host, address, StringComparison.OrdinalIgnoreCase);
    }

    private static void ValidateMatch(string label, RouteMatchOptions? match, List<string> errors)
    {
        if (match is null)
        {
            errors.Add($"{label}: 'Match' is missing.");
            return;
        }

        foreach (var host in match.Hosts)
        {
            var name = host?.StartsWith("*.", StringComparison.Ordinal) == true ? host[2..] : host;
            if (!IsValidAddress(name))
            {
                errors.Add($"{label}: '{host}' is not a valid host name (use e.g. 'api.example.com' or '*.example.com').");
            }
        }

        var prefix = match.PathPrefix;
        if (string.IsNullOrEmpty(prefix) || prefix[0] != '/')
        {
            errors.Add($"{label}: the path prefix must start with '/' (was '{prefix}').");
        }
        else if (prefix.IndexOfAny(['{', '}', '?', '#', '*', '\\', ' ']) >= 0 || prefix.Contains("//", StringComparison.Ordinal))
        {
            errors.Add($"{label}: the path prefix '{prefix}' contains characters that are not allowed ({{ }} ? # * \\ space or //).");
        }

        foreach (var method in match.Methods)
        {
            if (string.IsNullOrEmpty(method) || !method.All(char.IsAsciiLetter))
            {
                errors.Add($"{label}: '{method}' is not a valid HTTP method (use e.g. GET, POST).");
            }
        }
    }

    private static void ValidateDestinations(string label, IList<ProxyDestinationOptions> destinations, List<string> errors)
    {
        if (destinations.Count == 0)
        {
            errors.Add($"{label}: at least one destination is required.");
            return;
        }

        if (destinations.All(d => d.IsFailover))
        {
            errors.Add($"{label}: at least one destination must be a primary (without 'Failover'); failover destinations only take over from it.");
        }

        for (var i = 0; i < destinations.Count; i++)
        {
            var destination = destinations[i];
            var where = destinations.Count == 1 ? label : $"{label}, destination #{i + 1}";

            if (destination.Failover is < 1 or > MaxFailover)
            {
                errors.Add($"{where}: 'Failover' must be between 1 and {MaxFailover} (was {destination.Failover}); leave it out for a primary destination.");
            }

            // A target destination before resolution: its target and port label are checked by TargetValidator.
            if (destination.UsesTarget && string.IsNullOrEmpty(destination.Address) && destination.Port == 0)
            {
                continue;
            }

            if (!string.Equals(destination.Scheme, "http", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(destination.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            {
                errors.Add($"{where}: scheme must be 'http' or 'https' (was '{destination.Scheme}').");
            }

            if (!IsValidAddress(destination.Address))
            {
                errors.Add($"{where}: '{destination.Address}' is not a valid IP address or host name.");
            }

            if (destination.Port is < 1 or > 65535)
            {
                errors.Add($"{where}: port must be between 1 and 65535 (was {destination.Port}).");
            }
        }
    }

    private static void ValidateErrorMessageTranslations(string label, ProxyRouteOptions route, List<string> errors)
    {
        if (route.ErrorMessageTranslations is not { Count: > 0 } translations)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(route.ErrorMessage))
        {
            errors.Add($"{label}: translations of the message for visitors need the English message too (it is the fallback).");
        }

        foreach (var (language, text) in translations)
        {
            if (!FASoft.Waf.Core.Languages.Translated.Contains(language, StringComparer.Ordinal))
            {
                errors.Add($"{label}: '{language}' is not a language for the message for visitors (use nl, fr or de).");
            }
            else if (string.IsNullOrWhiteSpace(text) || text.Length > MaxErrorMessageLength || text.Any(char.IsControl))
            {
                errors.Add($"{label}: the message for visitors in '{language}' must be one line of at most {MaxErrorMessageLength} characters.");
            }
        }
    }

    private static void ValidateHealthCheck(string label, RouteHealthCheckOptions? health, List<string> errors)
    {
        if (health is null || string.IsNullOrEmpty(health.Path))
        {
            return;
        }

        if (health.Path[0] != '/')
        {
            errors.Add($"{label}: the health check path must start with '/' (was '{health.Path}').");
        }

        if (health.IntervalSeconds is < 1 or > MaxHealthCheckSeconds)
        {
            errors.Add($"{label}: the health check interval must be between 1 and {MaxHealthCheckSeconds} seconds.");
        }

        if (health.TimeoutSeconds is < 1 or > MaxHealthCheckSeconds)
        {
            errors.Add($"{label}: the health check timeout must be between 1 and {MaxHealthCheckSeconds} seconds.");
        }
    }
}
