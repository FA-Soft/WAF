using System.Globalization;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Web;

/// <summary>Country names in the language of the admin UI, and how a client location is shown.</summary>
public static class Countries
{
    /// <summary>
    /// "Belgium (BE)"; the code itself when .NET does not know it. In English for an English UI; otherwise in the
    /// language .NET gives on this machine (<see cref="RegionInfo.DisplayName"/> follows the system, not the UI
    /// language), which is the UI's language whenever the server's is.
    /// </summary>
    public static string Name(string code)
    {
        ArgumentNullException.ThrowIfNull(code);
        try
        {
            var region = new RegionInfo(code);
            var name = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "en" ? region.EnglishName : region.DisplayName;
            return $"{name} ({code.ToUpperInvariant()})";
        }
        catch (ArgumentException)
        {
            return code;
        }
    }

    /// <summary>
    /// One line for a location: "Belgium (BE) · Flanders · Antwerp", "Local network", or "Unknown". Text pieces are
    /// translated where they are shown.
    /// </summary>
    public static string Summary(ClientLocation? location)
    {
        if (location is null)
        {
            return Text.T("Unknown");
        }

        if (location.IsLocal)
        {
            return Text.T("Local network");
        }

        var parts = new List<string>();
        if (location.CountryCode is { } code)
        {
            parts.Add(Name(code));
        }

        if (!string.IsNullOrWhiteSpace(location.Region))
        {
            parts.Add(location.Region);
        }

        if (!string.IsNullOrWhiteSpace(location.City) && !string.Equals(location.City, location.Region, StringComparison.OrdinalIgnoreCase))
        {
            parts.Add(location.City);
        }

        return parts.Count == 0 ? Text.T("Unknown") : string.Join(" · ", parts);
    }

    /// <summary>The network of a location: "AS15169 Google LLC"; null when not known.</summary>
    public static string? Network(ClientLocation? location) =>
        location?.Asn is { } asn
            ? string.IsNullOrWhiteSpace(location.AsName) ? $"AS{asn.ToString(CultureInfo.InvariantCulture)}" : $"AS{asn.ToString(CultureInfo.InvariantCulture)} {location.AsName}"
            : null;
}
