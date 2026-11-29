using System.Globalization;
using System.Net;
using System.Text.Json;
using FASoft.Waf.Data;
using FASoft.Waf.Engine;

namespace FASoft.Waf.Host.Hosting;

/// <summary>The answer of one lookup.</summary>
/// <param name="Status">Found (at least a country), not found, or failed.</param>
/// <param name="Location">The location; null when the lookup failed.</param>
/// <param name="LimitReached">The service refused because the daily or monthly limit is reached: pause until tomorrow.</param>
/// <param name="Error">Why it failed, for the status on the settings page; never contains the API key.</param>
internal sealed record LocationLookupResult(LocationStatus Status, ClientLocation? Location, bool LimitReached = false, string? Error = null)
{
    public static LocationLookupResult Failed(string error, bool limitReached = false) => new(LocationStatus.Failed, null, limitReached, error);
}

/// <summary>
/// Looks up one address at ip2location.io: <c>GET {BaseUrl}?ip=&lt;address&gt;[&amp;key=&lt;key&gt;]</c>. Never throws for
/// an answer it does not like: a timeout, an error status or invalid JSON is a failed lookup.
/// </summary>
internal sealed class Ip2LocationClient(HttpClient http, Uri baseUrl)
{
    public async Task<LocationLookupResult> LookupAsync(string ip, string? apiKey, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var query = "?ip=" + Uri.EscapeDataString(ip) + (string.IsNullOrWhiteSpace(apiKey) ? string.Empty : "&key=" + Uri.EscapeDataString(apiKey));
        try
        {
            using var response = await http.GetAsync(new Uri(baseUrl, query), cancellationToken).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                return LocationLookupResult.Failed("The location service's limit is reached (429).", limitReached: true);
            }

            var parsed = Parse(body, now);
            if (!response.IsSuccessStatusCode && parsed.Status != LocationStatus.Failed)
            {
                return LocationLookupResult.Failed(string.Create(CultureInfo.InvariantCulture, $"The location service answered {(int)response.StatusCode}."));
            }

            return parsed.Status == LocationStatus.Failed && parsed.Error is null
                ? LocationLookupResult.Failed(string.Create(CultureInfo.InvariantCulture, $"The location service answered {(int)response.StatusCode}."))
                : parsed;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return LocationLookupResult.Failed("The location service did not answer in time.");
        }
        catch (HttpRequestException ex)
        {
            return LocationLookupResult.Failed("The location service could not be reached: " + ex.Message);
        }
    }

    /// <summary>
    /// Reads an answer: the location fields (each may be null), or an <c>error</c> object. The informational
    /// <c>message</c> of keyless answers ("Limit to 1,000 queries per day…") is not an error.
    /// </summary>
    public static LocationLookupResult Parse(string json, DateTimeOffset now)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            return LocationLookupResult.Failed("The location service's answer is not valid JSON.");
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return LocationLookupResult.Failed("The location service's answer is not a JSON object.");
            }

            if (root.TryGetProperty("error", out var error))
            {
                var message = error.ValueKind == JsonValueKind.Object && error.TryGetProperty("error_message", out var m) && m.ValueKind == JsonValueKind.String
                    ? m.GetString() ?? string.Empty
                    : error.ToString();
                var limit = message.Contains("limit", StringComparison.OrdinalIgnoreCase)
                    || message.Contains("quota", StringComparison.OrdinalIgnoreCase)
                    || message.Contains("exceeded", StringComparison.OrdinalIgnoreCase);
                return LocationLookupResult.Failed("The location service answered: " + Shorten(message), limit);
            }

            var countryCode = Text(root, "country_code");
            if (countryCode is not null && (countryCode.Length != 2 || !countryCode.All(char.IsAsciiLetter)))
            {
                countryCode = null; // "-" and other placeholders: unknown
            }

            var location = new ClientLocation(
                countryCode?.ToUpperInvariant(),
                Text(root, "country_name"),
                Text(root, "region_name"),
                Text(root, "city_name"),
                Number(root, "latitude"),
                Number(root, "longitude"),
                Text(root, "zip_code"),
                Text(root, "time_zone"),
                Integer(root, "asn"),
                Text(root, "as"),
                root.TryGetProperty("is_proxy", out var proxy) && proxy.ValueKind == JsonValueKind.True,
                LookedUpAt: now);
            return new LocationLookupResult(location.CountryCode is null ? LocationStatus.NotFound : LocationStatus.Found, location);
        }
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text && text != "-"
            ? Shorten(text)
            : null;

    private static double? Number(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value))
        {
            return null;
        }

        return value.ValueKind switch
        {
            JsonValueKind.Number when value.TryGetDouble(out var number) => number,
            JsonValueKind.String when double.TryParse(value.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var number) => number,
            _ => null,
        };
    }

    private static long? Integer(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value))
        {
            return null;
        }

        return value.ValueKind switch
        {
            JsonValueKind.Number when value.TryGetInt64(out var number) => number,
            JsonValueKind.String when long.TryParse(value.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var number) => number,
            _ => null,
        };
    }

    private static string Shorten(string text) => text.Length <= 200 ? text : text[..200];
}
