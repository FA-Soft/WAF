using System.Text.Json;
using System.Text.Json.Serialization;

namespace FASoft.Waf.Engine.Detection;

/// <summary>One finding as the request log keeps it (step 67).</summary>
/// <param name="Category">The attack category's name (<c>SqlInjection</c>).</param>
/// <param name="Signature">The signature id.</param>
/// <param name="Location">Where in the request (<see cref="RequestLocation"/> name).</param>
/// <param name="Name">Parameter, header or cookie name, if any.</param>
/// <param name="Snippet">The matching text, or a note that it is not logged (cookies, secret headers).</param>
/// <param name="Score">Its severity's score.</param>
/// <param name="Counted">False for a category in "log only" mode: not part of the score.</param>
public sealed record LoggedFinding(
    [property: JsonPropertyName("c")] string Category,
    [property: JsonPropertyName("s")] string Signature,
    [property: JsonPropertyName("l")] string Location,
    [property: JsonPropertyName("n")] string? Name,
    [property: JsonPropertyName("x")] string Snippet,
    [property: JsonPropertyName("p")] int Score,
    [property: JsonPropertyName("k")] bool Counted);

/// <summary>The findings of a request in the request log: a compact JSON array (the <c>Findings</c> column of events.db).</summary>
public static class LoggedFindings
{
    /// <summary>Longest name kept per finding.</summary>
    public const int MaxNameLength = 100;

    private static readonly JsonSerializerOptions Options = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    /// <summary>
    /// The findings as JSON; <paramref name="snippet"/> gives the text logged for each (so cookie values and secret
    /// headers are left out). Null when there are none.
    /// </summary>
    public static string? Serialize(IEnumerable<AttackFinding> findings, Func<AttackFinding, string> snippet)
    {
        var logged = From(findings, snippet);
        return logged.Count == 0 ? null : JsonSerializer.Serialize(logged, Options);
    }

    /// <summary>The findings as the log keeps them; <paramref name="snippet"/> gives the text kept for each.</summary>
    public static IReadOnlyList<LoggedFinding> From(IEnumerable<AttackFinding> findings, Func<AttackFinding, string> snippet)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(snippet);

        return [.. findings.Select(f => new LoggedFinding(
            f.Category.ToString(), f.SignatureId, f.Location.ToString(),
            f.Name is { Length: > MaxNameLength } name ? name[..MaxNameLength] : f.Name,
            snippet(f), f.Score, !f.LogOnly))];
    }

    /// <summary>The findings of a log entry; empty when there are none or the text is not readable.</summary>
    public static IReadOnlyList<LoggedFinding> Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<LoggedFinding>>(json, Options) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
