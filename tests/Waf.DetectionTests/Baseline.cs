using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FASoft.Waf.DetectionTests;

/// <summary>The counts of one cell in baseline.json: values sent, and values with a finding.</summary>
public sealed record BaselineCounts(int Total, int Flagged);

/// <summary>How a cell differs from the baseline.</summary>
public enum ChangeKind
{
    /// <summary>Same values, fewer attacks caught or more false positives: never allowed silently.</summary>
    Worse,

    /// <summary>Same values, more attacks caught or fewer false positives: update the baseline to lock it in.</summary>
    Better,

    /// <summary>The number of values changed (the corpus was edited): update the baseline.</summary>
    CorpusChanged,

    /// <summary>A category or place that is not in the baseline yet.</summary>
    Added,

    /// <summary>A category or place of the baseline that the corpus no longer has.</summary>
    Removed,
}

/// <summary>One difference between a run and the baseline.</summary>
public sealed record Change(ChangeKind Kind, string Section, string Name, string Placement, BaselineCounts? Before, BaselineCounts? After)
{
    public override string ToString() => string.Create(CultureInfo.InvariantCulture,
        $"{Kind}: {Section} {Name} in {Placement}: {Format(Before)} -> {Format(After)}");

    private static string Format(BaselineCounts? counts) => counts is null ? "none" : $"{counts.Flagged}/{counts.Total}";
}

/// <summary>
/// The committed detection numbers (tests/Waf.DetectionTests/baseline.json): per attack category and place, how many
/// payloads are caught; per kind of normal traffic and place, how many values are wrongly flagged. A run may not be
/// worse than this file; when it differs in any other way, the file must be updated in the same change.
/// </summary>
public sealed class Baseline
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Attack category → place → counts (flagged = caught).</summary>
    public SortedDictionary<string, SortedDictionary<string, BaselineCounts>> Attacks { get; init; } = new(StringComparer.Ordinal);

    /// <summary>Kind of normal traffic → place → counts (flagged = false positives).</summary>
    public SortedDictionary<string, SortedDictionary<string, BaselineCounts>> Benign { get; init; } = new(StringComparer.Ordinal);

    public static string FilePath => Path.Combine(Repository.Root, "tests", "Waf.DetectionTests", "baseline.json");

    /// <summary>The committed baseline, or an empty one when the file does not exist yet.</summary>
    public static Baseline Load() =>
        File.Exists(FilePath)
            ? JsonSerializer.Deserialize<Baseline>(File.ReadAllText(FilePath), Json) ?? new Baseline()
            : new Baseline();

    public static Baseline From(DetectionResults results)
    {
        ArgumentNullException.ThrowIfNull(results);
        return new Baseline { Attacks = Group(results.Attacks), Benign = Group(results.Benign) };
    }

    public void Save() => File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Json).ReplaceLineEndings("\n") + "\n");

    /// <summary>Every difference between <paramref name="current"/> and this baseline.</summary>
    public IReadOnlyList<Change> Compare(Baseline current)
    {
        ArgumentNullException.ThrowIfNull(current);

        var changes = new List<Change>();
        Compare("attacks", Attacks, current.Attacks, higherIsBetter: true, changes);
        Compare("normal traffic", Benign, current.Benign, higherIsBetter: false, changes);
        return changes;
    }

    private static void Compare(
        string section,
        SortedDictionary<string, SortedDictionary<string, BaselineCounts>> before,
        SortedDictionary<string, SortedDictionary<string, BaselineCounts>> after,
        bool higherIsBetter,
        List<Change> changes)
    {
        var keys = before.SelectMany(n => n.Value.Keys.Select(p => (n.Key, p)))
            .Union(after.SelectMany(n => n.Value.Keys.Select(p => (n.Key, p))))
            .OrderBy(k => k.Key, StringComparer.Ordinal).ThenBy(k => k.p, StringComparer.Ordinal);

        foreach (var (name, placement) in keys)
        {
            var old = before.GetValueOrDefault(name)?.GetValueOrDefault(placement);
            var now = after.GetValueOrDefault(name)?.GetValueOrDefault(placement);
            ChangeKind? kind = (old, now) switch
            {
                (null, not null) => ChangeKind.Added,
                (not null, null) => ChangeKind.Removed,
                (not null, not null) when old.Total != now.Total => ChangeKind.CorpusChanged,
                (not null, not null) when now.Flagged == old.Flagged => null,
                (not null, not null) when (now.Flagged > old.Flagged) == higherIsBetter => ChangeKind.Better,
                (not null, not null) => ChangeKind.Worse,
                _ => null,
            };

            if (kind is { } k)
            {
                changes.Add(new Change(k, section, name, placement, old, now));
            }
        }
    }

    private static SortedDictionary<string, SortedDictionary<string, BaselineCounts>> Group(IEnumerable<Cell> cells)
    {
        var grouped = new SortedDictionary<string, SortedDictionary<string, BaselineCounts>>(StringComparer.Ordinal);
        foreach (var cell in cells)
        {
            if (!grouped.TryGetValue(cell.Name, out var places))
            {
                grouped[cell.Name] = places = new SortedDictionary<string, BaselineCounts>(StringComparer.Ordinal);
            }

            places[cell.Placement.Name()] = new BaselineCounts(cell.Total, cell.Flagged);
        }

        return grouped;
    }
}
