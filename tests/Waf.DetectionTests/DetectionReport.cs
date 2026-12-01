using System.Globalization;
using System.Text;

namespace FASoft.Waf.DetectionTests;

/// <summary>The Markdown report of a corpus run: rates per category and place, missed attacks, false positives.</summary>
public static class DetectionReport
{
    /// <summary>Missed attacks shown per category and place.</summary>
    public const int MaxMissedExamples = 5;

    /// <summary>False positives shown in total.</summary>
    public const int MaxFalsePositives = 100;

    private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;

    public static string Write(DetectionResults results, IReadOnlyList<Change> changes, IReadOnlyList<LevelSummary>? levels = null)
    {
        ArgumentNullException.ThrowIfNull(results);
        ArgumentNullException.ThrowIfNull(changes);

        var text = new StringBuilder();
        text.AppendLine("## Detection quality (attack corpus)").AppendLine();
        text.AppendLine("Every corpus value sent through the attack detector in process, with the default detection settings plus body " +
            "inspection (off by default in the product). A value counts as caught when the detector reports any finding. Places a " +
            "value cannot be sent to (line breaks or non-ASCII in a header) are left out. How to read and update this: docs/detection.md.")
            .AppendLine();

        var attackPlaces = Places(results.Attacks);
        var caught = results.Attacks.Sum(c => c.Flagged);
        var sent = results.Attacks.Sum(c => c.Total);
        text.AppendLine(Invariant, $"### Attacks caught: {caught} of {sent} ({Percent(caught, sent)})").AppendLine();
        Matrix(text, results.Attacks, attackPlaces);

        var falsePositives = results.Benign.Sum(c => c.Flagged);
        var benignSent = results.Benign.Sum(c => c.Total);
        text.AppendLine().AppendLine(Invariant, $"### False positives: {falsePositives} of {benignSent} normal values ({Percent(falsePositives, benignSent)})").AppendLine();
        Matrix(text, results.Benign, Places(results.Benign));

        if (levels is { Count: > 0 })
        {
            text.AppendLine().AppendLine("### Sensitivity levels").AppendLine();
            text.AppendLine("The whole corpus at each sensitivity level: a value counts when its score reaches the threshold. The tables " +
                "above are level 1 with threshold 5, the product's default.").AppendLine();
            text.AppendLine("| Level | Threshold | Attacks caught | False positives |").AppendLine("|---:|---:|---:|---:|");
            foreach (var level in levels)
            {
                text.AppendLine(Invariant, $"| {level.Level} | {level.Threshold} | {level.Caught} of {level.Attacks} ({Percent(level.Caught, level.Attacks)}) | " +
                    $"{level.FalsePositives} of {level.Benign} ({Percent(level.FalsePositives, level.Benign)}) |");
            }
        }

        text.AppendLine().AppendLine("### Compared with baseline.json").AppendLine();
        if (changes.Count == 0)
        {
            text.AppendLine("No differences.");
        }
        else
        {
            foreach (var change in changes)
            {
                text.AppendLine(Invariant, $"- {(change.Kind == ChangeKind.Worse ? "**Worse**" : change.Kind.ToString())}: {change.Section}, {change.Name} in {change.Placement}: " +
                    $"{Counts(change.Before)} → {Counts(change.After)}");
            }
        }

        var flagged = results.Benign.Where(c => c.Examples.Count > 0).ToList();
        if (flagged.Count > 0)
        {
            text.AppendLine().AppendLine("### False positives").AppendLine();
            var shown = 0;
            foreach (var cell in flagged)
            {
                foreach (var example in cell.Examples.TakeWhile(_ => shown++ < MaxFalsePositives))
                {
                    text.AppendLine(Invariant, $"- {cell.Name} in {cell.Placement.Name()}: `{Code(example.Value)}` → {example.Finding}");
                }
            }
        }

        var missed = results.Attacks.Where(c => c.Examples.Count > 0).ToList();
        if (missed.Count > 0)
        {
            text.AppendLine().AppendLine(Invariant, $"### Missed attacks (at most {MaxMissedExamples} per category and place)").AppendLine();
            foreach (var cell in missed)
            {
                text.AppendLine(Invariant, $"<details><summary>{cell.Name} in {cell.Placement.Name()}: {cell.Examples.Count} missed</summary>").AppendLine();
                text.AppendLine("```text");
                foreach (var example in cell.Examples.Take(MaxMissedExamples))
                {
                    text.AppendLine(example.Value.Replace("```", "` ` `", StringComparison.Ordinal));
                }

                text.AppendLine("```").AppendLine().AppendLine("</details>");
            }
        }

        text.AppendLine().AppendLine("### Corpus").AppendLine();
        text.AppendLine("| File | Counted as | Source | Values |").AppendLine("|---|---|---|---:|");
        foreach (var (file, payloads) in results.Files)
        {
            text.AppendLine(Invariant, $"| `{file.File}` | {file.Name} | {file.Source} | {payloads} |");
        }

        return text.ToString();
    }

    private static List<Placement> Places(IEnumerable<Cell> cells) => [.. cells.Select(c => c.Placement).Distinct().Order()];

    private static void Matrix(StringBuilder text, IReadOnlyList<Cell> cells, List<Placement> places)
    {
        text.Append("| |");
        foreach (var place in places)
        {
            text.Append(Invariant, $" {place.Name()} |");
        }

        text.AppendLine(" all |").Append("|---|");
        foreach (var _ in places)
        {
            text.Append("---:|");
        }

        text.AppendLine("---:|");
        foreach (var group in cells.GroupBy(c => c.Name, StringComparer.Ordinal))
        {
            text.Append(Invariant, $"| {group.Key} |");
            foreach (var place in places)
            {
                var cell = group.FirstOrDefault(c => c.Placement == place);
                text.Append(cell is null ? " – |" : string.Create(Invariant, $" {cell.Flagged}/{cell.Total} ({Percent(cell.Flagged, cell.Total)}) |"));
            }

            text.AppendLine(Invariant, $" {Percent(group.Sum(c => c.Flagged), group.Sum(c => c.Total))} |");
        }
    }

    private static string Percent(int part, int whole) => whole == 0 ? "–" : string.Create(Invariant, $"{100.0 * part / whole:0}%");

    private static string Counts(BaselineCounts? counts) => counts is null ? "none" : string.Create(Invariant, $"{counts.Flagged}/{counts.Total}");

    private static string Code(string value) => value.Replace('`', '\'').Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal);
}
