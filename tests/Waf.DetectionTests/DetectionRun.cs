using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.DetectionTests;

/// <summary>One value that was missed (attacks) or wrongly flagged (normal traffic).</summary>
/// <param name="Value">The corpus value.</param>
/// <param name="Finding">For false positives: the category and signature that matched.</param>
public sealed record Example(string Value, string? Finding);

/// <summary>The results of one category (or kind of normal traffic) in one place of the request.</summary>
/// <param name="Name">Attack category or kind of normal traffic.</param>
/// <param name="Placement">Where the values were placed.</param>
/// <param name="Total">Values sent.</param>
/// <param name="Flagged">Values with a finding: caught attacks, or false positives.</param>
/// <param name="NotApplicable">Values that cannot be sent there (see <see cref="RequestFactory.Build"/>); not in <paramref name="Total"/>.</param>
/// <param name="Examples">Missed attacks, or the false positives.</param>
public sealed record Cell(string Name, Placement Placement, int Total, int Flagged, int NotApplicable, IReadOnlyList<Example> Examples)
{
    public double Rate => Total == 0 ? 0 : (double)Flagged / Total;
}

/// <summary>The results of a whole corpus run.</summary>
public sealed record DetectionResults(IReadOnlyList<Cell> Attacks, IReadOnlyList<Cell> Benign, IReadOnlyList<(CorpusFile File, int Payloads)> Files);

/// <summary>
/// Sends every corpus value through the attack detector (in process), in every place its file names, with the default
/// detection settings plus body inspection, and counts what is caught and what is wrongly flagged.
/// </summary>
public static class DetectionRun
{
    /// <summary>The settings measured: the defaults, with body inspection on (it is off by default; the report says so).</summary>
    public static AttackDetectionSettings Settings() => new() { InspectBody = true };

    public static DetectionResults Run(Corpus corpus)
    {
        ArgumentNullException.ThrowIfNull(corpus);

        var detector = new AttackDetector(Settings());
        var files = new List<(CorpusFile, int)>();
        var attacks = Measure(detector, corpus.Attacks, files, collectFlagged: false);
        var benign = Measure(detector, corpus.Benign, files, collectFlagged: true);
        return new DetectionResults(attacks, benign, files);
    }

    private static List<Cell> Measure(AttackDetector detector, IReadOnlyList<CorpusFile> files, List<(CorpusFile, int)> counted, bool collectFlagged)
    {
        var cells = new Dictionary<(string, Placement), Accumulator>();
        foreach (var file in files)
        {
            var payloads = Corpus.ReadPayloads(file);
            counted.Add((file, payloads.Count));
            foreach (var placement in file.Placements)
            {
                if (!cells.TryGetValue((file.Name, placement), out var cell))
                {
                    cells[(file.Name, placement)] = cell = new Accumulator();
                }

                foreach (var payload in payloads)
                {
                    if (!cell.Seen.Add(payload))
                    {
                        continue; // the same payload in two files of one category counts once
                    }

                    var placed = RequestFactory.Build(placement, payload);
                    if (placed is null)
                    {
                        cell.NotApplicable++;
                        continue;
                    }

                    cell.Total++;
                    var finding = detector.Inspect(placed.Request, placed.Body);
                    if (finding is not null)
                    {
                        cell.Flagged++;
                        if (collectFlagged)
                        {
                            cell.Examples.Add(new Example(payload, $"{finding.Category} ({finding.SignatureId})"));
                        }
                    }
                    else if (!collectFlagged)
                    {
                        cell.Examples.Add(new Example(payload, null));
                    }
                }
            }
        }

        return [.. cells
            .OrderBy(c => c.Key.Item1, StringComparer.Ordinal)
            .ThenBy(c => c.Key.Item2)
            .Select(c => new Cell(c.Key.Item1, c.Key.Item2, c.Value.Total, c.Value.Flagged, c.Value.NotApplicable, c.Value.Examples))];
    }

    private sealed class Accumulator
    {
        public HashSet<string> Seen { get; } = new(StringComparer.Ordinal);

        public List<Example> Examples { get; } = [];

        public int Total { get; set; }

        public int Flagged { get; set; }

        public int NotApplicable { get; set; }
    }
}
