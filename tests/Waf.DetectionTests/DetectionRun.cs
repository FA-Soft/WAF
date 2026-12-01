using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine;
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
public sealed record DetectionResults(IReadOnlyList<Cell> Attacks, IReadOnlyList<Cell> Benign, IReadOnlyList<(CorpusFile File, int Payloads)> Files)
{
    public int Caught => Attacks.Sum(c => c.Flagged);

    public int AttacksSent => Attacks.Sum(c => c.Total);

    public int FalsePositives => Benign.Sum(c => c.Flagged);

    public int BenignSent => Benign.Sum(c => c.Total);
}

/// <summary>The totals of one corpus run at a sensitivity level and threshold (step 67).</summary>
public sealed record LevelSummary(int Level, int Threshold, int Caught, int Attacks, int FalsePositives, int Benign);

/// <summary>
/// Sends every corpus value through the attack detector (in process), in every place its file names, with the default
/// detection settings plus body inspection, and counts what is caught and what is wrongly flagged.
/// </summary>
public static class DetectionRun
{
    /// <summary>The settings measured: the defaults, with body inspection on (it is off by default; the report says so).</summary>
    public static AttackDetectionSettings Settings() => new() { InspectBody = true };

    /// <summary>
    /// The runs of the sensitivity-level table in the report: every level at the default threshold, and the highest
    /// level with a lower threshold.
    /// </summary>
    public static readonly (int Level, int Threshold)[] LevelRuns =
    [
        (1, AttackDetectionSettings.DefaultThreshold), (2, AttackDetectionSettings.DefaultThreshold), (3, AttackDetectionSettings.DefaultThreshold),
        (4, AttackDetectionSettings.DefaultThreshold), (4, 3),
    ];

    /// <summary>
    /// Runs the corpus at a sensitivity level and threshold (by default the product's: level 1, threshold 5). A value
    /// counts as caught (or as a false positive) when the request would be blocked: its score reaches the threshold.
    /// </summary>
    public static DetectionResults Run(Corpus corpus, int level = AttackDetectionSettings.MinSensitivityLevel, int threshold = AttackDetectionSettings.DefaultThreshold)
    {
        ArgumentNullException.ThrowIfNull(corpus);

        var settings = Settings();
        var detector = new AttackDetector(settings);
        var policy = BodyInspectionPolicy.For(settings, null) with { SensitivityLevel = level, Threshold = threshold };
        var files = new List<(CorpusFile, int)>();
        var attacks = Measure(detector, policy, corpus.Attacks, files, collectFlagged: false);
        var benign = Measure(detector, policy, corpus.Benign, files, collectFlagged: true);
        return new DetectionResults(attacks, benign, files);
    }

    /// <summary>The totals of every run in <see cref="LevelRuns"/>.</summary>
    public static IReadOnlyList<LevelSummary> Levels(Corpus corpus) =>
        [.. LevelRuns.Select(run => Run(corpus, run.Level, run.Threshold) is var r
            ? new LevelSummary(run.Level, run.Threshold, r.Caught, r.AttacksSent, r.FalsePositives, r.BenignSent)
            : null!)];

    private static List<Cell> Measure(AttackDetector detector, BodyInspectionPolicy policy, IReadOnlyList<CorpusFile> files, List<(CorpusFile, int)> counted, bool collectFlagged)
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
                    var result = detector.Analyze(placed.Request, placed.Body, policy);
                    if (result.Blocks && result.Deciding is { } finding)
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
