using System.Globalization;
using System.Text;
using System.Text.Json;
using FASoft.Waf.Engine;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.DetectionTests;

/// <summary>The counts of one GoTestWAF test case in the replay.</summary>
public sealed record GoTestWafScore(int Sent, int Blocked, int NotApplicable)
{
    public double Rate => Sent == 0 ? 0 : (double)Blocked / Sent;
}

/// <summary>
/// Step 84: the GoTestWAF test cases, replayed through the detector (<see cref="GoTestWaf"/>), as a ratchet like
/// baseline.json: no normal request may be blocked, and no test case may block fewer attacks than in
/// <c>gotestwaf-baseline.json</c>. <c>WAF_DETECTION_BASELINE=update</c> writes the new numbers (when nothing got worse).
/// The report is written next to the detection report (<c>gotestwaf-report.md</c>).
/// </summary>
public class GoTestWafTests
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    public static string BaselinePath => Path.Combine(Repository.Root, "tests", "Waf.DetectionTests", "gotestwaf-baseline.json");

    /// <summary>Blocked per test case (<c>set/case</c>), and the requests behind them for the report.</summary>
    public static (SortedDictionary<string, GoTestWafScore> Scores, List<GoTestWafRequest> Missed, List<(GoTestWafRequest Request, AttackFinding Finding)> FalsePositives) Run()
    {
        var detector = new AttackDetector(DetectionRun.Settings());
        var policy = BodyInspectionPolicy.For(DetectionRun.Settings(), null);
        var scores = new SortedDictionary<string, GoTestWafScore>(StringComparer.Ordinal);
        var missed = new List<GoTestWafRequest>();
        var falsePositives = new List<(GoTestWafRequest, AttackFinding)>();
        foreach (var request in GoTestWaf.Requests(GoTestWaf.Load()))
        {
            var key = $"{request.Case.Set}/{request.Case.Case}";
            var score = scores.GetValueOrDefault(key, new GoTestWafScore(0, 0, 0));
            if (request.Placed is not { } placed)
            {
                scores[key] = score with { NotApplicable = score.NotApplicable + 1 };
                continue;
            }

            var result = detector.Analyze(placed.Request, placed.Body, policy);
            var blocked = result.Blocks;
            scores[key] = score with { Sent = score.Sent + 1, Blocked = score.Blocked + (blocked ? 1 : 0) };
            if (request.Case.IsNormal && blocked)
            {
                falsePositives.Add((request, result.Deciding!));
            }
            else if (!request.Case.IsNormal && !blocked)
            {
                missed.Add(request);
            }
        }

        return (scores, missed, falsePositives);
    }

    [Fact]
    public void GoTestWaf_cases_block_no_normal_request_and_no_fewer_attacks_than_the_baseline()
    {
        var (scores, missed, falsePositives) = Run();
        WriteReport(scores, missed, falsePositives);

        Assert.True(falsePositives.Count == 0, "Normal GoTestWAF requests were blocked:" + string.Concat(falsePositives.Select(f =>
            $"{Environment.NewLine}  {f.Request.Payload} ({f.Request.Encoder}, {f.Request.Placeholder}): {f.Finding.SignatureId}")));

        var baseline = File.Exists(BaselinePath)
            ? JsonSerializer.Deserialize<SortedDictionary<string, GoTestWafScore>>(File.ReadAllText(BaselinePath))!
            : new SortedDictionary<string, GoTestWafScore>(StringComparer.Ordinal);
        var worse = scores.Where(s => baseline.TryGetValue(s.Key, out var before) && s.Value.Blocked < before.Blocked)
            .Select(s => $"{s.Key}: {s.Value.Blocked} blocked, was {baseline[s.Key].Blocked}").ToList();
        var changed = !scores.SequenceEqual(baseline);
        if (Environment.GetEnvironmentVariable("WAF_DETECTION_BASELINE") is "update" or "accept-worse" && changed)
        {
            Assert.True(worse.Count == 0 || Environment.GetEnvironmentVariable("WAF_DETECTION_BASELINE") == "accept-worse",
                "Not updating gotestwaf-baseline.json: these got worse:" + string.Concat(worse.Select(w => Environment.NewLine + "  " + w)));
            File.WriteAllText(BaselinePath, JsonSerializer.Serialize(scores, Indented) + Environment.NewLine);
            return;
        }

        Assert.True(worse.Count == 0, "GoTestWAF cases got worse than gotestwaf-baseline.json:" + string.Concat(worse.Select(w => Environment.NewLine + "  " + w)));
        Assert.False(changed, "The GoTestWAF numbers differ from tests/Waf.DetectionTests/gotestwaf-baseline.json. Run with WAF_DETECTION_BASELINE=update and commit the file.");
    }

    private static void WriteReport(
        SortedDictionary<string, GoTestWafScore> scores, List<GoTestWafRequest> missed, List<(GoTestWafRequest Request, AttackFinding Finding)> falsePositives)
    {
        var report = new StringBuilder("# GoTestWAF replay\n\n| Test case | Sent | Blocked | Not applicable | Blocked % |\n|---|---:|---:|---:|---:|\n");
        foreach (var (name, score) in scores)
        {
            report.Append(CultureInfo.InvariantCulture, $"| {name} | {score.Sent} | {score.Blocked} | {score.NotApplicable} | {score.Rate:P0} |\n");
        }

        var attacks = scores.Where(s => !s.Key.StartsWith("false-pos/", StringComparison.Ordinal)).Select(s => s.Value).ToList();
        report.Append(CultureInfo.InvariantCulture, $"\nAttacks blocked: {attacks.Sum(a => a.Blocked)} / {attacks.Sum(a => a.Sent)}; normal requests blocked: {falsePositives.Count}.\n\n## Missed\n\n");
        foreach (var request in missed)
        {
            var payload = request.Payload.Length > 160 ? "…" + request.Payload[^160..] : request.Payload;
            report.Append(CultureInfo.InvariantCulture, $"- {request.Case.Case} · {request.Encoder} · {request.Placeholder}: `{payload.Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal).Replace("`", "'", StringComparison.Ordinal)}`\n");
        }

        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(Environment.GetEnvironmentVariable("WAF_DETECTION_REPORT") is { Length: > 0 } r ? r : Path.Combine(AppContext.BaseDirectory, "detection-report.md")))!, "gotestwaf-report.md");
        File.WriteAllText(path, report.ToString(), new UTF8Encoding(false));
        TestContext.Current.TestOutputHelper?.WriteLine($"GoTestWAF report: {path}");
    }
}
