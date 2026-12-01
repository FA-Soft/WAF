using System.Text;

namespace FASoft.Waf.DetectionTests;

/// <summary>
/// Runs the whole corpus, writes the report and holds the numbers to baseline.json (the ratchet).
/// <list type="bullet">
/// <item><c>WAF_DETECTION_REPORT=&lt;file&gt;</c>: where the Markdown report goes (default: detection-report.md in the test's
/// output folder).</item>
/// <item><c>WAF_DETECTION_BASELINE=update</c>: write the new numbers to baseline.json, unless some got worse.</item>
/// <item><c>WAF_DETECTION_BASELINE=accept-worse</c>: write them even when some got worse. Only with a reason in the pull
/// request (for example a signature removed because of false positives).</item>
/// </list>
/// </summary>
public class DetectionCorpusTests
{
    private const string BaselineVariable = "WAF_DETECTION_BASELINE";
    private const string ReportVariable = "WAF_DETECTION_REPORT";

    [Fact]
    public void Detection_is_not_worse_than_the_baseline()
    {
        var results = DetectionRun.Run(Corpus.Load());
        var current = Baseline.From(results);
        var changes = Baseline.Load().Compare(current);
        WriteReport(DetectionReport.Write(results, changes));

        var worse = changes.Where(c => c.Kind == ChangeKind.Worse).ToList();
        var mode = Environment.GetEnvironmentVariable(BaselineVariable);
        if (mode is "update" or "accept-worse")
        {
            Assert.True(worse.Count == 0 || mode == "accept-worse",
                $"Not updating baseline.json: detection got worse. Fix it, or set {BaselineVariable}=accept-worse and explain why in the pull request." +
                Lines(worse));
            if (changes.Count > 0)
            {
                current.Save();
            }

            return;
        }

        Assert.True(worse.Count == 0, "Detection got worse than tests/Waf.DetectionTests/baseline.json (see the report for the payloads):" + Lines(worse));
        Assert.True(changes.Count == 0,
            $"The numbers differ from tests/Waf.DetectionTests/baseline.json. Run the tests with {BaselineVariable}=update and commit the file:" +
            Lines(changes));
    }

    [Fact]
    public void Every_corpus_file_is_listed_once_and_every_listed_file_exists()
    {
        var corpus = Corpus.Load();
        var listed = corpus.Attacks.Concat(corpus.Benign).Select(f => f.File).ToList();
        var onDisk = Directory.EnumerateFiles(Corpus.Folder, "*.txt", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(Corpus.Folder, path).Replace('\\', '/'))
            .Where(path => path != "patt/LICENSE.txt")
            .ToList();

        Assert.Equal(listed.Count, listed.Distinct(StringComparer.Ordinal).Count());
        Assert.Empty(listed.Except(onDisk, StringComparer.Ordinal));
        Assert.Empty(onDisk.Except(listed, StringComparer.Ordinal));
    }

    [Fact]
    public void Every_corpus_file_has_payloads_a_source_and_valid_places()
    {
        var corpus = Corpus.Load();
        foreach (var file in corpus.Attacks.Concat(corpus.Benign))
        {
            Assert.NotEmpty(Corpus.ReadPayloads(file));
            Assert.True(file.Source is "patt" or "fa-soft", $"{file.File}: unknown source {file.Source}");
            Assert.NotEmpty(file.Placements);
        }

        // Normal traffic is always placed explicitly: the default places are for attacks.
        Assert.All(corpus.Benign, file => Assert.NotNull(file.Locations));
    }

    private static void WriteReport(string report)
    {
        var path = Environment.GetEnvironmentVariable(ReportVariable) is { Length: > 0 } configured
            ? configured
            : Path.Combine(AppContext.BaseDirectory, "detection-report.md");
        var folder = Path.GetDirectoryName(Path.GetFullPath(path));
        if (folder is not null)
        {
            Directory.CreateDirectory(folder);
        }

        File.WriteAllText(path, report, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        TestContext.Current.TestOutputHelper?.WriteLine($"Detection report: {path}");
    }

    private static string Lines(IEnumerable<Change> changes) =>
        string.Concat(changes.Select(c => Environment.NewLine + "  " + c));
}
