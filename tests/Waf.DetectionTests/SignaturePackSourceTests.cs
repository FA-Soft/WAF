using System.Text.RegularExpressions;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.DetectionTests;

/// <summary>
/// The signature pack in <c>signatures/pack.json</c> (step 69) must be valid and must not flag normal traffic before
/// it is signed and published (the "Signature pack" workflow runs these tests first).
/// </summary>
public class SignaturePackSourceTests
{
    private static string SourcePath => Path.Combine(Repository.Root, "signatures", "pack.json");

    private static SignaturePackContent Source() => SignaturePack.ReadSource(File.ReadAllText(SourcePath));

    [Fact]
    public void The_pack_source_is_valid()
    {
        var content = Source();

        Assert.Null(SignaturePack.Check(content));
        Assert.NotEmpty(content.Signatures);
        Assert.False(string.IsNullOrWhiteSpace(content.Changelog));
    }

    [Fact]
    public void No_signature_of_the_pack_flags_normal_traffic()
    {
        var signatures = Source().Signatures
            .Select(s => (s.Id, Regex: new Regex(s.Pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant)))
            .ToList();
        var corpus = Corpus.Load();
        var flagged = new List<string>();
        foreach (var file in corpus.Benign)
        {
            foreach (var payload in Corpus.ReadPayloads(file))
            {
                var normalized = InputNormalizer.Normalize(payload);
                flagged.AddRange(signatures.Where(s => s.Regex.IsMatch(normalized)).Select(s => $"{s.Id}: {file.File}: {payload}"));
            }
        }

        Assert.True(flagged.Count == 0, "The pack flags normal traffic:" + Environment.NewLine + string.Join(Environment.NewLine, flagged.Take(20)));
    }
}
