namespace FASoft.Waf.DetectionTests;

/// <summary>The ratchet: how a run is compared with baseline.json.</summary>
public class BaselineTests
{
    private static Baseline With(string section, string name, string place, int total, int flagged)
    {
        var baseline = new Baseline();
        var target = section == "attacks" ? baseline.Attacks : baseline.Benign;
        target[name] = new SortedDictionary<string, BaselineCounts>(StringComparer.Ordinal) { [place] = new(total, flagged) };
        return baseline;
    }

    [Fact]
    public void Same_numbers_are_no_change() =>
        Assert.Empty(With("attacks", "sql-injection", "query", 10, 7).Compare(With("attacks", "sql-injection", "query", 10, 7)));

    [Theory]
    [InlineData("attacks", 6, ChangeKind.Worse)]
    [InlineData("attacks", 8, ChangeKind.Better)]
    [InlineData("benign", 8, ChangeKind.Worse)]
    [InlineData("benign", 6, ChangeKind.Better)]
    public void Fewer_caught_attacks_or_more_false_positives_are_worse(string section, int flagged, ChangeKind expected)
    {
        var change = Assert.Single(With(section, "x", "query", 10, 7).Compare(With(section, "x", "query", 10, flagged)));

        Assert.Equal(expected, change.Kind);
    }

    [Fact]
    public void A_different_number_of_values_is_a_corpus_change_not_worse()
    {
        var change = Assert.Single(With("attacks", "x", "query", 10, 7).Compare(With("attacks", "x", "query", 20, 7)));

        Assert.Equal(ChangeKind.CorpusChanged, change.Kind);
    }

    [Fact]
    public void New_and_removed_places_are_reported()
    {
        var changes = With("attacks", "x", "query", 10, 7).Compare(With("attacks", "x", "form", 10, 7));

        Assert.Equal([ChangeKind.Added, ChangeKind.Removed], changes.Select(c => c.Kind).Order());
    }
}
