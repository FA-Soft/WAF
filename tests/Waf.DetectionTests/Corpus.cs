using System.Text.Json;

namespace FASoft.Waf.DetectionTests;

/// <summary>Where in a request a corpus value is placed (see <see cref="RequestFactory"/>).</summary>
public enum Placement
{
    /// <summary>One path segment: <c>/p/&lt;value&gt;</c>, percent-encoded as a client sends it.</summary>
    Path,

    /// <summary>A query parameter: <c>?page=2&amp;q=&lt;value&gt;</c>.</summary>
    Query,

    /// <summary>A custom request header (<see cref="RequestFactory.CustomHeader"/>).</summary>
    Header,

    /// <summary>A cookie value, URL-encoded, next to a session cookie.</summary>
    Cookie,

    /// <summary>A field of an <c>application/x-www-form-urlencoded</c> POST body.</summary>
    Form,

    /// <summary>A string value of an <c>application/json</c> POST body.</summary>
    Json,

    /// <summary>A text field of a <c>multipart/form-data</c> POST body.</summary>
    Multipart,

    /// <summary>The content of an uploaded text file (<c>note.txt</c>, <c>text/plain</c>) in a <c>multipart/form-data</c> body.</summary>
    MultipartFile,

    /// <summary>A JSON body (as for <see cref="Json"/>) sent with <c>Content-Type: image/png</c>.</summary>
    JsonMislabelled,

    /// <summary>A form body (as for <see cref="Form"/>) compressed with gzip (<c>Content-Encoding: gzip</c>).</summary>
    FormGzip,

    /// <summary>The whole <c>application/xml</c> POST body.</summary>
    Xml,

    /// <summary>The User-Agent header.</summary>
    UserAgent,

    /// <summary>The whole path, as written in the file (normal-traffic corpus).</summary>
    RawPath,

    /// <summary>A whole header line, <c>Name: value</c> (normal-traffic corpus).</summary>
    RawHeader,

    /// <summary>The whole Cookie header (normal-traffic corpus).</summary>
    RawCookie,

    /// <summary>The whole JSON body (normal-traffic corpus).</summary>
    RawJson,

    /// <summary>The whole XML body (normal-traffic corpus).</summary>
    RawXml,
}

/// <summary>Names of <see cref="Placement"/> as used in corpus.json, baseline.json and the report.</summary>
public static class Placements
{
    private static readonly Dictionary<string, Placement> ByName = new(StringComparer.Ordinal)
    {
        ["path"] = Placement.Path,
        ["query"] = Placement.Query,
        ["header"] = Placement.Header,
        ["cookie"] = Placement.Cookie,
        ["form"] = Placement.Form,
        ["json"] = Placement.Json,
        ["multipart"] = Placement.Multipart,
        ["multipart-file"] = Placement.MultipartFile,
        ["json-mislabelled"] = Placement.JsonMislabelled,
        ["form-gzip"] = Placement.FormGzip,
        ["xml"] = Placement.Xml,
        ["user-agent"] = Placement.UserAgent,
        ["raw-path"] = Placement.RawPath,
        ["raw-header"] = Placement.RawHeader,
        ["raw-cookie"] = Placement.RawCookie,
        ["raw-json"] = Placement.RawJson,
        ["raw-xml"] = Placement.RawXml,
    };

    /// <summary>Where attack payloads go when their file names no locations.</summary>
    public static IReadOnlyList<Placement> DefaultAttackPlacements { get; } =
        [Placement.Path, Placement.Query, Placement.Header, Placement.Cookie, Placement.Form, Placement.Json, Placement.Multipart,
            Placement.MultipartFile, Placement.JsonMislabelled, Placement.FormGzip];

    public static string Name(this Placement placement) => ByName.First(p => p.Value == placement).Key;

    public static Placement Parse(string name) =>
        ByName.TryGetValue(name, out var placement) ? placement : throw new InvalidDataException($"Unknown location \"{name}\" in corpus.json.");
}

/// <summary>One payload file of the corpus, as listed in corpus.json.</summary>
/// <param name="File">Path relative to the Corpus folder.</param>
/// <param name="Name">Attack category (attacks) or kind of normal traffic (benign); files with the same name are counted together.</param>
/// <param name="Source">Where the payloads come from: <c>patt</c> (PayloadsAllTheThings) or <c>fa-soft</c>.</param>
/// <param name="Locations">Where each payload is placed; empty for <see cref="Placements.DefaultAttackPlacements"/>.</param>
public sealed record CorpusFile(string File, string Name, string Source, IReadOnlyList<string>? Locations)
{
    public IReadOnlyList<Placement> Placements =>
        Locations is { Count: > 0 } ? [.. Locations.Select(DetectionTests.Placements.Parse)] : DetectionTests.Placements.DefaultAttackPlacements;
}

/// <summary>The corpus: attack payloads that must be caught and normal values that must pass (Corpus/corpus.json).</summary>
public sealed record Corpus(IReadOnlyList<CorpusFile> Attacks, IReadOnlyList<CorpusFile> Benign)
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    /// <summary>The Corpus folder in the repository.</summary>
    public static string Folder => Path.Combine(Repository.Root, "tests", "Waf.DetectionTests", "Corpus");

    public static Corpus Load()
    {
        var corpus = JsonSerializer.Deserialize<Corpus>(File.ReadAllText(Path.Combine(Folder, "corpus.json")), Json)
            ?? throw new InvalidDataException("corpus.json is empty.");
        return corpus;
    }

    /// <summary>
    /// The payloads of a file: one per line, exactly as written (leading spaces count). There are no comments: lines
    /// may start with <c>#</c> (<c>#{3*3}</c>). Empty and whitespace-only lines are skipped; a trailing CR is removed.
    /// </summary>
    public static IReadOnlyList<string> ReadPayloads(CorpusFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        return [.. File.ReadAllText(Path.Combine(Folder, file.File))
            .Split('\n')
            .Select(line => line.TrimEnd('\r'))
            .Where(line => !string.IsNullOrWhiteSpace(line))];
    }
}

/// <summary>Finds the repository (the folder with WafGateway.sln) from the test's output folder.</summary>
public static class Repository
{
    public static string Root { get; } = Find();

    private static string Find()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "WafGateway.sln")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Repository root (WafGateway.sln) not found.");
    }
}
