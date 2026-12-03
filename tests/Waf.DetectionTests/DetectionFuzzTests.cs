using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using FASoft.Waf.Engine.Detection;

namespace FASoft.Waf.DetectionTests;

/// <summary>
/// Random and mutated input for <see cref="InputNormalizer"/> and <see cref="AttackDetector"/>: they never throw, never
/// take long for one value, and normalizing is stable. Seeded, so a failure can be repeated; the seed is in the message.
/// </summary>
public partial class DetectionFuzzTests
{
    private const int Seed = 20261201;

    /// <summary>The longest one value may take. Generous for slow CI runners: a linear-time engine needs well under 1 ms.</summary>
    private static readonly TimeSpan MaxPerValue = FASoft.Waf.UnitTests.TestTiming.Limit(TimeSpan.FromMilliseconds(250));

    /// <summary>Characters that matter to decoders and signatures, plus letters, digits and some exotic ones.</summary>
    private static readonly string Alphabet =
        "%%%%&&;#<>'\"`\\/.:=()[]{}$|!*+-_ ~,?@\t\r\n\0abcdefxyzABCDEFXYZ0123456789uU" +
        string.Concat(new[] { 0xFF1C, 0xFF1E, 0xFF07, 0xFF0F, 0xFF05, 0xFF40, 0x00A0, 0x2028, 0x200B, 0xD83D, 0xDE00, 0xD800, 0x00E9, 0x65E5 }.Select(c => (char)c));

    private static readonly string[] Fragments =
    [
        "%25", "%2", "%u00", "%u003c", "%c0%af", "&#", "&#x", "&lt;", "&amp;", "/**/", "--", "' or ", "union select", "<script",
        "onerror=", "javascript:", "../", "..\\", "$(", "`", "${", "{{", "\\u00", "%00", "&#0000060;",
    ];

    private static readonly AttackDetector Detector = new(DetectionRun.Settings());

    /// <summary>
    /// The time <paramref name="action"/> takes: the fastest of a few runs. One run can be paused for seconds on a busy
    /// CI runner (other test processes, garbage collection); an input that is really slow is slow every time.
    /// </summary>
    internal static TimeSpan Fastest(Action action, int runs = 5)
    {
        var fastest = TimeSpan.MaxValue;
        for (var i = 0; i < runs; i++)
        {
            var started = Stopwatch.GetTimestamp();
            action();
            var elapsed = Stopwatch.GetElapsedTime(started);
            fastest = elapsed < fastest ? elapsed : fastest;
        }

        return fastest;
    }

    public static TheoryData<RequestLocation> Locations =>
        [RequestLocation.Path, RequestLocation.QueryString, RequestLocation.Header, RequestLocation.Cookie, RequestLocation.Body];

    [Fact]
    public void Random_values_never_throw_and_are_fast()
    {
        var random = new Random(Seed);
        var slowest = TimeSpan.Zero;
        var slowestValue = string.Empty;
        for (var i = 0; i < 3_000; i++)
        {
            var value = RandomValue(random, random.Next(0, 400));
            var started = Stopwatch.GetTimestamp();
            InputNormalizer.Normalize(value, plusIsSpace: i % 2 == 0);
            Detector.InspectValue(value, RequestLocation.QueryString, "q", plusIsSpace: true);
            var elapsed = Stopwatch.GetElapsedTime(started);
            if (elapsed > slowest)
            {
                (slowest, slowestValue) = (elapsed, value);
            }
        }

        // The slowest value timed again: a pause of the runner is not the engine's.
        slowest = Fastest(() =>
        {
            InputNormalizer.Normalize(slowestValue, plusIsSpace: true);
            Detector.InspectValue(slowestValue, RequestLocation.QueryString, "q", plusIsSpace: true);
        });
        Assert.True(slowest < MaxPerValue, $"Slowest value took {slowest.TotalMilliseconds:0} ms (seed {Seed}): {Escape(slowestValue)}");
    }

    [Fact]
    public void Mutated_corpus_payloads_never_throw_in_any_place()
    {
        var random = new Random(Seed);
        var corpus = Corpus.Load();
        var placements = Enum.GetValues<Placement>();
        var count = 0;
        foreach (var file in corpus.Attacks)
        {
            foreach (var payload in Corpus.ReadPayloads(file))
            {
                var mutated = Mutate(random, payload);
                var placement = placements[random.Next(placements.Length)];
                var placed = RequestFactory.Build(placement, mutated);
                if (placed is not null)
                {
                    var exception = Record.Exception(() => Detector.Inspect(placed.Request, placed.Body));
                    Assert.True(exception is null, $"{placement} (seed {Seed}): {Escape(mutated)}: {exception}");
                    count++;
                }
            }
        }

        Assert.True(count > 1_000, $"Only {count} mutated payloads were inspected.");
    }

    /// <summary>
    /// Random, cut and corrupted bodies, with every kind of declared type and content encoding: the body parsers
    /// (multipart, decompression, character sets, sniffing) never throw and stay fast.
    /// </summary>
    [Fact]
    public void Random_and_corrupted_bodies_never_throw()
    {
        var random = new Random(Seed);
        const string Boundary = "fuzz-boundary";
        string?[] types =
        [
            null, "application/octet-stream", "image/png", "application/json; charset=utf-16", "text/plain; charset=iso-8859-1",
            "application/x-www-form-urlencoded", $"multipart/form-data; boundary={Boundary}", $"multipart/form-data; boundary=\"{Boundary}\"",
            "multipart/form-data", "multipart/mixed; boundary=other",
        ];
        string?[] encodings = [null, "gzip", "deflate", "br", "gzip, br", "zstd", "identity"];
        var multipart = Encoding.UTF8.GetBytes(
            $"--{Boundary}\r\nContent-Disposition: form-data; name=\"a\"; filename=\"x.txt\"\r\nContent-Type: text/plain\r\n\r\n<script>\r\n" +
            $"--{Boundary}\r\nContent-Disposition: form-data; name=\"b\"\r\nContent-Type: multipart/mixed; boundary=in\r\n\r\n--in\r\n\r\nx\r\n--in--\r\n--{Boundary}--\r\n");
        var slowest = TimeSpan.Zero;
        RequestBody? slowestBody = null;

        for (var i = 0; i < 2_000; i++)
        {
            byte[] content = (i % 3) switch
            {
                0 => RandomBytes(random, random.Next(0, 2_000)),
                1 => multipart[..random.Next(0, multipart.Length + 1)], // cut anywhere
                _ => Corrupt(random, multipart),
            };

            var body = new RequestBody(types[random.Next(types.Length)], content, encodings[random.Next(encodings.Length)]);
            var started = Stopwatch.GetTimestamp();
            var exception = Record.Exception(() => Detector.Inspect(RequestFactory.Build(Placement.Path, "x")!.Request, body));
            var elapsed = Stopwatch.GetElapsedTime(started);
            if (elapsed > slowest)
            {
                (slowest, slowestBody) = (elapsed, body);
            }

            Assert.True(exception is null, $"{body.ContentType} / {body.ContentEncoding} (seed {Seed}, round {i}): {exception}");
        }

        // The slowest body timed again: a pause of the runner is not the parsers'.
        slowest = Fastest(() => Detector.Inspect(RequestFactory.Build(Placement.Path, "x")!.Request, slowestBody!));
        Assert.True(slowest < MaxPerValue, $"Slowest body took {slowest.TotalMilliseconds:0} ms (seed {Seed}): {slowestBody!.ContentType} / {slowestBody.ContentEncoding}.");
    }

    private static byte[] RandomBytes(Random random, int length)
    {
        var bytes = new byte[length];
        random.NextBytes(bytes);
        return bytes;
    }

    private static byte[] Corrupt(Random random, byte[] content)
    {
        var copy = (byte[])content.Clone();
        for (var n = random.Next(1, 10); n > 0; n--)
        {
            copy[random.Next(copy.Length)] = (byte)random.Next(256);
        }

        return copy;
    }

    [Theory]
    [MemberData(nameof(Locations))]
    public void Large_hostile_values_are_inspected_in_linear_time(RequestLocation location)
    {
        string[] values =
        [
            string.Concat(Enumerable.Repeat("%25", 20_000)),
            string.Concat(Enumerable.Repeat("&#x26;", 10_000)),
            new string('<', 64 * 1024),
            string.Concat(Enumerable.Repeat("' or '", 10_000)),
            string.Concat(Enumerable.Repeat("/**/", 16_000)),
            string.Concat(Enumerable.Repeat("../", 20_000)),
            string.Concat(Enumerable.Repeat("<a onx", 10_000)),
            string.Concat(Enumerable.Repeat("${", 30_000)),
        ];

        foreach (var value in values)
        {
            var started = Stopwatch.GetTimestamp();
            Detector.InspectValue(value, location, "v");
            var elapsed = Stopwatch.GetElapsedTime(started);

            Assert.True(elapsed < FASoft.Waf.UnitTests.TestTiming.Limit(TimeSpan.FromSeconds(2)), $"{value.Length} characters starting with {Escape(value[..12])} took {elapsed.TotalMilliseconds:0} ms in {location}.");
        }
    }

    /// <summary>
    /// Normalizing a normalized value changes nothing, for every corpus value and for random input. Values that need
    /// more decoding passes than <see cref="InputNormalizer.MaxDecodePasses"/> are the documented exception (a backend
    /// decodes once, so deeper layers stay inert text); they are left out by comparing a third pass with the second.
    /// </summary>
    [Fact]
    public void Normalizing_is_stable()
    {
        var corpus = Corpus.Load();
        var values = corpus.Attacks.Concat(corpus.Benign).SelectMany(Corpus.ReadPayloads).ToList();
        var random = new Random(Seed);
        values.AddRange(Enumerable.Range(0, 3_000).Select(_ => RandomValue(random, random.Next(0, 120))));

        var unstable = new List<string>();
        foreach (var value in values)
        {
            foreach (var plusIsSpace in new[] { false, true })
            {
                var once = InputNormalizer.Normalize(value, plusIsSpace);
                var twice = InputNormalizer.Normalize(once); // '+' as a space applies to raw query text only, not to decoded text
                if (once != twice && !NeedsMoreDecodingPasses(value, plusIsSpace))
                {
                    unstable.Add($"{Escape(value)} (plusIsSpace {plusIsSpace}): {Escape(once)} -> {Escape(twice)}");
                }
            }
        }

        Assert.True(unstable.Count == 0, $"{unstable.Count} values change when normalized again (seed {Seed}):{Environment.NewLine}" +
            string.Join(Environment.NewLine, unstable.Take(20)));
    }

    /// <summary>True when the value still contains a percent or HTML escape after the decoding passes ran out.</summary>
    private static bool NeedsMoreDecodingPasses(string value, bool plusIsSpace) =>
        RemainingEscape().IsMatch(InputNormalizer.Normalize(value, plusIsSpace));

    [GeneratedRegex(@"%([0-9a-f]{2}|u[0-9a-f]{4})|&(#[0-9]+|#x[0-9a-f]+|[a-z][a-z0-9]*);?", RegexOptions.CultureInvariant)]
    private static partial Regex RemainingEscape();

    private static string RandomValue(Random random, int length)
    {
        var text = new StringBuilder(length + 16);
        while (text.Length < length)
        {
            if (random.Next(4) == 0)
            {
                text.Append(Fragments[random.Next(Fragments.Length)]);
            }
            else
            {
                var c = Alphabet[random.Next(Alphabet.Length)];
                text.Append(c);
                if (char.IsHighSurrogate(c) && random.Next(2) == 0)
                {
                    text.Append('\ude00'); // sometimes a valid pair, sometimes a lone surrogate
                }
            }
        }

        return text.ToString();
    }

    /// <summary>One to three of the changes attackers use to slip past filters.</summary>
    private static string Mutate(Random random, string payload)
    {
        var value = payload;
        for (var round = random.Next(1, 4); round > 0; round--)
        {
            value = random.Next(8) switch
            {
                0 => Uri.EscapeDataString(value),
                1 => string.Concat(value.Select(c => c is >= 'a' and <= 'z' && random.Next(2) == 0 ? char.ToUpperInvariant(c) : c)),
                2 => string.Concat(value.Select(c => random.Next(6) == 0 ? string.Create(CultureInfo.InvariantCulture, $"&#{(int)c};") : c.ToString())),
                3 => value.Replace(" ", "/**/", StringComparison.Ordinal),
                4 => string.Concat(value.Select(c => c is >= '!' and <= '~' && random.Next(5) == 0 ? (char)(c + 0xFEE0) : c)),
                5 => value.Insert(random.Next(value.Length + 1), Fragments[random.Next(Fragments.Length)]),
                6 => value.Length > 1 ? value.Remove(random.Next(value.Length), 1) : value,
                _ => value + "%00",
            };
        }

        return value;
    }

    private static string Escape(string value)
    {
        var shown = value.Length > 120 ? value[..120] + "…" : value;
        return string.Concat(shown.Select(c => char.IsControl(c) || char.IsSurrogate(c)
            ? string.Create(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}")
            : c.ToString()));
    }
}
