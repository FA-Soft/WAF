using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using FASoft.Waf.Core.Configuration;
using FASoft.Waf.Engine.Detection;
using FASoft.Waf.UnitTests.Engine;

namespace FASoft.Waf.UnitTests.Detection;

/// <summary>
/// Request bodies: multipart forms and uploads, bodies whose Content-Type does not match their content, character sets
/// and compressed bodies (step 62).
/// </summary>
public class BodyInspectionTests
{
    private const string Boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW";
    private const string SqlInjection = "1' OR '1'='1";

    private static readonly AttackDetector Detector = new(new AttackDetectionSettings { InspectBody = true });

    private static AttackFinding? Inspect(string? contentType, byte[] content, string? contentEncoding = null) =>
        Detector.Inspect(new FakeRequest { Method = "POST" }, new RequestBody(contentType, content, contentEncoding));

    private static AttackFinding? Inspect(string? contentType, string content) => Inspect(contentType, Encoding.UTF8.GetBytes(content));

    private static string Field(string name, string value, string lineBreak = "\r\n") =>
        $"--{Boundary}{lineBreak}Content-Disposition: form-data; name=\"{name}\"{lineBreak}{lineBreak}{value}{lineBreak}";

    private static string FilePart(string name, string fileName, string contentType, string content) =>
        $"--{Boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{fileName}\"\r\nContent-Type: {contentType}\r\n\r\n{content}\r\n";

    private static string MultipartType => $"multipart/form-data; boundary={Boundary}";

    private static string Multipart(params string[] parts) => string.Concat(parts) + $"--{Boundary}--\r\n";

    /// <summary>A PNG signature followed by deterministic noise, with an attack-like string inside the image data.</summary>
    private static byte[] Png(int size)
    {
        var bytes = new byte[size];
        new Random(42).NextBytes(bytes);
        byte[] signature = [0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A];
        signature.CopyTo(bytes, 0);
        Encoding.ASCII.GetBytes("<script>alert(1)</script>").CopyTo(bytes, 100);
        return bytes;
    }

    private static byte[] Gzip(string text)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest))
        {
            gzip.Write(Encoding.UTF8.GetBytes(text));
        }

        return output.ToArray();
    }

    // ---- multipart/form-data ----

    [Fact]
    public void Multipart_form_fields_are_inspected_with_their_name()
    {
        var finding = Inspect(MultipartType, Multipart(Field("name", "Anna"), Field("comment", SqlInjection)));

        Assert.Equal((AttackCategory.SqlInjection, RequestLocation.Body, "comment"), (finding?.Category, finding?.Location, finding?.Name));
    }

    [Fact]
    public void Multipart_field_names_are_inspected()
    {
        var finding = Inspect(MultipartType, Multipart(Field("<script>alert(1)</script>", "x")));

        Assert.Equal(AttackCategory.CrossSiteScripting, finding?.Category);
    }

    [Fact]
    public void Clean_multipart_form_passes()
    {
        Assert.Null(Inspect(MultipartType, Multipart(Field("name", "O'Brien"), Field("comment", "Select a size, please; thanks!"),
            FilePart("photo", "Holiday photo (1).jpg", "image/jpeg", "not really a jpeg"))));
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void Multipart_with_either_line_break_is_parsed(string lineBreak)
    {
        var body = Field("a", "1", lineBreak) + Field("comment", SqlInjection, lineBreak) + $"--{Boundary}--{lineBreak}";

        Assert.Equal("comment", Inspect(MultipartType, body)?.Name);
    }

    [Fact]
    public void A_truncated_multipart_body_is_inspected_up_to_where_it_ends()
    {
        var body = Field("a", "1") + $"--{Boundary}\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n{SqlInjection} and more";

        Assert.Equal("comment", Inspect(MultipartType, body)?.Name);
    }

    [Theory]
    [InlineData("multipart/form-data")]                       // no boundary
    [InlineData("multipart/form-data; boundary=somethingElse")] // boundary not in the body
    public void Malformed_multipart_is_inspected_as_text(string contentType)
    {
        var finding = Inspect(contentType, Multipart(Field("comment", SqlInjection)));

        Assert.Equal((AttackCategory.SqlInjection, (string?)null), (finding?.Category, finding?.Name));
    }

    [Fact]
    public void A_quoted_boundary_and_nested_multipart_mixed_are_read()
    {
        const string Inner = "inner-boundary";
        var nested = $"--{Inner}\r\nContent-Disposition: file; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n{SqlInjection}\r\n--{Inner}--\r\n";
        var body = $"--{Boundary}\r\nContent-Disposition: form-data; name=\"files\"\r\nContent-Type: multipart/mixed; boundary=\"{Inner}\"\r\n\r\n{nested}\r\n--{Boundary}--\r\n";

        Assert.Equal(AttackCategory.SqlInjection, Inspect($"multipart/form-data; boundary=\"{Boundary}\"", body)?.Category);
    }

    // ---- uploads ----

    [Theory]
    [InlineData("../../shell.php", "traversal-dot-dot")]
    [InlineData("shell.php", "upload-script-filename")]
    [InlineData("image.php.jpg", "upload-script-filename")]
    [InlineData("SHELL.PHTML", "upload-script-filename")]
    [InlineData("shell.asp;.jpg", "upload-script-filename")]
    [InlineData("shell.aspx", "upload-script-filename")]
    [InlineData("index.jsp", "upload-script-filename")]
    [InlineData(".htaccess", "traversal-sensitive-file")]
    [InlineData("web.config", "traversal-sensitive-file")]
    public void Dangerous_upload_file_names_are_blocked(string fileName, string signature)
    {
        var finding = Inspect(MultipartType, Multipart(FilePart("upload", fileName, "application/octet-stream", "hello")));

        Assert.Equal((signature, "upload"), (finding?.SignatureId, finding?.Name));
    }

    [Theory]
    [InlineData("photo.jpg")]
    [InlineData("report.final.pdf")]
    [InlineData("setup-1.2.3.exe")]   // executables for a computer: file sharing takes them, web servers do not run them
    [InlineData("install.sh")]
    [InlineData("phpinfo-notes.txt")]
    [InlineData("my.config")]
    public void Ordinary_upload_file_names_pass(string fileName) =>
        Assert.Null(Inspect(MultipartType, Multipart(FilePart("upload", fileName, "application/octet-stream", "hello"))));

    [Fact]
    public void The_file_name_from_filename_star_is_used()
    {
        var part = $"--{Boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"photo.jpg\"; filename*=UTF-8''shell.php\r\n\r\nx\r\n";

        Assert.Equal("upload-script-filename", Inspect(MultipartType, Multipart(part))?.SignatureId);
    }

    [Fact]
    public void Text_files_are_inspected_and_binary_files_are_not()
    {
        Assert.NotNull(Inspect(MultipartType, Multipart(FilePart("upload", "notes.txt", "text/plain", "; cat /etc/passwd"))));
        Assert.NotNull(Inspect(MultipartType, Multipart(FilePart("upload", "data.bin", "application/octet-stream", "{\"q\":\"<script>alert(1)</script>\"}"))));

        var png = Png(4096);
        var body = Encoding.Latin1.GetBytes(Multipart(FilePart("upload", "photo.png", "image/png", Encoding.Latin1.GetString(png))));
        Assert.Null(Inspect(MultipartType, body));
    }

    [Fact]
    public void A_large_binary_upload_is_skipped_quickly()
    {
        var detector = new AttackDetector(new AttackDetectionSettings { InspectBody = true, MaxBodyBytes = 1024 * 1024 });
        var noise = new byte[1024 * 1024];
        new Random(7).NextBytes(noise);
        Encoding.ASCII.GetBytes("<script>alert(document.cookie)</script>").CopyTo(noise, noise.Length / 2); // an attack inside
        RequestBody Upload(string type) => new(MultipartType, (byte[])[
            .. Encoding.ASCII.GetBytes($"--{Boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"video.bin\"\r\nContent-Type: {type}\r\n\r\n"),
            .. noise]);
        var binary = Upload("application/octet-stream");
        var text = Upload("text/plain");

        // Skipped: the attack inside the binary upload is not looked at; the same bytes declared as text are scanned.
        Assert.Null(detector.Inspect(new FakeRequest { Method = "POST" }, binary));
        Assert.NotNull(detector.Inspect(new FakeRequest { Method = "POST" }, text));

        // Quickly: compared with scanning the same bytes, not with a fixed time, which a busy CI runner can make any
        // test miss (both slow down alike). Locally skipping takes about a quarter of scanning; the fastest of a few runs.
        TimeSpan Fastest(RequestBody body)
        {
            var fastest = TimeSpan.MaxValue;
            for (var i = 0; i < 5; i++)
            {
                var started = Stopwatch.GetTimestamp();
                detector.Inspect(new FakeRequest { Method = "POST" }, body);
                var elapsed = Stopwatch.GetElapsedTime(started);
                fastest = elapsed < fastest ? elapsed : fastest;
            }

            return fastest;
        }

        var skipped = Fastest(binary);
        var scanned = Fastest(text);
        Assert.True(skipped < scanned * 0.6, $"Skipping a 1 MB upload took {skipped.TotalMilliseconds:0} ms, scanning it {scanned.TotalMilliseconds:0} ms.");
    }

    // ---- Content-Type does not match the content ----

    [Theory]
    [InlineData("image/png")]
    [InlineData("application/octet-stream")]
    [InlineData(null)]
    public void Json_with_a_wrong_or_missing_type_is_inspected_as_json(string? contentType)
    {
        var finding = Inspect(contentType, $$"""{"name":"Anna","comment":"{{SqlInjection.Replace("'", "\\u0027", StringComparison.Ordinal)}}"}""");

        Assert.Equal((AttackCategory.SqlInjection, "comment"), (finding?.Category, finding?.Name));
    }

    [Fact]
    public void A_form_with_a_wrong_type_is_inspected_as_a_form()
    {
        var finding = Inspect("application/octet-stream", "user=admin&pass=x%27+or+%271%27%3D%271");

        Assert.Equal((AttackCategory.SqlInjection, "pass"), (finding?.Category, finding?.Name));
    }

    [Fact]
    public void Real_binary_files_are_not_inspected_whatever_their_type()
    {
        Assert.Null(Inspect("image/png", Png(64 * 1024)));
        Assert.Null(Inspect("application/octet-stream", Png(64 * 1024)));

        var noise = new byte[32 * 1024];
        new Random(3).NextBytes(noise);
        Assert.Null(Inspect("application/octet-stream", noise));
    }

    [Theory]
    [InlineData("%PDF-1.7\n")]
    [InlineData("PK\u0003\u0004")]
    [InlineData("GIF89a")]
    public void Known_file_formats_are_recognized_by_their_first_bytes(string start) =>
        Assert.True(BodyContent.IsKnownBinary(Encoding.Latin1.GetBytes(start + "<script>alert(1)</script>")));

    // ---- character sets ----

    [Theory]
    [InlineData("application/json; charset=utf-16", false)]
    [InlineData("text/plain", true)] // no charset, but a byte-order mark
    [InlineData("application/x-www-form-urlencoded; charset=utf-16le", false)]
    public void Utf16_bodies_are_decoded_before_matching(string contentType, bool byteOrderMark)
    {
        var text = contentType.Contains("form", StringComparison.Ordinal) ? "q=%3Cscript%3E" : """{"q":"<script>alert(1)</script>"}""";
        var bytes = byteOrderMark ? [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(text)] : Encoding.Unicode.GetBytes(text);

        Assert.Equal(AttackCategory.CrossSiteScripting, Inspect(contentType, bytes)?.Category);
    }

    [Fact]
    public void Latin1_bodies_are_decoded() =>
        Assert.NotNull(Inspect("text/plain; charset=iso-8859-1", Encoding.Latin1.GetBytes("café <script>alert(1)</script>")));

    // ---- compressed bodies ----

    [Fact]
    public void Gzip_deflate_and_brotli_bodies_are_decompressed()
    {
        const string Form = "comment=x%27+or+%271%27%3D%271";
        var raw = Encoding.UTF8.GetBytes(Form);

        Assert.Equal("comment", Inspect("application/x-www-form-urlencoded", Gzip(Form), "gzip")?.Name);
        Assert.Equal("comment", Inspect("application/x-www-form-urlencoded", Compress(raw, s => new ZLibStream(s, CompressionLevel.Fastest)), "deflate")?.Name);
        Assert.Equal("comment", Inspect("application/x-www-form-urlencoded", Compress(raw, s => new DeflateStream(s, CompressionLevel.Fastest)), "deflate")?.Name);
        Assert.Equal("comment", Inspect("application/x-www-form-urlencoded", Compress(raw, s => new BrotliStream(s, CompressionLevel.Fastest)), "br")?.Name);
        Assert.Equal("comment", Inspect("application/x-www-form-urlencoded", Compress(Gzip(Form), s => new BrotliStream(s, CompressionLevel.Fastest)), "gzip, br")?.Name);
    }

    [Theory]
    [InlineData("gzip")]   // claimed, but not compressed
    [InlineData("zstd")]   // not supported: the bytes are read as they are
    public void A_body_that_is_not_in_its_declared_encoding_is_inspected_as_it_is(string encoding) =>
        Assert.NotNull(Inspect("application/x-www-form-urlencoded", Encoding.UTF8.GetBytes("q=%3Cscript%3E"), encoding));

    [Fact]
    public void A_compression_bomb_is_decompressed_only_up_to_the_limit()
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Optimal))
        {
            var zeros = new byte[1024 * 1024];
            for (var i = 0; i < 64; i++)
            {
                gzip.Write(zeros); // 64 MB of zeros, about 64 KB compressed
            }
        }

        var started = Stopwatch.GetTimestamp();
        var decoded = BodyContent.Decompress(output.ToArray(), "gzip", AttackDetectionSettings.DefaultMaxBodyBytes);

        Assert.Equal(AttackDetectionSettings.DefaultMaxBodyBytes, decoded.Length);
        Assert.True(Stopwatch.GetElapsedTime(started) < TestTiming.Limit(TimeSpan.FromSeconds(1)));
    }

    private static byte[] Compress(byte[] content, Func<Stream, Stream> compressor)
    {
        using var output = new MemoryStream();
        using (var stream = compressor(output))
        {
            stream.Write(content);
        }

        return output.ToArray();
    }

    // ---- the parsers ----

    [Fact]
    public void Parameters_are_unquoted_and_a_semicolon_inside_quotes_does_not_split()
    {
        const string Header = "form-data; name=\"a;b\"; filename=\"x \\\"y\\\".txt\"; size=10";

        Assert.Equal("a;b", BodyContent.Parameter(Header, "name"));
        Assert.Equal("x \"y\".txt", BodyContent.Parameter(Header, "filename"));
        Assert.Equal("10", BodyContent.Parameter(Header, "SIZE"));
        Assert.Null(BodyContent.Parameter(Header, "missing"));
        Assert.Equal("multipart/form-data", BodyContent.MediaType(" Multipart/Form-Data ; boundary=x"));
    }

    [Fact]
    public void Too_many_parts_make_the_body_malformed()
    {
        var body = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat(Field("a", "1"), MultipartBody.MaxParts + 1)) + $"--{Boundary}--\r\n");

        Assert.Null(MultipartBody.Parse(body, Boundary));
        Assert.Equal(MultipartBody.MaxParts, MultipartBody.Parse(body.AsMemory(..(body.Length - (Field("a", "1").Length + Boundary.Length + 6))), Boundary)?.Count);
    }

    [Fact]
    public void A_part_without_headers_keeps_its_content()
    {
        var parts = MultipartBody.Parse(Encoding.ASCII.GetBytes($"--{Boundary}\r\njust text\r\n--{Boundary}--"), Boundary)!;

        var part = Assert.Single(parts);
        Assert.False(part.HasHeaders);
        Assert.Equal("just text", Encoding.ASCII.GetString(part.Content.Span));
    }

    [Theory]
    [InlineData("""{"a": [1, 2, {"b": "c"}]}""", "Json")]
    [InlineData("a=1&b=two&c=", "Form")]
    [InlineData("q=<script>", "Form")]
    [InlineData("{not json", "Text")]
    [InlineData("hello world", "Text")]
    [InlineData("a b=c", "Text")]
    public void Text_is_sniffed_as_json_form_or_text(string text, string expected) =>
        Assert.Equal(expected, BodyContent.Sniff(text).ToString());
}
