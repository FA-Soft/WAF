using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace FASoft.Waf.Engine.Detection;

/// <summary>What a request body sniffs as when its declared type does not say how to read it.</summary>
internal enum SniffedKind
{
    /// <summary>Binary data (a known file format, or not text): not inspected.</summary>
    Binary,

    /// <summary>A JSON document.</summary>
    Json,

    /// <summary><c>name=value&amp;name=value</c>, as a form.</summary>
    Form,

    /// <summary>Other text, inspected as a whole.</summary>
    Text,
}

/// <summary>
/// Reads a request body the way a backend might, whatever its headers claim: undoes the content encoding (gzip,
/// deflate, Brotli), decodes the character set, recognizes binary formats by their first bytes and sniffs text as
/// JSON, form or plain text. Used for bodies whose type is unknown or does not match the content, and for the parts of
/// a multipart body.
/// </summary>
internal static partial class BodyContent
{
    /// <summary>The media type in lower case, without parameters: <c>application/json</c>; empty when there is none.</summary>
    public static string MediaType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType))
        {
            return string.Empty;
        }

        var semicolon = contentType.IndexOf(';', StringComparison.Ordinal);
        return (semicolon < 0 ? contentType : contentType[..semicolon]).Trim().ToLowerInvariant();
    }

    /// <summary>A parameter of a header value (<c>boundary</c>, <c>charset</c>, <c>name</c>, …), unquoted; null when absent.</summary>
    public static string? Parameter(string? headerValue, string name)
    {
        foreach (var (key, value) in Parameters(headerValue))
        {
            if (string.Equals(key, name, StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }
        }

        return null;
    }

    /// <summary>
    /// The <c>name=value</c> parameters after the first <c>;</c> of a header value. Values may be quoted, with
    /// backslash escapes; a <c>;</c> inside quotes does not end a parameter.
    /// </summary>
    public static IEnumerable<(string Name, string Value)> Parameters(string? headerValue)
    {
        if (string.IsNullOrEmpty(headerValue))
        {
            yield break;
        }

        var i = headerValue.IndexOf(';', StringComparison.Ordinal);
        while (i >= 0 && i < headerValue.Length)
        {
            i++; // past the ';'
            var equals = headerValue.IndexOf('=', i);
            var nextSemicolon = headerValue.IndexOf(';', i);
            if (equals < 0 || (nextSemicolon >= 0 && nextSemicolon < equals))
            {
                i = nextSemicolon;
                continue;
            }

            var name = headerValue[i..equals].Trim();
            var value = new StringBuilder();
            var j = equals + 1;
            while (j < headerValue.Length && headerValue[j] == ' ')
            {
                j++;
            }

            if (j < headerValue.Length && headerValue[j] == '"')
            {
                for (j++; j < headerValue.Length && headerValue[j] != '"'; j++)
                {
                    if (headerValue[j] == '\\' && j + 1 < headerValue.Length)
                    {
                        j++;
                    }

                    value.Append(headerValue[j]);
                }

                i = headerValue.IndexOf(';', Math.Min(j, headerValue.Length));
            }
            else
            {
                var end = headerValue.IndexOf(';', j);
                value.Append(headerValue[j..(end < 0 ? headerValue.Length : end)].Trim());
                i = end;
            }

            if (name.Length > 0)
            {
                yield return (name, value.ToString());
            }
        }
    }

    /// <summary>
    /// Undoes the content encodings of <paramref name="contentEncoding"/> (<c>gzip</c>, <c>x-gzip</c>, <c>deflate</c>,
    /// <c>br</c>, last applied first), producing at most <paramref name="maxBytes"/> bytes, so a compression bomb costs
    /// no more than an ordinary body of that size. A truncated stream gives what could be decoded. An unknown encoding,
    /// or data that is not in the declared encoding, leaves the bytes as they are (they are then sniffed like any body).
    /// </summary>
    public static ReadOnlyMemory<byte> Decompress(ReadOnlyMemory<byte> content, string? contentEncoding, int maxBytes)
    {
        if (string.IsNullOrWhiteSpace(contentEncoding) || content.IsEmpty)
        {
            return content;
        }

        var codings = contentEncoding.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (var i = codings.Length - 1; i >= 0; i--)
        {
            var coding = codings[i].ToLowerInvariant();
            if (coding == "identity")
            {
                continue;
            }

            var decoded = coding switch
            {
                "gzip" or "x-gzip" => Read(new GZipStream(AsStream(content), CompressionMode.Decompress), maxBytes),
                // HTTP "deflate" is the zlib format; some clients send raw deflate data instead.
                "deflate" => content.Length > 1 && (content.Span[0] & 0x0F) == 8 && ((content.Span[0] << 8) | content.Span[1]) % 31 == 0
                    ? Read(new ZLibStream(AsStream(content), CompressionMode.Decompress), maxBytes)
                    : Read(new DeflateStream(AsStream(content), CompressionMode.Decompress), maxBytes),
                "br" => Read(new BrotliStream(AsStream(content), CompressionMode.Decompress), maxBytes),
                _ => null,
            };

            if (decoded is null || decoded.Length == 0)
            {
                return content; // unknown encoding, or not actually encoded: inspect the bytes as they are
            }

            content = decoded;
        }

        return content;
    }

    private static MemoryStream AsStream(ReadOnlyMemory<byte> content) => new(content.ToArray(), writable: false);

    private static byte[]? Read(Stream decoder, int maxBytes)
    {
        using (decoder)
        {
            var buffer = new byte[maxBytes];
            var total = 0;
            try
            {
                while (total < maxBytes)
                {
                    var read = decoder.Read(buffer, total, maxBytes - total);
                    if (read == 0)
                    {
                        break;
                    }

                    total += read;
                }
            }
            catch (InvalidDataException)
            {
                // Truncated (the body is read only up to the inspection limit) or not in this encoding: keep what was decoded.
            }
            catch (IOException)
            {
                // As above.
            }
            catch (InvalidOperationException)
            {
                // BrotliStream reports invalid data this way ("Decoder ran into invalid data"): as above.
            }

            return total == 0 ? null : buffer[..total];
        }
    }

    /// <summary>True when the bytes start like a common binary file format (image, archive, PDF, video, font).</summary>
    public static bool IsKnownBinary(ReadOnlySpan<byte> content) =>
        content.StartsWith((ReadOnlySpan<byte>)[0x89, (byte)'P', (byte)'N', (byte)'G'])                                  // PNG
        || content.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF])                                                    // JPEG
        || content.StartsWith("GIF87a"u8) || content.StartsWith("GIF89a"u8)                          // GIF
        || (content.StartsWith("RIFF"u8) && content.Length >= 12 && content[8..12].SequenceEqual("WEBP"u8)) // WebP
        || content.StartsWith("%PDF-"u8)                                                             // PDF
        || content.StartsWith((ReadOnlySpan<byte>)[(byte)'P', (byte)'K', 0x03, 0x04])                                    // ZIP, Office, JAR
        || content.StartsWith((ReadOnlySpan<byte>)[0x1F, 0x8B])                                                          // gzip file
        || content.StartsWith((ReadOnlySpan<byte>)[(byte)'7', (byte)'z', 0xBC, 0xAF, 0x27, 0x1C])                        // 7-Zip
        || content.StartsWith("Rar!"u8)                                                              // RAR
        || (content.Length >= 8 && content[4..8].SequenceEqual("ftyp"u8))                            // MP4, MOV, HEIC
        || content.StartsWith("OggS"u8)                                                              // Ogg
        || content.StartsWith("wOFF"u8) || content.StartsWith("wOF2"u8);                             // web fonts

    /// <summary>
    /// The bytes as text in <paramref name="charset"/> (or as a byte-order mark says; UTF-8 by default). Undecodable bytes
    /// become U+FFFD.
    /// </summary>
    /// <summary>True for an XML document that declares itself UTF-7 (<c>&lt;?xml … encoding="UTF-7"?&gt;</c>), as XXE payloads do to hide their markup.</summary>
    public static bool IsUtf7Xml(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var start = text.AsSpan().TrimStart();
        if (!start.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var end = start.IndexOf("?>", StringComparison.Ordinal);
        var declaration = end < 0 ? start : start[..end];
        return declaration.Contains("utf-7", StringComparison.OrdinalIgnoreCase) || declaration.Contains("utf7", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// UTF-7 (RFC 2152): every <c>+…-</c> run is modified Base64 of UTF-16 big-endian, <c>+-</c> is a plus; the rest is
    /// itself. Done here because .NET's UTF-7 encoding is obsolete and off by default.
    /// </summary>
    public static string DecodeUtf7(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var result = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] != '+')
            {
                result.Append(text[i]);
                continue;
            }

            var end = i + 1;
            while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] is '+' or '/'))
            {
                end++;
            }

            var run = text[(i + 1)..end];
            if (run.Length == 0)
            {
                result.Append('+'); // "+-" is a plus
            }
            else
            {
                var bits = 0;
                var bitCount = 0;
                var bytes = new List<byte>();
                foreach (var c in run)
                {
                    var value = c switch
                    {
                        >= 'A' and <= 'Z' => c - 'A',
                        >= 'a' and <= 'z' => c - 'a' + 26,
                        >= '0' and <= '9' => c - '0' + 52,
                        '+' => 62,
                        _ => 63,
                    };
                    bits = (bits << 6) | value;
                    bitCount += 6;
                    if (bitCount >= 8)
                    {
                        bitCount -= 8;
                        bytes.Add((byte)((bits >> bitCount) & 0xFF));
                    }
                }

                result.Append(Encoding.BigEndianUnicode.GetString([.. bytes.Take(bytes.Count / 2 * 2)]));
            }

            i = end < text.Length && text[end] == '-' ? end : end - 1;
        }

        return result.ToString();
    }

    public static string Decode(ReadOnlySpan<byte> content, string? charset)
    {
        var (encoding, skip) = EncodingOf(content, charset);
        return encoding.GetString(content[skip..]);
    }

    /// <summary>
    /// The bytes as text when they are text: not a known binary format, and at most 5% control characters (other than
    /// tab and line breaks) or undecodable bytes. Null for binary data.
    /// </summary>
    public static string? DecodeIfText(ReadOnlySpan<byte> content, string? charset)
    {
        if (IsKnownBinary(content))
        {
            return null;
        }

        var text = Decode(content, charset);
        var odd = 0;
        foreach (var c in text)
        {
            if ((char.IsControl(c) && c is not '\t' and not '\r' and not '\n') || c == (char)0xFFFD)
            {
                odd++;
            }
        }

        return odd * 20 > text.Length ? null : text;
    }

    /// <summary>How text without a usable type is read: JSON when it parses as JSON, form when it looks like one, else text.</summary>
    public static SniffedKind Sniff(string text)
    {
        var trimmed = text.AsSpan().Trim();
        if (trimmed.Length > 0 && (trimmed[0] == '{' || trimmed[0] == '['))
        {
            try
            {
                using var document = JsonDocument.Parse(text, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, MaxDepth = 64 });
                return SniffedKind.Json;
            }
            catch (JsonException)
            {
                // Not JSON (or truncated): inspected as text.
            }
        }

        return FormPattern().IsMatch(text) ? SniffedKind.Form : SniffedKind.Text;
    }

    /// <summary>The encoding to read the bytes with, and the length of a byte-order mark to skip.</summary>
    private static (Encoding Encoding, int Skip) EncodingOf(ReadOnlySpan<byte> content, string? charset)
    {
        if (content.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
        {
            return (Utf8, 3);
        }

        if (content.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]))
        {
            return (Encoding.Unicode, 2);
        }

        if (content.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
        {
            return (Encoding.BigEndianUnicode, 2);
        }

        return (charset?.Trim().Trim('"').ToLowerInvariant()) switch
        {
            "utf-16" or "utf-16le" or "unicode" => (Encoding.Unicode, 0),
            "utf-16be" => (Encoding.BigEndianUnicode, 0),
            "utf-32" or "utf-32le" => (Encoding.UTF32, 0),
            "iso-8859-1" or "latin1" or "windows-1252" or "cp1252" => (Encoding.Latin1, 0), // 1252 differs only in 0x80-0x9F
            "us-ascii" or "ascii" => (Encoding.ASCII, 0),
            _ => (Utf8, 0),
        };
    }

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    /// <summary><c>name=value</c> pairs joined by <c>&amp;</c>: names without spaces, at least one pair.</summary>
    [GeneratedRegex(@"\A[^=&\s]{1,256}=[^&]*(&[^=&\s]{1,256}(=[^&]*)?)*&?\s*\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex FormPattern();
}
