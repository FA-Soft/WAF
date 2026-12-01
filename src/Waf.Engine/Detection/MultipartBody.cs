using System.Text;

namespace FASoft.Waf.Engine.Detection;

/// <summary>One part of a multipart body.</summary>
/// <param name="Name">The form field name (Content-Disposition <c>name</c>), if any.</param>
/// <param name="FileName">The file name (<c>filename</c> or <c>filename*</c>), if the part is a file.</param>
/// <param name="ContentType">The part's Content-Type, if any.</param>
/// <param name="Content">The part's content.</param>
/// <param name="HasHeaders">False when the part had no header block (malformed): <paramref name="Content"/> is the whole part.</param>
internal sealed record MultipartPart(string? Name, string? FileName, string? ContentType, ReadOnlyMemory<byte> Content, bool HasHeaders);

/// <summary>
/// A lenient, bounded parser for <c>multipart/form-data</c> and <c>multipart/mixed</c> bodies (RFC 7578, RFC 2046). It
/// accepts what lenient backends accept (LF-only line breaks, a missing closing delimiter, a truncated last part), so
/// nothing a backend would read as a field escapes inspection.
/// </summary>
internal static class MultipartBody
{
    /// <summary>More parts than this make the body malformed (it is then inspected as text).</summary>
    public const int MaxParts = 1000;

    /// <summary>
    /// The parts of <paramref name="body"/>, or null when it is not a well-formed multipart body for
    /// <paramref name="boundary"/>: the boundary is empty or longer than 200 characters, it never occurs, or there are
    /// more than <see cref="MaxParts"/> parts.
    /// </summary>
    public static IReadOnlyList<MultipartPart>? Parse(ReadOnlyMemory<byte> body, string? boundary)
    {
        if (string.IsNullOrEmpty(boundary) || boundary.Length > 200)
        {
            return null;
        }

        var delimiter = Encoding.ASCII.GetBytes("--" + boundary);
        var span = body.Span;
        var start = span.IndexOf(delimiter);
        if (start < 0)
        {
            return null;
        }

        var parts = new List<MultipartPart>();
        var position = start + delimiter.Length;
        while (position < span.Length)
        {
            if (span[position..].StartsWith("--"u8))
            {
                break; // closing delimiter
            }

            // The rest of the delimiter line (transport padding) up to the line break.
            var lineEnd = span[position..].IndexOf((byte)'\n');
            if (lineEnd < 0)
            {
                break;
            }

            var partStart = position + lineEnd + 1;
            var next = NextDelimiter(span, partStart, delimiter);
            var partEnd = next < 0 ? span.Length : next;
            if (parts.Count == MaxParts)
            {
                return null;
            }

            parts.Add(ParsePart(body[partStart..partEnd]));
            if (next < 0)
            {
                break; // truncated body or no closing delimiter: the last part runs to the end
            }

            position = span[next..].IndexOf(delimiter) + next + delimiter.Length;
        }

        return parts;
    }

    /// <summary>The start of the line break before the next delimiter at or after <paramref name="from"/>; -1 when none.</summary>
    private static int NextDelimiter(ReadOnlySpan<byte> span, int from, byte[] delimiter)
    {
        var search = from;
        while (search < span.Length)
        {
            var found = span[search..].IndexOf(delimiter);
            if (found < 0)
            {
                return -1;
            }

            var at = search + found;
            if (at > 0 && span[at - 1] == '\n')
            {
                return at >= 2 && span[at - 2] == '\r' ? at - 2 : at - 1;
            }

            if (at == from)
            {
                return at; // an empty part directly followed by the delimiter
            }

            search = at + 1;
        }

        return -1;
    }

    private static MultipartPart ParsePart(ReadOnlyMemory<byte> part)
    {
        var span = part.Span;
        var crlf = span.IndexOf("\r\n\r\n"u8);
        var lf = span.IndexOf("\n\n"u8);
        var (headerEnd, separator) = crlf >= 0 && (lf < 0 || crlf < lf) ? (crlf, 4) : (lf, 2);
        if (headerEnd < 0)
        {
            return new MultipartPart(null, null, null, part, HasHeaders: false);
        }

        string? name = null, fileName = null, contentType = null;
        foreach (var line in Encoding.UTF8.GetString(span[..headerEnd]).Split('\n'))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0)
            {
                continue;
            }

            var header = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();
            if (string.Equals(header, "Content-Disposition", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var (key, parameter) in BodyContent.Parameters(value))
                {
                    if (string.Equals(key, "name", StringComparison.OrdinalIgnoreCase))
                    {
                        name = parameter;
                    }
                    else if (string.Equals(key, "filename", StringComparison.OrdinalIgnoreCase))
                    {
                        fileName ??= parameter;
                    }
                    else if (string.Equals(key, "filename*", StringComparison.OrdinalIgnoreCase))
                    {
                        fileName = ExtendedValue(parameter); // RFC 5987: wins over filename
                    }
                }
            }
            else if (string.Equals(header, "Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                contentType = value;
            }
        }

        return new MultipartPart(name, fileName, contentType, part[(headerEnd + separator)..], HasHeaders: true);
    }

    /// <summary>An RFC 5987 value such as <c>UTF-8''na%C3%AFve.txt</c>, decoded; the raw value when it is not in that form.</summary>
    private static string ExtendedValue(string value)
    {
        var quote = value.IndexOf("''", StringComparison.Ordinal);
        if (quote < 0)
        {
            return value;
        }

        try
        {
            return Uri.UnescapeDataString(value[(quote + 2)..]);
        }
        catch (UriFormatException)
        {
            return value;
        }
    }
}
