using System.Buffers;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace FASoft.Waf.Engine.Detection;

/// <summary>
/// Turns a raw request value into a canonical form for attack matching, undoing the encodings attackers
/// use to slip payloads past filters.
/// </summary>
/// <remarks>
/// Steps, in order:
/// <list type="number">
/// <item>Percent-decoding, repeated up to <see cref="MaxDecodePasses"/> times (catches double encoding
/// such as <c>%253C</c>), including IIS-style <c>%uXXXX</c>; optionally <c>+</c> as space (query strings).</item>
/// <item>HTML entity decoding (<c>&amp;lt;</c>, <c>&amp;#x3c;</c>, <c>&amp;#60;</c>), also repeated.</item>
/// <item>Unicode compatibility folding (NFKC): full-width <c>＜</c> becomes <c>&lt;</c>.</item>
/// <item>Log4j lookups that only produce text (<c>${lower:j}</c>, <c>${::-j}</c>, <c>${env:X:-j}</c>, <c>${date:'j'}</c>)
/// are replaced by that text, so <c>${${lower:j}ndi:…}</c> reads as <c>${jndi:…}</c>.</item>
/// <item>Control characters become spaces (null bytes are kept, as an attack signal); <c>\</c> becomes <c>/</c>.</item>
/// <item>SQL block comments (<c>/**/</c>) become a space, so <c>UNION/**/SELECT</c> reads as <c>union select</c>.</item>
/// <item>Whitespace runs collapse to one space; everything is lower-cased (invariant).</item>
/// </list>
/// The result is only used for matching; the request itself is never changed.
/// </remarks>
public static partial class InputNormalizer
{
    /// <summary>How many times percent/HTML decoding is repeated at most.</summary>
    public const int MaxDecodePasses = 3;

    public static string Normalize(string? value, bool plusIsSpace = false)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        if (IsAlreadyCanonical(value, plusIsSpace))
        {
            return value; // common case: nothing to decode or fold, no allocation
        }

        return Canonicalize(ResolveLookups(Decode(value, plusIsSpace)));
    }

    /// <summary>
    /// <see cref="Normalize"/>, also giving the decoded text before control characters became spaces (null when the value
    /// needed no decoding, so it has no line breaks): one decoding for both the signatures and the header injection check.
    /// </summary>
    internal static string Normalize(string value, bool plusIsSpace, out string? decoded)
    {
        if (string.IsNullOrEmpty(value) || IsAlreadyCanonical(value, plusIsSpace))
        {
            decoded = null;
            return value ?? string.Empty;
        }

        decoded = Decode(value, plusIsSpace);
        return Canonicalize(ResolveLookups(decoded));
    }

    /// <summary>
    /// The decoding steps of <see cref="Normalize"/> only: percent and HTML decoding and Unicode folding, without
    /// lower-casing or turning control characters into spaces. Used where line breaks matter (header injection).
    /// </summary>
    public static string Decode(string value, bool plusIsSpace = false)
    {
        ArgumentNullException.ThrowIfNull(value);
        var text = value;

        if (plusIsSpace && text.Contains('+', StringComparison.Ordinal))
        {
            text = text.Replace('+', ' ');
        }

        for (var pass = 0; pass < MaxDecodePasses; pass++)
        {
            var decoded = text;
            if (decoded.Contains('%', StringComparison.Ordinal))
            {
                decoded = PercentDecode(decoded);
            }

            if (decoded.Contains('&', StringComparison.Ordinal))
            {
                decoded = WebUtility.HtmlDecode(decoded);
            }

            if (decoded == text)
            {
                break;
            }

            text = decoded;
        }

        if (!Ascii.IsValid(text))
        {
            // Unicode normalization refuses lone surrogates (an IIS-style %uD800 decodes to one) and U+FFFE (a byte-swapped
            // byte-order mark, as in UTF-16 read in the wrong byte order), so replace them first.
            text = ReplaceInvalidCodePoints(text).Normalize(NormalizationForm.FormKC);
        }

        return text;
    }

    /// <summary>How many times nested Log4j lookups are resolved at most (<c>${${lower:j}ndi:…}</c> needs two).</summary>
    private const int MaxLookupPasses = 8;

    /// <summary>Replaces Log4j lookups that only produce text by that text, innermost first.</summary>
    internal static string ResolveLookups(string text)
    {
        for (var pass = 0; pass < MaxLookupPasses && text.Contains("${", StringComparison.Ordinal); pass++)
        {
            var resolved = LookupPattern().Replace(text, m =>
                m.Groups["case"].Success ? m.Groups["case"].Value
                : m.Groups["date"].Success ? m.Groups["date"].Value
                : m.Groups["fallback"].Value);
            if (resolved == text)
            {
                break;
            }

            text = resolved;
        }

        return text;
    }

    /// <summary>
    /// <c>${lower:x}</c> / <c>${upper:x}</c>, <c>${date:'x'}</c>, and any lookup with a default value
    /// (<c>${::-x}</c>, <c>${env:NAME:-x}</c>), without nested lookups inside (those are resolved first).
    /// </summary>
    [GeneratedRegex(@"\$\{(?:(?:lower|upper):(?<case>[^${}]*)|date:'(?<date>[^'${}]*)'|[^${}]*:-(?<fallback>[^${}]*))\}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LookupPattern();

    /// <summary>
    /// Replaces what Unicode normalization refuses with U+FFFD: UTF-16 surrogates that are not part of a valid pair, and
    /// U+FFFE.
    /// </summary>
    internal static string ReplaceInvalidCodePoints(string text)
    {
        StringBuilder? builder = null;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            var paired = char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]);
            if (paired)
            {
                builder?.Append(c).Append(text[i + 1]);
                i++;
            }
            else if (char.IsSurrogate(c) || c == (char)0xFFFE)
            {
                builder ??= new StringBuilder(text.Length).Append(text, 0, i);
                builder.Append((char)0xFFFD); // U+FFFD REPLACEMENT CHARACTER
            }
            else
            {
                builder?.Append(c);
            }
        }

        return builder?.ToString() ?? text;
    }

    /// <summary>
    /// Lenient percent-decoding: valid <c>%XX</c> sequences are decoded as UTF-8 bytes, <c>%uXXXX</c> as a
    /// UTF-16 unit, and anything malformed is kept as is.
    /// </summary>
    internal static string PercentDecode(string text)
    {
        var builder = new StringBuilder(text.Length);
        var bytes = new List<byte>();

        void FlushBytes()
        {
            if (bytes.Count > 0)
            {
                builder.Append(Encoding.UTF8.GetString([.. bytes]));
                bytes.Clear();
            }
        }

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '%')
            {
                // Hex digits are checked first: TryParse also accepts trailing null characters ("%d" + NUL would be %0D).
                if (i + 2 < text.Length && IsHex(text.AsSpan(i + 1, 2))
                    && byte.TryParse(text.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var b))
                {
                    bytes.Add(b);
                    i += 2;
                    continue;
                }

                if (i + 5 < text.Length && (text[i + 1] == 'u' || text[i + 1] == 'U') && IsHex(text.AsSpan(i + 2, 4))
                    && ushort.TryParse(text.AsSpan(i + 2, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var unit))
                {
                    FlushBytes();
                    builder.Append((char)unit);
                    i += 5;
                    continue;
                }
            }

            FlushBytes();
            builder.Append(c);
        }

        FlushBytes();
        return builder.ToString();
    }

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdefABCDEF");

    private static bool IsHex(ReadOnlySpan<char> digits) => !digits.ContainsAnyExcept(HexDigits);

    /// <summary>
    /// True when normalization would return the value unchanged: printable ASCII without upper case,
    /// encoding characters (%, &amp;, \, + for query values), comment openers or whitespace runs.
    /// </summary>
    private static bool IsAlreadyCanonical(string value, bool plusIsSpace)
    {
        var previous = '\0';
        foreach (var c in value)
        {
            if (c is < ' ' or > '~' or (>= 'A' and <= 'Z') or '%' or '&' or '\\'
                || (c == '+' && plusIsSpace)
                || (c == '{' && previous == '$')
                || (c == '*' && previous == '/')
                || (c == ' ' && previous == ' '))
            {
                return false;
            }

            previous = c;
        }

        return true;
    }

    private static string Canonicalize(string text)
    {
        // Backslashes first, so a comment written with them (\* ... *\) goes in this pass, like /* ... */.
        text = text.Replace('\\', '/');
        var builder = new StringBuilder(text.Length);
        var lastWasSpace = false;

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];

            // SQL block comment: /* ... */ (unterminated: to the end).
            if (c == '/' && i + 1 < text.Length && text[i + 1] == '*')
            {
                var end = text.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? text.Length : end + 1;
                c = ' ';
            }

            // Null bytes are kept: they are an attack signal themselves (file.php%00.jpg).
            if (c == '\0')
            {
                builder.Append(c);
                lastWasSpace = false;
                continue;
            }

            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                if (!lastWasSpace)
                {
                    builder.Append(' ');
                    lastWasSpace = true;
                }

                continue;
            }

            lastWasSpace = false;
            builder.Append(char.ToLowerInvariant(c));
        }

        return builder.ToString();
    }
}
