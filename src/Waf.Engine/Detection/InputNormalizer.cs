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
/// <item>HTML entity decoding (<c>&amp;lt;</c>, <c>&amp;#x3c;</c>, <c>&amp;#60;</c>), also repeated; as browsers do, numeric
/// references and a few named ones also without their <c>;</c> (<c>j&amp;#X41vascript:</c>), and the HTML5 names of
/// punctuation (<c>&amp;lpar;</c>, <c>&amp;equals;</c>, <c>&amp;colon;</c>, …) (step 84).</item>
/// <item>Overlong UTF-8 (<c>%C0%AE</c> for <c>.</c>, <c>%C0%AF</c> for <c>/</c>) is read as the character it stands for (step 84).</item>
/// <item>Unicode compatibility folding (NFKC): full-width <c>＜</c> becomes <c>&lt;</c>.</item>
/// <item>Log4j lookups that only produce text (<c>${lower:j}</c>, <c>${::-j}</c>, <c>${env:X:-j}</c>, <c>${date:'j'}</c>)
/// are replaced by that text, so <c>${${lower:j}ndi:…}</c> reads as <c>${jndi:…}</c>.</item>
/// <item>Control characters become spaces (null bytes are kept, as an attack signal); <c>\</c> becomes <c>/</c>.</item>
/// <item>SQL block comments (<c>/**/</c>) become a space, so <c>UNION/**/SELECT</c> reads as <c>union select</c>; the content
/// of a MySQL versioned comment (<c>/*!UNION*/</c>, <c>/*!50000SELECT*/</c>), which MySQL runs, is kept (step 84).</item>
/// <item>Invisible characters (zero-width spaces and joiners, the byte-order mark, the soft hyphen) are removed; the
/// shell's <c>$IFS</c>, <c>${IFS}</c> and <c>$IFS$9</c> become a space; and an empty tag of one or two letters inside a
/// word (<c>o&lt;x&gt;nfocus</c>), which a filter may strip, is removed (step 84).</item>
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
                decoded = HtmlDecode(decoded);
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

    /// <summary>
    /// HTML character references as a browser reads them: <see cref="WebUtility.HtmlDecode"/> (named references of
    /// HTML 4 and numeric ones with their <c>;</c>), then numeric references without <c>;</c> and the HTML5 names of
    /// punctuation, which <see cref="WebUtility"/> does not know.
    /// </summary>
    internal static string HtmlDecode(string text)
    {
        // In HTML (a value with real tags), an escaped < or > is text the browser shows, never a tag: a CMS page about
        // "&lt;script&gt; tags" is not a script. They stay escaped; other references (in attributes) are still decoded.
        var html = RealTag().IsMatch(text) && EscapedBracket().IsMatch(text);
        if (html)
        {
            text = EscapedBracket().Replace(text, m => m.Groups["lt"].Success ? "" : ""); // private-use placeholders
        }

        var decoded = WebUtility.HtmlDecode(text);
        if (decoded.Contains('&', StringComparison.Ordinal))
        {
            decoded = LenientReference().Replace(decoded, Reference);
        }

        return html ? decoded.Replace("", "&lt;", StringComparison.Ordinal).Replace("", "&gt;", StringComparison.Ordinal) : decoded;
    }

    /// <summary>A real HTML tag: <c>&lt;</c> and a letter, or a closing tag.</summary>
    [GeneratedRegex(@"<\s*/?[a-zA-Z]", RegexOptions.CultureInvariant)]
    private static partial Regex RealTag();

    /// <summary>An escaped <c>&lt;</c> or <c>&gt;</c>: named, decimal or hexadecimal, with or without its <c>;</c>.</summary>
    [GeneratedRegex(@"&(?:(?<lt>lt|#0*60(?!\d)|#x0*3c(?![0-9a-f]))|gt|#0*62(?!\d)|#x0*3e(?![0-9a-f]));?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EscapedBracket();

    private static string Reference(Match match)
    {
        if (match.Groups["hex"].Success || match.Groups["dec"].Success)
        {
            var number = match.Groups["hex"].Success
                ? int.Parse(match.Groups["hex"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                : int.Parse(match.Groups["dec"].Value, CultureInfo.InvariantCulture);
            return number is > 0 and <= 0x10FFFF and not (>= 0xD800 and <= 0xDFFF) ? char.ConvertFromUtf32(number) : match.Value;
        }

        return match.Groups["name"].Value.ToLowerInvariant() switch
        {
            "lpar" => "(",
            "rpar" => ")",
            "equals" => "=",
            "colon" => ":",
            "sol" => "/",
            "bsol" => "\\",
            "semi" => ";",
            "comma" => ",",
            "period" => ".",
            "excl" => "!",
            "quest" => "?",
            "num" => "#",
            "dollar" => "$",
            "percnt" => "%",
            "lsqb" or "lbrack" => "[",
            "rsqb" or "rbrack" => "]",
            "lcub" or "lbrace" => "{",
            "rcub" or "rbrace" => "}",
            "lowbar" => "_",
            "grave" => "`",
            "hat" => "^",
            "ast" or "midast" => "*",
            "plus" => "+",
            "vert" or "verbar" => "|",
            "tab" => "\t",
            "newline" => "\n",
            "apos" => "'",
            "quot" => "\"",
            "lt" => "<",
            "gt" => ">",
            "amp" => "&",
            _ => match.Value,
        };
    }

    /// <summary>A numeric reference (up to 6 hex or 7 decimal digits) or a known name, with or without its <c>;</c>.</summary>
    [GeneratedRegex(@"&#(?:[xX](?<hex>[0-9a-fA-F]{1,6})|(?<dec>[0-9]{1,7}));?|&(?<name>lpar|rpar|equals|colon|sol|bsol|semi|comma|period|excl|quest|num|dollar|percnt|lsqb|rsqb|lbrack|rbrack|lcub|rcub|lbrace|rbrace|lowbar|grave|hat|ast|midast|plus|vert|verbar|tab|newline|apos|quot|lt|gt|amp)(?:;|(?![a-zA-Z0-9]))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LenientReference();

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
                builder.Append(Encoding.UTF8.GetString(WithoutOverlongAscii(bytes)));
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

    /// <summary>
    /// The bytes with overlong UTF-8 forms of ASCII characters (<c>C0 AE</c> for <c>.</c>, <c>C0 AF</c> or
    /// <c>E0 80 AF</c> for <c>/</c>) replaced by the character: invalid UTF-8 that old decoders and some servers still read
    /// that way, used to hide <c>../</c> (step 84).
    /// </summary>
    internal static byte[] WithoutOverlongAscii(List<byte> bytes)
    {
        if (!bytes.Exists(b => b is 0xC0 or 0xC1 or 0xE0))
        {
            return [.. bytes];
        }

        var result = new List<byte>(bytes.Count);
        for (var i = 0; i < bytes.Count; i++)
        {
            var b = bytes[i];
            if (b is 0xC0 or 0xC1 && i + 1 < bytes.Count && bytes[i + 1] is >= 0x80 and <= 0xBF)
            {
                result.Add((byte)(((b & 0x1F) << 6) | (bytes[i + 1] & 0x3F)));
                i++;
            }
            else if (b == 0xE0 && i + 2 < bytes.Count && bytes[i + 1] is >= 0x80 and <= 0x81 && bytes[i + 2] is >= 0x80 and <= 0xBF)
            {
                result.Add((byte)(((bytes[i + 1] & 0x3F) << 6) | (bytes[i + 2] & 0x3F)));
                i += 2;
            }
            else
            {
                result.Add(b);
            }
        }

        return [.. result];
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
                || (c == 'i' && previous == '$') // $ifs
                || (c == '<' && char.IsAsciiLetterOrDigit(previous)) // a tag inside a word
                || (c == '*' && previous == '/')
                || (c == '[' && previous == '!') // <![CDATA[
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
        var inVersionedComment = false;

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];

            // A MySQL versioned comment (/*!UNION*/, /*!50000SELECT*/): MySQL runs its content, so it is kept.
            if (c == '/' && i + 2 < text.Length && text[i + 1] == '*' && text[i + 2] == '!')
            {
                i += 2;
                while (i + 1 < text.Length && char.IsAsciiDigit(text[i + 1]))
                {
                    i++;
                }

                inVersionedComment = true;
                c = ' ';
            }

            // SQL block comment: /* ... */. An unterminated one is not a comment (a database refuses it): removing it to
            // the end would let "/*" in front of any payload hide it (step 84).
            else if (c == '/' && i + 1 < text.Length && text[i + 1] == '*' && text.IndexOf("*/", i + 2, StringComparison.Ordinal) is var end and >= 0)
            {
                i = end + 1;
                c = ' ';
            }
            else if (inVersionedComment && c == '*' && i + 1 < text.Length && text[i + 1] == '/')
            {
                inVersionedComment = false;
                i++;
                c = ' ';
            }

            // Invisible characters a browser or shell ignores, used to split keywords (java\u200bscript).
            if (c is '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or '\u2060' or '\uFEFF' or '\u00AD' or '\u180E')
            {
                continue;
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

        var result = builder.ToString();
        if (result.Contains("$ifs", StringComparison.Ordinal) || result.Contains("${ifs}", StringComparison.Ordinal))
        {
            result = ShellFieldSeparator().Replace(result, " "); // the shell's field separator: a space in a command
        }

        if (result.Contains("<![cdata[", StringComparison.Ordinal))
        {
            // XML CDATA sections only quote text: <![CDATA[<]]>script<![CDATA[>]]> is <script> to the parser.
            result = result.Replace("<![cdata[", string.Empty, StringComparison.Ordinal).Replace("]]>", string.Empty, StringComparison.Ordinal);
        }

        return result.Contains('<', StringComparison.Ordinal) ? TagInWord().Replace(result, string.Empty) : result;
    }

    /// <summary><c>$IFS</c>, <c>${IFS}</c> and <c>$IFS$9</c> (an empty positional parameter after it).</summary>
    [GeneratedRegex(@"\$\{ifs\}|\$ifs(\$\d)?", RegexOptions.CultureInvariant)]
    private static partial Regex ShellFieldSeparator();

    /// <summary>An empty tag of one or two letters inside a word (<c>o&lt;x&gt;nfocus</c>, <c>alert&lt;x&gt;(1)</c>).</summary>
    [GeneratedRegex(@"(?<=[a-z0-9])<[a-z]{1,2}>(?=[a-z0-9(])", RegexOptions.CultureInvariant)]
    private static partial Regex TagInWord();
}
