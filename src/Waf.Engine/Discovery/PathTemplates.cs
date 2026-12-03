using System.Globalization;

namespace FASoft.Waf.Engine.Discovery;

/// <summary>What a path segment looks like (step 82): a word, or a value that makes it a parameter of the template.</summary>
[Flags]
#pragma warning disable CA1720 // What the segment holds: an integer, as OpenAPI names it.
public enum SegmentKind
{
    Literal = 0,

    /// <summary>A whole number (at most 18 digits).</summary>
    Integer = 1,

    /// <summary>A GUID / UUID.</summary>
    Uuid = 2,

    /// <summary>A long hexadecimal string (a hash, an object id) or a long number.</summary>
    Hash = 4,

    /// <summary>A long random-looking token, or a word with several digits in it (ORD-12345).</summary>
    Token = 8,

    /// <summary>A date, yyyy-MM-dd.</summary>
    Date = 16,

    /// <summary>An e-mail address.</summary>
    Email = 32,

    /// <summary>One of many different words at the same place (folded: /users/anna, /users/bob → /users/{name}).</summary>
    Name = 64,
}
#pragma warning restore CA1720

/// <summary>
/// Turns concrete paths into templates (step 82): <c>/orders/123</c> and <c>/orders/124</c> into <c>/orders/{id}</c>. A
/// segment is a parameter when it is a number, a UUID, a hash, a date, an e-mail address or a long random token;
/// otherwise a word, until a place has more different words than <see cref="FoldThreshold"/> (then they become
/// <c>{name}</c>). Words every API uses (api, v2, users, search, …) always stay words.
/// </summary>
public static class PathTemplates
{
    /// <summary>More different words than this at one place (below the first segment) become one parameter.</summary>
    public const int FoldThreshold = 25;

    /// <summary>Paths with more segments are not learned.</summary>
    public const int MaxSegments = 20;

    /// <summary>Segments longer than this are a parameter whatever they look like.</summary>
    public const int MaxLiteralLength = 64;

    private static readonly HashSet<string> KnownWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "api", "apis", "rest", "graphql", "rpc", "public", "private", "internal", "admin", "auth", "oauth", "oauth2", "login",
        "logout", "token", "tokens", "session", "sessions", "account", "accounts", "user", "users", "me", "profile", "settings",
        "health", "healthz", "ready", "status", "metrics", "version", "info", "search", "new", "edit", "create", "update",
        "delete", "list", "all", "items", "orders", "products", "customers", "files", "upload", "download", "export",
        "import", "config", "wp-json", "wp", "actuator", "swagger", "openapi", "docs",
    };

    private static readonly HashSet<string> StaticExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp", ".woff",
        ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav", ".html", ".htm", ".txt",
    };

    /// <summary>The segments of a path (empty ones skipped); null when it is not learned (too deep, or a static file).</summary>
    public static string[]? Segments(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var segments = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length > MaxSegments)
        {
            return null;
        }

        if (segments.Length > 0 && Path.GetExtension(segments[^1]) is { Length: > 1 } extension && StaticExtensions.Contains(extension))
        {
            return null; // scripts, styles, images and pages of a website are not API endpoints
        }

        return segments;
    }

    /// <summary>True for words that stay words wherever they are (api, v2, users, …).</summary>
    public static bool IsKnownWord(string segment) =>
        KnownWords.Contains(segment) || segment.Length is >= 2 and <= 4 && (segment[0] is 'v' or 'V') && segment.Skip(1).All(char.IsAsciiDigit);

    /// <summary>What <paramref name="segment"/> (as requested, percent-encoded or not) looks like.</summary>
    public static SegmentKind Classify(string segment)
    {
        ArgumentNullException.ThrowIfNull(segment);
        var text = segment.Contains('%', StringComparison.Ordinal) ? Unescape(segment) : segment;
        if (text.Length == 0 || IsKnownWord(text))
        {
            return SegmentKind.Literal;
        }

        if (text.All(char.IsAsciiDigit))
        {
            return text.Length <= 18 ? SegmentKind.Integer : SegmentKind.Hash;
        }

        if (text.Length == 36 && Guid.TryParseExact(text, "D", out _) || text.Length == 32 && Guid.TryParseExact(text, "N", out _))
        {
            return SegmentKind.Uuid;
        }

        if (text.Length >= 16 && text.All(char.IsAsciiHexDigit))
        {
            return SegmentKind.Hash;
        }

        if (text.Length == 10 && DateOnly.TryParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
        {
            return SegmentKind.Date;
        }

        var at = text.IndexOf('@', StringComparison.Ordinal);
        if (at > 0 && text.IndexOf('.', at) > at + 1)
        {
            return SegmentKind.Email;
        }

        var digits = text.Count(char.IsAsciiDigit);
        if (text.Length > MaxLiteralLength || digits >= 4 || text.Length >= 20 && digits > 0 && text.Any(char.IsAsciiLetter) && !text.Contains('-', StringComparison.Ordinal))
        {
            return SegmentKind.Token;
        }

        return SegmentKind.Literal;
    }

    /// <summary>The parameter name of a kind of segment: <c>id</c>, <c>date</c>, <c>email</c> or <c>name</c>.</summary>
    public static string ParameterName(SegmentKind kind) => kind switch
    {
        SegmentKind.Date => "date",
        SegmentKind.Email => "email",
        SegmentKind.Name => "name",
        _ => "id",
    };

    /// <summary>The JSON type of a query or path value, for the inventory (the value is not kept).</summary>
    public static ValueTypes TypeOf(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length is > 0 and <= 18 && long.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _))
        {
            return ValueTypes.Integer;
        }

        if (value.Length is > 0 and <= 40 && double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) && double.IsFinite(number))
        {
            return ValueTypes.Number;
        }

        return value is "true" or "false" ? ValueTypes.Boolean : ValueTypes.String;
    }

    /// <summary>The query parameters of a query string ("a=1&amp;b=x"), each name once, with the type of its (first) value.</summary>
    public static IReadOnlyList<ObservedParameter> QueryParameters(string? queryString)
    {
        if (string.IsNullOrEmpty(queryString))
        {
            return [];
        }

        var result = new List<ObservedParameter>();
        foreach (var pair in queryString.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            if (result.Count >= 50)
            {
                break;
            }

            var equals = pair.IndexOf('=', StringComparison.Ordinal);
            var name = Unescape(equals < 0 ? pair : pair[..equals]);
            if (name.Length is 0 or > 100 || result.Exists(p => p.Name == name))
            {
                continue;
            }

            result.Add(new ObservedParameter(name, equals < 0 ? ValueTypes.String : TypeOf(Unescape(pair[(equals + 1)..]))));
        }

        return result;
    }

    private static string Unescape(string text)
    {
        try
        {
            return Uri.UnescapeDataString(text.Replace('+', ' '));
        }
        catch (UriFormatException)
        {
            return text;
        }
    }
}
