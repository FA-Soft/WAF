using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using FASoft.Waf.Core.Configuration;

namespace FASoft.Waf.Engine.Detection;

/// <summary>Where in the request a value was found.</summary>
public enum RequestLocation
{
    Path,
    QueryString,
    Header,
    Cookie,
    Body,
}

/// <summary>An attack found in a request.</summary>
/// <param name="Category">Kind of attack.</param>
/// <param name="SignatureId">The signature that matched (see <see cref="AttackSignatures"/>).</param>
/// <param name="Location">Part of the request.</param>
/// <param name="Name">Parameter, header or cookie name; null for the path and plain bodies.</param>
/// <param name="Snippet">The matching text (normalized, at most 100 characters), for logs.</param>
public sealed record AttackFinding(AttackCategory Category, string SignatureId, RequestLocation Location, string? Name, string Snippet);

/// <summary>A request body to inspect: its content type, (already size-limited) bytes and Content-Encoding, if any.</summary>
/// <param name="IsTruncated">True when the body is longer than <paramref name="Content"/>: it was read only up to the limit.</param>
public sealed record RequestBody(string? ContentType, ReadOnlyMemory<byte> Content, string? ContentEncoding = null, bool IsTruncated = false);

/// <summary>
/// Inspects requests for attack payloads using <see cref="AttackSignatures"/>. Immutable and thread-safe;
/// build one per configuration.
/// </summary>
/// <remarks>
/// Inspected: the path; every query parameter name and value; every request header (name and value, except the
/// ones in <see cref="UninspectedHeaders"/>), the Cookie header cookie by cookie; and, when
/// <see cref="AttackDetectionSettings.InspectBody"/> is on, the body (see <see cref="Inspect"/>). Every value is normalized
/// first (<see cref="InputNormalizer"/>). The first finding is returned.
/// </remarks>
public sealed class AttackDetector
{
    private const int MaxSnippetLength = 100;

    /// <summary>Longest part of a header value that is inspected; Kestrel allows 32 KB of headers in total.</summary>
    public const int MaxHeaderValueLength = 8 * 1024;

    private static readonly AttackCategory[] ContentCategories =
        [AttackCategory.SqlInjection, AttackCategory.CrossSiteScripting, AttackCategory.PathTraversal, AttackCategory.CommandInjection];

    private static readonly AttackCategory[] UserAgentCategories = [AttackCategory.BadUserAgent, .. ContentCategories];

    /// <summary>
    /// Headers that are not inspected, because the gateway checks, rewrites or removes them before anything reaches a
    /// backend: <c>Host</c> (matched against the routes), the message framing headers that Kestrel parses and checks
    /// (<c>Content-Length</c>, <c>Transfer-Encoding</c>, <c>Connection</c>), and the forwarding headers the proxy always
    /// overwrites or removes (<c>X-Forwarded-For</c>, <c>-Proto</c>, <c>-Host</c>, <c>-Prefix</c> and <c>Forwarded</c>;
    /// see <c>YarpConfigMapper</c>). HTTP/2 and HTTP/3 pseudo-headers (<c>:path</c>, …) are skipped as well. Every other
    /// header is inspected.
    /// </summary>
    public static IReadOnlySet<string> UninspectedHeaders { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Content-Length", "Transfer-Encoding", "Connection",
        "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Forwarded-Prefix", "Forwarded",
    };

    private readonly Dictionary<AttackCategory, CategoryMatcher> _matchers;
    private readonly CompiledExclusion[] _exclusions;

    public AttackDetector(AttackDetectionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        Settings = settings;
        _globalBodyPolicy = BodyInspectionPolicy.For(settings, null);
        var enabled = new HashSet<AttackCategory>();
        if (settings.Enabled)
        {
            if (settings.SqlInjection) { enabled.Add(AttackCategory.SqlInjection); }
            if (settings.CrossSiteScripting) { enabled.Add(AttackCategory.CrossSiteScripting); }
            if (settings.PathTraversal) { enabled.Add(AttackCategory.PathTraversal); }
            if (settings.CommandInjection) { enabled.Add(AttackCategory.CommandInjection); }
            if (settings.BadUserAgents) { enabled.Add(AttackCategory.BadUserAgent); }
        }

        _matchers = AttackSignatures.All
            .Where(s => enabled.Contains(s.Category))
            .GroupBy(s => s.Category)
            .ToDictionary(g => g.Key, g => new CategoryMatcher([.. g]));

        _exclusions = [.. settings.Exclusions.Select(e => new CompiledExclusion(e))];

        // One pattern over every enabled signature: a clean value is scanned once, not once per category.
        _anySignature = _matchers.Count == 0
            ? null
            : AttackSignatures.Compile(string.Join('|', AttackSignatures.All.Where(s => enabled.Contains(s.Category)).Select(s => $"(?:{s.Pattern})")));
    }

    private readonly Regex? _anySignature;

    private readonly BodyInspectionPolicy _globalBodyPolicy;

    /// <summary>The settings this detector was built from.</summary>
    public AttackDetectionSettings Settings { get; }

    /// <summary>True when at least one category is enabled.</summary>
    public bool IsEnabled => _matchers.Count > 0;

    /// <summary>Inspects a request (and optionally its body); returns the first finding or null.</summary>
    /// <remarks>
    /// The body, when <see cref="AttackDetectionSettings.InspectBody"/> is on, is first decompressed (gzip, deflate,
    /// Brotli; up to <see cref="AttackDetectionSettings.MaxBodyBytes"/>) and decoded in its character set. Then, by its
    /// type: form fields one by one; JSON string values and property names one by one; multipart bodies part by part
    /// (field names, values, file names, and the content of text files); other text and XML as a whole. A body of any
    /// other type, or without one, is read by what it contains: known binary formats (images, archives, PDF, …) and
    /// binary data are skipped, text is inspected as JSON, form or text, so a wrong Content-Type does not hide it.
    /// </remarks>
    public AttackFinding? Inspect(IWafRequest request, RequestBody? body = null) =>
        Inspect(request, body, _globalBodyPolicy);

    /// <summary>
    /// Inspects a request, and its body when <paramref name="policy"/> (the route's body settings, see
    /// <see cref="WafEngine.BodyPolicyFor"/>) says so; returns the first finding or null.
    /// </summary>
    public AttackFinding? Inspect(IWafRequest request, RequestBody? body, BodyInspectionPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(request);

        if (!IsEnabled)
        {
            return null;
        }

        var active = ActiveCategories(request);
        if (active.Count == 0)
        {
            return null;
        }

        return InspectValue(request.Path, RequestLocation.Path, null, active, ContentCategories, plusIsSpace: false)
            ?? InspectPairs(request.QueryString, '&', RequestLocation.QueryString, active, ContentCategories, plusIsSpace: true)
            ?? InspectHeaders(request, active)
            ?? (body is not null && policy.InspectBody ? InspectBody(body, policy.MaxBodyBytes, active) : null);
    }

    /// <summary>
    /// Every header except <see cref="UninspectedHeaders"/>: its name and value, for every content category; the
    /// Cookie header cookie by cookie; the User-Agent also for attack tools. Values are inspected up to
    /// <see cref="MaxHeaderValueLength"/> characters.
    /// </summary>
    private AttackFinding? InspectHeaders(IWafRequest request, HashSet<AttackCategory> active)
    {
        foreach (var (name, value) in request.Headers)
        {
            if (name.Length == 0 || name[0] == ':' || UninspectedHeaders.Contains(name))
            {
                continue;
            }

            var limited = value.Length > MaxHeaderValueLength ? value[..MaxHeaderValueLength] : value;
            var finding = string.Equals(name, "Cookie", StringComparison.OrdinalIgnoreCase)
                ? InspectPairs(limited, ';', RequestLocation.Cookie, active, ContentCategories, plusIsSpace: false)
                : (IsPlainHeaderName(name) ? null : InspectValue(name, RequestLocation.Header, name, active, ContentCategories, plusIsSpace: false))
                    ?? InspectValue(limited, RequestLocation.Header, name, active,
                        string.Equals(name, "User-Agent", StringComparison.OrdinalIgnoreCase) ? UserAgentCategories : ContentCategories, plusIsSpace: false);
            if (finding is not null)
            {
                return finding;
            }
        }

        return null;
    }

    /// <summary>
    /// True for a header name of only letters, digits and hyphens, as nearly all are. No signature can match such a
    /// name (they all need quotes, brackets, separators, dots, slashes or spaces), so it is not inspected.
    /// </summary>
    private static bool IsPlainHeaderName(string name)
    {
        foreach (var c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Inspects a single raw value for the given categories (all enabled ones when omitted).</summary>
    public AttackFinding? InspectValue(string? raw, RequestLocation location, string? name = null, IReadOnlyCollection<AttackCategory>? categories = null, bool plusIsSpace = false)
    {
        var all = _matchers.Keys.ToHashSet();
        return InspectValue(raw, location, name, all, categories ?? [.. all], plusIsSpace);
    }

    private HashSet<AttackCategory> ActiveCategories(IWafRequest request)
    {
        var active = _matchers.Keys.ToHashSet();
        foreach (var exclusion in _exclusions)
        {
            if (exclusion.Matches(request))
            {
                if (exclusion.Categories is null)
                {
                    return [];
                }

                active.ExceptWith(exclusion.Categories);
            }
        }

        return active;
    }

    private AttackFinding? InspectValue(
        string? raw, RequestLocation location, string? name, HashSet<AttackCategory> active, IReadOnlyCollection<AttackCategory> categories, bool plusIsSpace)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }

        var normalized = InputNormalizer.Normalize(raw, plusIsSpace);
        if (_anySignature is null || !_anySignature.IsMatch(normalized))
        {
            return null;
        }

        foreach (var category in categories)
        {
            if (active.Contains(category) && _matchers.TryGetValue(category, out var matcher)
                && matcher.Match(normalized) is { } hit)
            {
                return new AttackFinding(category, hit.Id, location, name, Snip(normalized, hit.Index, hit.Length));
            }
        }

        return null;
    }

    /// <summary>Inspects <c>name=value</c> pairs (query string, cookies, form bodies): names and values.</summary>
    private AttackFinding? InspectPairs(
        string? raw, char separator, RequestLocation location, HashSet<AttackCategory> active, IReadOnlyCollection<AttackCategory> categories, bool plusIsSpace)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }

        foreach (var pair in raw.Split(separator))
        {
            var equals = pair.IndexOf('=', StringComparison.Ordinal);
            var rawName = (equals < 0 ? pair : pair[..equals]).Trim();
            var rawValue = equals < 0 ? null : pair[(equals + 1)..];
            var name = InputNormalizer.Normalize(rawName, plusIsSpace);

            var finding = InspectValue(rawName, location, name, active, categories, plusIsSpace)
                ?? InspectValue(rawValue, location, name, active, categories, plusIsSpace);
            if (finding is not null)
            {
                return finding;
            }
        }

        return null;
    }

    /// <summary>
    /// True when at least one category is enabled and not excluded for this request (see
    /// <see cref="AttackDetectionSettings.Exclusions"/>): when false, nothing of it is inspected, its body neither.
    /// </summary>
    public bool InspectsAnything(IWafRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return IsEnabled && ActiveCategories(request).Count > 0;
    }

    /// <summary>
    /// True when <paramref name="body"/> is larger than <paramref name="maxBytes"/>: it was read only in part, or it
    /// decompresses (gzip, deflate, Brotli) to more than that.
    /// </summary>
    public static bool IsTooLarge(RequestBody body, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (body.IsTruncated)
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(body.ContentEncoding)
            && BodyContent.Decompress(body.Content, body.ContentEncoding, maxBytes + 1).Length > maxBytes;
    }

    private AttackFinding? InspectBody(RequestBody body, int maxBytes, HashSet<AttackCategory> active)
    {
        var content = BodyContent.Decompress(body.Content, body.ContentEncoding, maxBytes);
        return content.IsEmpty ? null : InspectContent(content, body.ContentType, null, active, depth: 0);
    }

    /// <summary>
    /// A body, or a part of a multipart body, by its type: form, JSON, multipart, text and XML as declared; anything
    /// else by what it contains (see <see cref="Inspect"/>). <paramref name="name"/> is the multipart field it came from.
    /// </summary>
    private AttackFinding? InspectContent(ReadOnlyMemory<byte> content, string? contentType, string? name, HashSet<AttackCategory> active, int depth)
    {
        var mediaType = BodyContent.MediaType(contentType);
        var charset = BodyContent.Parameter(contentType, "charset");

        if (mediaType == "application/x-www-form-urlencoded")
        {
            return InspectPairs(BodyContent.Decode(content.Span, charset), '&', RequestLocation.Body, active, ContentCategories, plusIsSpace: true);
        }

        if (mediaType.Contains("json", StringComparison.Ordinal))
        {
            return InspectJson(AsUtf8(content, charset), active);
        }

        if (mediaType.StartsWith("multipart/", StringComparison.Ordinal) && depth < 2)
        {
            return InspectMultipart(content, contentType!, active, depth);
        }

        if (mediaType.StartsWith("text/", StringComparison.Ordinal) || mediaType.Contains("xml", StringComparison.Ordinal))
        {
            return InspectValue(BodyContent.Decode(content.Span, charset), RequestLocation.Body, name, active, ContentCategories, plusIsSpace: false);
        }

        // No type, or one that does not say how to read it (application/octet-stream, image/png, …): read what it is.
        if (BodyContent.DecodeIfText(content.Span, charset) is not { } text)
        {
            return null; // binary: not inspected
        }

        return BodyContent.Sniff(text) switch
        {
            SniffedKind.Json => InspectJson(Encoding.UTF8.GetBytes(text), active),
            SniffedKind.Form => InspectPairs(text, '&', RequestLocation.Body, active, ContentCategories, plusIsSpace: true),
            _ => InspectValue(text, RequestLocation.Body, name, active, ContentCategories, plusIsSpace: false),
        };
    }

    /// <summary>
    /// A multipart body part by part: each field name, each file name (also for an upload a web server would run, see
    /// <see cref="AttackSignatures.UploadScriptFileName"/>), each field value, and the content of each file that is
    /// text. A body that is not well-formed multipart is inspected as text as a whole.
    /// </summary>
    private AttackFinding? InspectMultipart(ReadOnlyMemory<byte> content, string contentType, HashSet<AttackCategory> active, int depth)
    {
        var parts = MultipartBody.Parse(content, BodyContent.Parameter(contentType, "boundary"));
        if (parts is null)
        {
            return InspectValue(BodyContent.Decode(content.Span, null), RequestLocation.Body, null, active, ContentCategories, plusIsSpace: false);
        }

        foreach (var part in parts)
        {
            var name = part.Name;
            var finding = InspectValue(name, RequestLocation.Body, name, active, ContentCategories, plusIsSpace: false);
            if (finding is null && part.FileName is { } fileName)
            {
                finding = InspectValue(fileName, RequestLocation.Body, name, active, ContentCategories, plusIsSpace: false)
                    ?? InspectUploadFileName(fileName, name, active);
            }

            finding ??= part switch
            {
                { HasHeaders: false } => InspectValue(BodyContent.Decode(part.Content.Span, null), RequestLocation.Body, null, active, ContentCategories, plusIsSpace: false),
                { FileName: not null } => InspectContent(part.Content, part.ContentType, name, active, depth + 1),
                _ when BodyContent.MediaType(part.ContentType) is var type && (type.Contains("json", StringComparison.Ordinal) || type.StartsWith("multipart/", StringComparison.Ordinal))
                    => InspectContent(part.Content, part.ContentType, name, active, depth + 1),
                _ => InspectValue(BodyContent.Decode(part.Content.Span, BodyContent.Parameter(part.ContentType, "charset")), RequestLocation.Body, name, active, ContentCategories, plusIsSpace: false),
            };

            if (finding is not null)
            {
                return finding;
            }
        }

        return null;
    }

    private static readonly Regex UploadScriptFileName = AttackSignatures.Compile(AttackSignatures.UploadScriptFileName.Pattern);

    private static AttackFinding? InspectUploadFileName(string fileName, string? name, HashSet<AttackCategory> active)
    {
        if (!active.Contains(AttackSignatures.UploadScriptFileName.Category))
        {
            return null;
        }

        var normalized = InputNormalizer.Normalize(fileName).TrimEnd();
        var match = UploadScriptFileName.Match(normalized);
        return match.Success
            ? new AttackFinding(AttackSignatures.UploadScriptFileName.Category, AttackSignatures.UploadScriptFileName.Id, RequestLocation.Body, name,
                Snip(normalized, match.Index, match.Length))
            : null;
    }

    /// <summary>JSON content as UTF-8, as the JSON reader needs it (transcoded from another character set or a byte-order mark).</summary>
    private static ReadOnlyMemory<byte> AsUtf8(ReadOnlyMemory<byte> content, string? charset)
    {
        var span = content.Span;
        var plainUtf8 = !span.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]) && !span.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]) && !span.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF])
            && (charset is null || charset.Trim('"', ' ').Equals("utf-8", StringComparison.OrdinalIgnoreCase));
        return plainUtf8 ? content : Encoding.UTF8.GetBytes(BodyContent.Decode(span, charset));
    }

    /// <summary>Inspects JSON string values and property names one by one, so JSON quoting is not mistaken for SQL.</summary>
    private AttackFinding? InspectJson(ReadOnlyMemory<byte> json, HashSet<AttackCategory> active)
    {
        var reader = new Utf8JsonReader(json.Span, new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
            MaxDepth = 64,
        });

        string? property = null;
        try
        {
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.PropertyName or JsonTokenType.String)
                {
                    var value = reader.GetString();
                    var name = reader.TokenType == JsonTokenType.String ? property : null;
                    if (InspectValue(value, RequestLocation.Body, name, active, ContentCategories, plusIsSpace: false) is { } finding)
                    {
                        return finding;
                    }

                    if (reader.TokenType == JsonTokenType.PropertyName)
                    {
                        property = value;
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Malformed or truncated (size-limited) JSON: inspect it as plain text instead.
            return InspectValue(Encoding.UTF8.GetString(json.Span), RequestLocation.Body, null, active, ContentCategories, plusIsSpace: false);
        }

        return null;
    }

    private static string Snip(string text, int index, int length)
    {
        var start = Math.Max(0, index - 10);
        var end = Math.Min(text.Length, index + Math.Max(length, 1) + 10);
        var snippet = text[start..end];
        return snippet.Length <= MaxSnippetLength ? snippet : snippet[..MaxSnippetLength];
    }

    /// <summary>All signatures of a category: one combined pattern for the fast check, then attribution.</summary>
    private sealed class CategoryMatcher
    {
        private readonly Regex _combined;
        private readonly (string Id, Regex Regex)[] _signatures;

        public CategoryMatcher(AttackSignature[] signatures)
        {
            _combined = AttackSignatures.Compile(string.Join('|', signatures.Select(s => $"(?:{s.Pattern})")));
            _signatures = [.. signatures.Select(s => (s.Id, AttackSignatures.Compile(s.Pattern)))];
        }

        public (string Id, int Index, int Length)? Match(string normalized)
        {
            if (!_combined.IsMatch(normalized))
            {
                return null;
            }

            foreach (var (id, regex) in _signatures)
            {
                var match = regex.Match(normalized);
                if (match.Success)
                {
                    return (id, match.Index, match.Length);
                }
            }

            return null;
        }
    }

    private sealed class CompiledExclusion(DetectionExclusion exclusion)
    {
        private readonly string _prefix = exclusion.PathPrefix.TrimEnd('/');
        private readonly HashSet<string>? _routes = exclusion.Routes.Count == 0 ? null : new HashSet<string>(exclusion.Routes, StringComparer.OrdinalIgnoreCase);

        public HashSet<AttackCategory>? Categories { get; } = exclusion.Categories.Count == 0 ? null : [.. exclusion.Categories];

        public bool Matches(IWafRequest request)
        {
            if (_routes is not null && (request.RouteName is null || !_routes.Contains(request.RouteName)))
            {
                return false;
            }

            var path = request.Path;
            return _prefix.Length == 0
                || (path.StartsWith(_prefix, StringComparison.OrdinalIgnoreCase)
                    && (path.Length == _prefix.Length || path[_prefix.Length] == '/'));
        }
    }
}
