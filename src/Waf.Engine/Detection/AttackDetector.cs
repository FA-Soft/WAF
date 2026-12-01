using System.Buffers;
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
/// <param name="LogOnly">
/// True when the finding does not count: its category is in "log only" mode (<see cref="DetectionMode.LogOnly"/>). As
/// returned by <see cref="AttackDetector.Inspect(IWafRequest, RequestBody?)"/>: the request is not blocked.
/// </param>
/// <param name="Severity">How strongly it points to an attack (step 67); its score is the number.</param>
public sealed record AttackFinding(
    AttackCategory Category, string SignatureId, RequestLocation Location, string? Name, string Snippet, bool LogOnly = false,
    AttackSeverity Severity = AttackSeverity.Critical)
{
    /// <summary>What it adds to the anomaly score (when it counts): critical 5, error 4, warning 3, notice 2.</summary>
    public int Score => (int)Severity;
}

/// <summary>
/// Everything attack detection found in a request (step 67): every finding (at most
/// <see cref="AttackDetector.MaxFindings"/>), the anomaly score and the threshold it is held to.
/// </summary>
/// <param name="Findings">In request order: path, query, headers, body; per value by category.</param>
/// <param name="Threshold">The score at which the request is blocked.</param>
/// <param name="StoppedAtThreshold">
/// Inspection stopped after the value whose findings made the score reach the threshold (see
/// <see cref="AttackDetector.Analyze(IWafRequest, RequestBody?, BodyInspectionPolicy, bool)"/>): the rest of the request
/// was not inspected.
/// </param>
public sealed record DetectionResult(IReadOnlyList<AttackFinding> Findings, int Threshold, bool StoppedAtThreshold = false)
{
    /// <summary>Nothing found.</summary>
    public static DetectionResult None(int threshold) => new([], threshold);

    /// <summary>The anomaly score: the findings that count (not "log only").</summary>
    public int Score { get; } = Findings.Where(f => !f.LogOnly).Sum(f => f.Score);

    /// <summary>The score with the "log only" findings: what it would be with every category blocking.</summary>
    public int TotalScore { get; } = Findings.Sum(f => f.Score);

    /// <summary>The score reaches the threshold: the request is blocked (unless the gateway is in detection-only mode).</summary>
    public bool Blocks => Findings.Count > 0 && Score >= Threshold;

    /// <summary>It would be blocked if the "log only" categories blocked as well.</summary>
    public bool WouldBlock => Findings.Count > 0 && TotalScore >= Threshold;

    /// <summary>More findings may exist: inspection stopped at <see cref="AttackDetector.MaxFindings"/>.</summary>
    public bool IsCapped => Findings.Count >= AttackDetector.MaxFindings;

    /// <summary>
    /// The finding named in the log and the traffic counts: the one with the highest score (the first of those) among
    /// the findings that count when the request is blocked, among all of them otherwise. Null when nothing was found.
    /// </summary>
    public AttackFinding? Deciding
    {
        get
        {
            AttackFinding? best = null;
            foreach (var finding in Findings)
            {
                if ((!Blocks || !finding.LogOnly) && (best is null || finding.Score > best.Score))
                {
                    best = finding;
                }
            }

            return best;
        }
    }
}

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
/// <see cref="AttackDetectionSettings.InspectBody"/> is on, the body (see <see cref="Inspect(IWafRequest, RequestBody?)"/>).
/// Every value is normalized first (<see cref="InputNormalizer"/>). Every finding is collected (at most
/// <see cref="MaxFindings"/>), each with the score of its signature's severity; the request is blocked when their sum
/// reaches the threshold (step 67).
/// </remarks>
public sealed partial class AttackDetector
{
    private const int MaxSnippetLength = 100;

    /// <summary>Most findings collected per request, so a huge request cannot produce unlimited work.</summary>
    public const int MaxFindings = 20;

    /// <summary>Longest part of a header value that is inspected; Kestrel allows 32 KB of headers in total.</summary>
    public const int MaxHeaderValueLength = 8 * 1024;

    /// <summary>Every category except attack tools (which only the User-Agent is checked for), in the order they are tried.</summary>
    private static readonly AttackCategory[] ContentCategories =
    [
        AttackCategory.SqlInjection, AttackCategory.CrossSiteScripting, AttackCategory.PathTraversal, AttackCategory.CommandInjection,
        AttackCategory.JndiInjection, AttackCategory.TemplateInjection, AttackCategory.NoSqlInjection, AttackCategory.HeaderInjection,
        AttackCategory.XmlExternalEntity, AttackCategory.Deserialization, AttackCategory.ServerSideRequestForgery,
        AttackCategory.RemoteFileInclusion,
    ];

    /// <summary>The id of the header injection check (a code check, not a regex signature: it needs the line breaks).</summary>
    public const string HeaderInjectionSignatureId = "crlf-header-injection";

    private static readonly AttackCategory[] UserAgentCategories = [AttackCategory.BadUserAgent, .. ContentCategories];

    /// <summary>
    /// For <c>Referer</c> and <c>Origin</c>: browsers set them to the page the visitor came from, which on a local network
    /// is often an internal address (a dashboard at http://192.168.1.10). Backends do not fetch them, so they are not
    /// checked for SSRF or remote file inclusion.
    /// </summary>
    private static readonly AttackCategory[] BrowserUrlHeaderCategories =
        [.. ContentCategories.Where(c => c is not (AttackCategory.ServerSideRequestForgery or AttackCategory.RemoteFileInclusion))];

    private readonly RemoteRequestInspector _remoteRequests;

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

    /// <summary>The signatures per sensitivity level (index 0 is level 1), compiled when a policy first asks for the level.</summary>
    private readonly Lazy<LevelMatchers>[] _levels;
    private readonly CompiledExclusion[] _exclusions;

    public AttackDetector(AttackDetectionSettings settings)
        : this(settings, null)
    {
    }

    /// <param name="settings">The attack detection settings.</param>
    /// <param name="backendHosts">The backends' addresses (route destinations, targets): an SSRF to them is reported as such.</param>
    public AttackDetector(AttackDetectionSettings settings, IEnumerable<string>? backendHosts)
    {
        ArgumentNullException.ThrowIfNull(settings);

        Settings = settings;
        _remoteRequests = new RemoteRequestInspector(backendHosts);
        _globalBodyPolicy = BodyInspectionPolicy.For(settings, null);
        var enabled = settings.Enabled
            ? Enum.GetValues<AttackCategory>().Where(c => settings.ModeOf(c) != DetectionMode.Off).ToHashSet()
            : [];
        _enabled = enabled;
        _logOnly = [.. enabled.Where(c => settings.ModeOf(c) == DetectionMode.LogOnly)];

        _levels = [.. Enumerable.Range(AttackDetectionSettings.MinSensitivityLevel, AttackDetectionSettings.MaxSensitivityLevel)
            .Select(level => new Lazy<LevelMatchers>(() => new LevelMatchers(level, enabled)))];
        _exclusions = [.. settings.Exclusions.Select(e => new CompiledExclusion(e))];

        // The global level now, so the first request does not wait for its patterns (a route's other level is compiled
        // when it is first used).
        _ = Level(settings.SensitivityLevel);
    }

    private LevelMatchers Level(int level) =>
        _levels[Math.Clamp(level, AttackDetectionSettings.MinSensitivityLevel, AttackDetectionSettings.MaxSensitivityLevel) - 1].Value;

    /// <summary>Every enabled category, including the header injection check, which has no regex signature.</summary>
    private readonly HashSet<AttackCategory> _enabled;

    /// <summary>The enabled categories in "log only" mode.</summary>
    private readonly HashSet<AttackCategory> _logOnly;

    private readonly BodyInspectionPolicy _globalBodyPolicy;

    /// <summary>The settings this detector was built from.</summary>
    public AttackDetectionSettings Settings { get; }

    /// <summary>True when at least one category is enabled.</summary>
    public bool IsEnabled => _enabled.Count > 0;

    /// <summary>
    /// Inspects a request (and optionally its body) with the global settings; returns the deciding finding (see
    /// <see cref="DetectionResult.Deciding"/>) or null. It has <see cref="AttackFinding.LogOnly"/> set when the request
    /// is not blocked. <see cref="Analyze(IWafRequest, RequestBody?, BodyInspectionPolicy)"/> has every finding.
    /// </summary>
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

    /// <summary>As <see cref="Inspect(IWafRequest, RequestBody?)"/>, with a route's policy.</summary>
    public AttackFinding? Inspect(IWafRequest request, RequestBody? body, BodyInspectionPolicy policy)
    {
        var result = Analyze(request, body, policy);
        return result.Deciding is not { } deciding ? null : deciding with { LogOnly = !result.Blocks };
    }

    /// <summary>Inspects a request (and optionally its body) with the global settings: every finding and the score.</summary>
    public DetectionResult Analyze(IWafRequest request, RequestBody? body = null) => Analyze(request, body, _globalBodyPolicy);

    /// <summary>
    /// Inspects a request, and its body when <paramref name="policy"/> (the route's settings, see
    /// <see cref="WafEngine.BodyPolicyFor"/>) says so, with the policy's sensitivity level and threshold: the findings
    /// (at most <see cref="MaxFindings"/>) and the anomaly score. A value that matches none of the level's signatures
    /// is scanned once, as before.
    /// </summary>
    /// <param name="complete">
    /// Inspect the whole request. Without it, inspection stops once the score reaches the threshold, after every
    /// category of the value that made it reach it: the request is blocked anyway, and a flood of attacks then costs no
    /// more than before scoring (a blocked request is cheap, so inspecting its other headers would add about 30%).
    /// Detection-only mode and "Test a request" inspect completely.
    /// </param>
    public DetectionResult Analyze(IWafRequest request, RequestBody? body, BodyInspectionPolicy policy, bool complete = false)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(request);

        if (!IsEnabled)
        {
            return DetectionResult.None(policy.Threshold);
        }

        var active = ActiveCategories(request);
        if (active.Count == 0)
        {
            return DetectionResult.None(policy.Threshold);
        }

        var scan = new Scan(active, Level(policy.SensitivityLevel), _logOnly, complete ? int.MaxValue : policy.Threshold);
        InspectValue(request.Path, RequestLocation.Path, null, scan, ContentCategories, plusIsSpace: false);
        InspectPairs(request.QueryString, '&', RequestLocation.QueryString, scan, ContentCategories, plusIsSpace: true);
        InspectHeaders(request, scan);
        if (body is not null && policy.InspectBody && !scan.Full)
        {
            InspectBody(body, policy.MaxBodyBytes, scan);
        }

        return scan.Findings is null
            ? DetectionResult.None(policy.Threshold)
            : new DetectionResult(scan.Findings, policy.Threshold, StoppedAtThreshold: !complete && scan.Score >= policy.Threshold);
    }

    /// <summary>
    /// Every header except <see cref="UninspectedHeaders"/>: its name and value, for every content category; the
    /// Cookie header cookie by cookie; the User-Agent also for attack tools. Values are inspected up to
    /// <see cref="MaxHeaderValueLength"/> characters.
    /// </summary>
    private void InspectHeaders(IWafRequest request, Scan scan)
    {
        foreach (var (name, value) in request.Headers)
        {
            if (scan.Full)
            {
                return;
            }

            if (name.Length == 0 || name[0] == ':' || UninspectedHeaders.Contains(name))
            {
                continue;
            }

            var limited = value.Length > MaxHeaderValueLength ? value[..MaxHeaderValueLength] : value;
            if (string.Equals(name, "Cookie", StringComparison.OrdinalIgnoreCase))
            {
                InspectPairs(limited, ';', RequestLocation.Cookie, scan, ContentCategories, plusIsSpace: false);
                continue;
            }

            if (!IsPlainHeaderName(name))
            {
                InspectValue(name, RequestLocation.Header, name, scan, ContentCategories, plusIsSpace: false);
            }

            InspectValue(limited, RequestLocation.Header, name, scan, HeaderCategories(name), plusIsSpace: false);
        }
    }

    private static AttackCategory[] HeaderCategories(string name) =>
        string.Equals(name, "User-Agent", StringComparison.OrdinalIgnoreCase) ? UserAgentCategories
        : string.Equals(name, "Referer", StringComparison.OrdinalIgnoreCase) || string.Equals(name, "Origin", StringComparison.OrdinalIgnoreCase) ? BrowserUrlHeaderCategories
        : ContentCategories;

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

    /// <summary>
    /// Inspects a single raw value for the given categories (all enabled ones when omitted) at the global sensitivity
    /// level; returns its first finding.
    /// </summary>
    public AttackFinding? InspectValue(string? raw, RequestLocation location, string? name = null, IReadOnlyCollection<AttackCategory>? categories = null, bool plusIsSpace = false)
    {
        var all = _enabled.ToHashSet();
        var scan = new Scan(all, Level(Settings.SensitivityLevel), _logOnly, int.MaxValue);
        InspectValue(raw, location, name, scan, categories ?? [.. all], plusIsSpace);
        return scan.Findings?[0];
    }

    private HashSet<AttackCategory> ActiveCategories(IWafRequest request)
    {
        var active = _enabled.ToHashSet();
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

    /// <summary>
    /// One value: per category its most severe matching signature (one finding per category), then the code checks
    /// (SSRF and remote file inclusion, header injection).
    /// </summary>
    private void InspectValue(
        string? raw, RequestLocation location, string? name, Scan scan, IReadOnlyCollection<AttackCategory> categories, bool plusIsSpace)
    {
        if (string.IsNullOrEmpty(raw) || scan.Full)
        {
            return;
        }

        var active = scan.Active;
        var normalized = InputNormalizer.Normalize(raw, plusIsSpace, out var decoded);
        if (scan.Level.MatchesAny(normalized))
        {
            foreach (var category in categories)
            {
                if (active.Contains(category) && scan.Level.Matchers.TryGetValue(category, out var matcher)
                    && matcher.Match(normalized) is { } hit)
                {
                    scan.Add(new AttackFinding(category, hit.Id, location, name, Snip(normalized, hit.Index, hit.Length), Severity: hit.Severity));
                    if (scan.AtCapacity)
                    {
                        return;
                    }
                }
            }
        }

        var ssrf = active.Contains(AttackCategory.ServerSideRequestForgery) && Includes(categories, AttackCategory.ServerSideRequestForgery);
        var rfi = active.Contains(AttackCategory.RemoteFileInclusion) && Includes(categories, AttackCategory.RemoteFileInclusion);
        if ((ssrf || rfi) && _remoteRequests.Inspect(normalized, name, ssrf, rfi) is { } remote)
        {
            scan.Add(new AttackFinding(remote.Category, remote.Id, location, name, Snip(normalized, remote.Index, remote.Length)));
        }

        if (location != RequestLocation.Body && active.Contains(AttackCategory.HeaderInjection) && Includes(categories, AttackCategory.HeaderInjection)
            && InspectHeaderInjection(decoded, location, name) is { } injection)
        {
            scan.Add(injection);
        }
    }

    /// <summary><c>categories.Contains(category)</c> without the interface call on an array, which runs for every value.</summary>
    private static bool Includes(IReadOnlyCollection<AttackCategory> categories, AttackCategory category) =>
        categories is AttackCategory[] array ? Array.IndexOf(array, category) >= 0 : categories.Contains(category);

    /// <summary>
    /// CRLF / header injection: a line break (also encoded, %0d%0a) followed by a response header or a status line, in
    /// the path, the query, a header or a cookie, where a backend may copy it into its response. Bodies are not
    /// checked: text areas have line breaks and "Location:" lines of their own.
    /// </summary>
    private static AttackFinding? InspectHeaderInjection(string? decoded, RequestLocation location, string? name)
    {
        // Null: the value needed no decoding and has no control characters, so no line break either.
        if (decoded is null || decoded.AsSpan().IndexOfAny('\r', '\n') < 0)
        {
            return null;
        }

        var match = HeaderInjectionPattern().Match(decoded);
        if (!match.Success)
        {
            return null;
        }

        var snippet = Snip(decoded, match.Index, match.Length).Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal);
        return new AttackFinding(AttackCategory.HeaderInjection, HeaderInjectionSignatureId, location, name, snippet.ToLowerInvariant());
    }


    /// <summary>A line break, then a header a response must not get from a visitor, or an HTTP status line.</summary>
    [GeneratedRegex(@"[\r\n][ \t]*(set-cookie|location|content-type|content-length|content-disposition|content-security-policy|refresh|transfer-encoding|access-control-allow-[a-z-]+|x-[a-z0-9-]{1,40})[ \t]*:|[\r\n][ \t]*http/1\.[01]\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HeaderInjectionPattern();

    /// <summary>Inspects <c>name=value</c> pairs (query string, cookies, form bodies): names and values.</summary>
    private void InspectPairs(
        string? raw, char separator, RequestLocation location, Scan scan, IReadOnlyCollection<AttackCategory> categories, bool plusIsSpace)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return;
        }

        foreach (var pair in raw.Split(separator))
        {
            if (scan.Full)
            {
                return;
            }

            var equals = pair.IndexOf('=', StringComparison.Ordinal);
            var rawName = (equals < 0 ? pair : pair[..equals]).Trim();
            var rawValue = equals < 0 ? null : pair[(equals + 1)..];
            var name = InputNormalizer.Normalize(rawName, plusIsSpace);

            InspectValue(rawName, location, name, scan, categories, plusIsSpace);
            InspectValue(rawValue, location, name, scan, categories, plusIsSpace);
        }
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

    private void InspectBody(RequestBody body, int maxBytes, Scan scan)
    {
        var content = BodyContent.Decompress(body.Content, body.ContentEncoding, maxBytes);
        if (!content.IsEmpty)
        {
            InspectContent(content, body.ContentType, null, scan, depth: 0);
        }
    }

    /// <summary>
    /// A body, or a part of a multipart body, by its type: form, JSON, multipart, text and XML as declared; anything
    /// else by what it contains (see <see cref="Inspect(IWafRequest, RequestBody?)"/>). <paramref name="name"/> is the
    /// multipart field it came from.
    /// </summary>
    private void InspectContent(ReadOnlyMemory<byte> content, string? contentType, string? name, Scan scan, int depth)
    {
        var mediaType = BodyContent.MediaType(contentType);
        var charset = BodyContent.Parameter(contentType, "charset");

        if (mediaType == "application/x-www-form-urlencoded")
        {
            InspectPairs(BodyContent.Decode(content.Span, charset), '&', RequestLocation.Body, scan, ContentCategories, plusIsSpace: true);
            return;
        }

        if (mediaType.Contains("json", StringComparison.Ordinal))
        {
            InspectJson(AsUtf8(content, charset), scan);
            return;
        }

        if (mediaType.StartsWith("multipart/", StringComparison.Ordinal) && depth < 2)
        {
            InspectMultipart(content, contentType!, scan, depth);
            return;
        }

        if (mediaType.StartsWith("text/", StringComparison.Ordinal) || mediaType.Contains("xml", StringComparison.Ordinal))
        {
            InspectValue(BodyContent.Decode(content.Span, charset), RequestLocation.Body, name, scan, ContentCategories, plusIsSpace: false);
            return;
        }

        // No type, or one that does not say how to read it (application/octet-stream, image/png, …): read what it is.
        if (BodyContent.DecodeIfText(content.Span, charset) is not { } text)
        {
            return; // binary: not inspected
        }

        switch (BodyContent.Sniff(text))
        {
            case SniffedKind.Json:
                InspectJson(Encoding.UTF8.GetBytes(text), scan);
                break;
            case SniffedKind.Form:
                InspectPairs(text, '&', RequestLocation.Body, scan, ContentCategories, plusIsSpace: true);
                break;
            default:
                InspectValue(text, RequestLocation.Body, name, scan, ContentCategories, plusIsSpace: false);
                break;
        }
    }

    /// <summary>
    /// A multipart body part by part: each field name, each file name (also for an upload a web server would run, see
    /// <see cref="AttackSignatures.UploadScriptFileName"/>), each field value, and the content of each file that is
    /// text. A body that is not well-formed multipart is inspected as text as a whole.
    /// </summary>
    private void InspectMultipart(ReadOnlyMemory<byte> content, string contentType, Scan scan, int depth)
    {
        var parts = MultipartBody.Parse(content, BodyContent.Parameter(contentType, "boundary"));
        if (parts is null)
        {
            InspectValue(BodyContent.Decode(content.Span, null), RequestLocation.Body, null, scan, ContentCategories, plusIsSpace: false);
            return;
        }

        foreach (var part in parts)
        {
            if (scan.Full)
            {
                return;
            }

            var name = part.Name;
            InspectValue(name, RequestLocation.Body, name, scan, ContentCategories, plusIsSpace: false);
            if (part.FileName is { } fileName)
            {
                var before = scan.Count;
                InspectValue(fileName, RequestLocation.Body, name, scan, ContentCategories, plusIsSpace: false);
                if (scan.Count == before && InspectUploadFileName(fileName, name, scan.Active) is { } upload)
                {
                    scan.Add(upload);
                }
            }

            if (!part.HasHeaders)
            {
                InspectValue(BodyContent.Decode(part.Content.Span, null), RequestLocation.Body, null, scan, ContentCategories, plusIsSpace: false);
            }
            else if (part.FileName is not null
                || BodyContent.MediaType(part.ContentType) is var type && (type.Contains("json", StringComparison.Ordinal) || type.StartsWith("multipart/", StringComparison.Ordinal)))
            {
                InspectContent(part.Content, part.ContentType, name, scan, depth + 1);
            }
            else
            {
                InspectValue(BodyContent.Decode(part.Content.Span, BodyContent.Parameter(part.ContentType, "charset")), RequestLocation.Body, name, scan, ContentCategories, plusIsSpace: false);
            }
        }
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
    private void InspectJson(ReadOnlyMemory<byte> json, Scan scan)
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
                    InspectValue(value, RequestLocation.Body, name, scan, ContentCategories, plusIsSpace: false);
                    if (scan.Full)
                    {
                        return;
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
            // Malformed or truncated (size-limited) JSON: inspect it as plain text as well (what was found so far stays).
            InspectValue(Encoding.UTF8.GetString(json.Span), RequestLocation.Body, null, scan, ContentCategories, plusIsSpace: false);
        }
    }

    private static string Snip(string text, int index, int length)
    {
        var start = Math.Max(0, index - 10);
        var end = Math.Min(text.Length, index + Math.Max(length, 1) + 10);
        var snippet = text[start..end];
        return snippet.Length <= MaxSnippetLength ? snippet : snippet[..MaxSnippetLength];
    }

    /// <summary>The findings of one request so far, and what it is inspected with.</summary>
    /// <param name="stopAt">The score at which inspection stops (after the current value); int.MaxValue: never.</param>
    private sealed class Scan(HashSet<AttackCategory> active, LevelMatchers level, HashSet<AttackCategory> logOnly, int stopAt)
    {
        public HashSet<AttackCategory> Active { get; } = active;

        public LevelMatchers Level { get; } = level;

        /// <summary>Null until the first finding: a clean request allocates no list.</summary>
        public List<AttackFinding>? Findings { get; private set; }

        public int Count => Findings?.Count ?? 0;

        /// <summary>The score of the findings that count.</summary>
        public int Score { get; private set; }

        /// <summary><see cref="MaxFindings"/> reached: nothing more is added.</summary>
        public bool AtCapacity => Count >= MaxFindings;

        /// <summary>No further value is inspected: the cap, or the score at which inspection stops, is reached.</summary>
        public bool Full => AtCapacity || Score >= stopAt;

        public void Add(AttackFinding finding)
        {
            if (AtCapacity)
            {
                return;
            }

            var logged = logOnly.Contains(finding.Category);
            (Findings ??= []).Add(logged ? finding with { LogOnly = true } : finding);
            if (!logged)
            {
                Score += finding.Score;
            }
        }
    }

    /// <summary>The signatures of one sensitivity level, for the enabled categories.</summary>
    private sealed class LevelMatchers
    {
        /// <summary>One pattern over every signature (or as few as the regex engine allows): a clean value is scanned once.</summary>
        private readonly IReadOnlyList<Regex> _any;

        public LevelMatchers(int level, HashSet<AttackCategory> enabled)
        {
            var signatures = AttackSignatures.AtLevel(level).Where(s => enabled.Contains(s.Category)).ToList();
            Matchers = signatures.GroupBy(s => s.Category).ToDictionary(g => g.Key, g => new CategoryMatcher([.. g]));
            _any = AttackSignatures.CompileCombined([.. signatures.Select(s => s.Pattern)]);
        }

        public Dictionary<AttackCategory, CategoryMatcher> Matchers { get; }

        public bool MatchesAny(string normalized)
        {
            foreach (var regex in _any)
            {
                if (regex.IsMatch(normalized))
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>All signatures of a category: one combined pattern for the fast check, then attribution.</summary>
    private sealed class CategoryMatcher
    {
        // Compiled on first use (and shared, see AttackSignatures.Compile): only needed once the combined pattern of all
        // signatures matched, which clean traffic never does.
        private readonly Lazy<Regex> _combined;
        private readonly (AttackSignature Signature, Lazy<Regex> Regex)[] _signatures;

        public CategoryMatcher(AttackSignature[] signatures)
        {
            var combined = string.Join('|', signatures.Select(s => $"(?:{s.Pattern})"));
            _combined = new Lazy<Regex>(() => AttackSignatures.Compile(combined));
            _signatures = [.. signatures.Select(s => (s, new Lazy<Regex>(() => AttackSignatures.Compile(s.Pattern))))];
        }

        /// <summary>The most severe matching signature (the first of those, in the order of <see cref="AttackSignatures.All"/>).</summary>
        public (string Id, int Index, int Length, AttackSeverity Severity)? Match(string normalized)
        {
            if (!_combined.Value.IsMatch(normalized))
            {
                return null;
            }

            (string Id, int Index, int Length, AttackSeverity Severity)? best = null;
            foreach (var (signature, regex) in _signatures)
            {
                if (best is { } found && found.Severity >= signature.Severity)
                {
                    continue; // cannot do better
                }

                var match = regex.Value.Match(normalized);
                if (match.Success)
                {
                    best = (signature.Id, match.Index, match.Length, signature.Severity);
                    if (signature.Severity == AttackSeverity.Critical)
                    {
                        break;
                    }
                }
            }

            return best;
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
