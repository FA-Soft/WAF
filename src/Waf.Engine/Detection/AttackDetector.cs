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

    /// <summary>
    /// Findings an exclusion skipped (step 68), with the exclusion's position in
    /// <see cref="AttackDetectionSettings.Exclusions"/>. Every exclusion is reported here only with
    /// <c>explainExclusions</c>; otherwise only the ones that depend on the value (location, name or signature).
    /// </summary>
    public IReadOnlyList<SkippedFinding> Skipped { get; init; } = [];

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

/// <summary>A finding that an exclusion skipped.</summary>
/// <param name="Finding">What was found.</param>
/// <param name="ExclusionIndex">The exclusion's position in <see cref="AttackDetectionSettings.Exclusions"/> (0-based).</param>
public sealed record SkippedFinding(AttackFinding Finding, int ExclusionIndex);

/// <summary>A request body to inspect: its content type, (already size-limited) bytes and Content-Encoding, if any.</summary>
/// <param name="IsTruncated">True when the body is longer than <paramref name="Content"/>: it was read only up to the limit.</param>
/// <param name="Tail">The last bytes of a body larger than the inspection limit (step 84), inspected too; empty otherwise.</param>
public sealed record RequestBody(string? ContentType, ReadOnlyMemory<byte> Content, string? ContentEncoding = null, bool IsTruncated = false, ReadOnlyMemory<byte> Tail = default);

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
        AttackCategory.RemoteFileInclusion, AttackCategory.LdapInjection, AttackCategory.MailInjection, AttackCategory.ServerSideInclude,
        AttackCategory.Custom,
    ];

    /// <summary>The id of the header injection check (a code check, not a regex signature: it needs the line breaks).</summary>
    public const string HeaderInjectionSignatureId = "crlf-header-injection";

    /// <summary>The id of the mail command injection check (step 84; a code check, like header injection: it needs the line breaks).</summary>
    public const string MailInjectionSignatureId = "mail-command-injection";

    /// <summary>How much of the end of a body larger than the inspection limit is inspected too (step 84).</summary>
    public const int TailBytes = 8 * 1024;

    /// <summary>The name a finding in the end of a large body gets.</summary>
    public const string TailName = "(end of body)";

    /// <summary>
    /// Every signature id a finding can have, with its category: the regex signatures, the upload file name check and
    /// the code checks (header injection, SSRF, remote file inclusion). For exclusions by signature (step 68).
    /// </summary>
    public static IReadOnlyDictionary<string, AttackCategory> SignatureIds { get; } =
        AttackSignatures.All.Select(s => (s.Id, s.Category))
            .Append((AttackSignatures.UploadScriptFileName.Id, AttackSignatures.UploadScriptFileName.Category))
            .Append((HeaderInjectionSignatureId, AttackCategory.HeaderInjection))
            .Append((MailInjectionSignatureId, AttackCategory.MailInjection))
            .Append((NewlineCommandSignatureId, AttackCategory.CommandInjection))
            .Concat(new[] { RemoteRequestInspector.CloudMetadataId, RemoteRequestInspector.InternalAddressId, RemoteRequestInspector.BackendAddressId, RemoteRequestInspector.DangerousSchemeId }
                .Select(id => (id, AttackCategory.ServerSideRequestForgery)))
            .Concat(new[] { RemoteRequestInspector.StreamWrapperId, RemoteRequestInspector.RemoteScriptId }.Select(id => (id, AttackCategory.RemoteFileInclusion)))
            .ToDictionary(p => p.Item1, p => p.Item2, StringComparer.Ordinal);

    private static readonly AttackCategory[] UserAgentCategories = [AttackCategory.BadUserAgent, .. ContentCategories];

    /// <summary>What a query string or form is checked for as a whole when an attack in it may have been split at an <c>&amp;</c>.</summary>
    private static readonly AttackCategory[] SplitCategories = [AttackCategory.CommandInjection, AttackCategory.CrossSiteScripting, AttackCategory.LdapInjection];

    /// <summary>
    /// A query string or form body that looks split at an unencoded <c>&amp;</c>: an empty field (<c>&amp;&amp;</c>, as in
    /// <c>cmd=127.0.0.1 &amp;&amp; ls</c>) or a field name no form has (with brackets, quotes, <c>;</c> or <c>&lt;</c>,
    /// as in <c>(&amp;(uid=admin)</c> or <c>&amp;lt;svg…</c>). Then it is also inspected as a whole, for command
    /// injection, cross-site scripting and LDAP injection (step 84), since the parts alone may look harmless.
    /// </summary>
    private void InspectIfSplit(string raw, RequestLocation location, Scan scan)
    {
        if (scan.Full || !raw.Contains('&', StringComparison.Ordinal) || !LooksSplit(raw))
        {
            return;
        }

        InspectValue(raw, location, null, scan, SplitCategories, plusIsSpace: true);
    }

    private static bool LooksSplit(string raw)
    {
        // One pass, no allocation (it runs for every query string): a character in a field name (before its '=') that no
        // form field name has, also percent-encoded (%28 for '(').
        var inName = true;
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (c == '&')
            {
                if (i + 1 < raw.Length && raw[i + 1] == '&')
                {
                    return true; // an empty field: "a && b"
                }

                inName = true;
                continue;
            }

            if (!inName)
            {
                continue;
            }

            if (c == '=')
            {
                inName = false;
                continue;
            }

            if (c == '%' && i + 2 < raw.Length && char.IsAsciiHexDigit(raw[i + 1]) && char.IsAsciiHexDigit(raw[i + 2]))
            {
                c = (char)Convert.ToByte(raw.Substring(i + 1, 2), 16);
                i += 2;
            }

            if (c is '(' or ')' or ';' or '<' or '>' or '"' or '\'' or '#' or '!' or '|' or '*')
            {
                return true;
            }
        }

        return false;
    }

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
        : this(settings, backendHosts, null, null)
    {
    }

    /// <param name="settings">The attack detection settings: also its custom and switched-off signatures (step 69).</param>
    /// <param name="backendHosts">The backends' addresses (route destinations, targets): an SSRF to them is reported as such.</param>
    /// <param name="packSignatures">The signatures of the installed signature pack (step 69), with their test period.</param>
    /// <param name="time">The clock for the test period of pack signatures.</param>
    public AttackDetector(AttackDetectionSettings settings, IEnumerable<string>? backendHosts, IReadOnlyList<PackSignature>? packSignatures, TimeProvider? time)
    {
        ArgumentNullException.ThrowIfNull(settings);

        Settings = settings;
        _time = time ?? TimeProvider.System;
        PackSignatures = packSignatures ?? [];
        _disabled = settings.DisabledSignatures.Count == 0 ? null : new HashSet<string>(settings.DisabledSignatures, StringComparer.Ordinal);
        var entries = SignatureEntries(settings, PackSignatures, _disabled);
        SignatureIdSet = SignatureIds.Keys.Concat(entries.Select(e => e.Signature.Id)).ToHashSet(StringComparer.Ordinal);
        _remoteRequests = new RemoteRequestInspector(backendHosts);
        _globalBodyPolicy = BodyInspectionPolicy.For(settings, null);
        var enabled = settings.Enabled
            ? Enum.GetValues<AttackCategory>().Where(c => settings.ModeOf(c) != DetectionMode.Off).ToHashSet()
            : [];
        _enabled = enabled;
        _logOnly = [.. enabled.Where(c => settings.ModeOf(c) == DetectionMode.LogOnly)];

        _levels = [.. Enumerable.Range(AttackDetectionSettings.MinSensitivityLevel, AttackDetectionSettings.MaxSensitivityLevel)
            .Select(level => new Lazy<LevelMatchers>(() => new LevelMatchers(level, enabled, entries, _time)))];
        _exclusions = [.. settings.Exclusions.Select((e, i) => new CompiledExclusion(e, i))];

        // The global level now, so the first request does not wait for its patterns (a route's other level is compiled
        // when it is first used).
        _ = Level(settings.SensitivityLevel);
    }

    private readonly TimeProvider _time;

    /// <summary>Signatures switched off by id (<see cref="AttackDetectionSettings.DisabledSignatures"/>); null when none.</summary>
    private readonly HashSet<string>? _disabled;

    /// <summary>The signatures of the installed pack this detector uses (step 69).</summary>
    public IReadOnlyList<PackSignature> PackSignatures { get; }

    /// <summary>Every signature id this detector can report: built-in, pack and custom ones (for exclusions by signature).</summary>
    public IReadOnlySet<string> SignatureIdSet { get; }

    /// <summary>
    /// The signatures in use (step 69): the built-in ones that are not switched off, those of the installed pack (not
    /// switched off, not clashing with a built-in id), and the custom ones that are on (with their places).
    /// </summary>
    private static List<SignatureEntry> SignatureEntries(AttackDetectionSettings settings, IReadOnlyList<PackSignature> pack, HashSet<string>? disabled)
    {
        bool On(string id) => disabled is null || !disabled.Contains(id);

        var entries = AttackSignatures.All.Where(s => On(s.Id)).Select(s => new SignatureEntry(s)).ToList();
        var ids = entries.Select(e => e.Signature.Id).ToHashSet(StringComparer.Ordinal);
        entries.AddRange(pack.Where(p => On(p.Signature.Id) && ids.Add(p.Signature.Id)).Select(p => new SignatureEntry(p.Signature) { TestUntil = p.TestUntil }));
        foreach (var custom in settings.CustomSignatures.Where(c => c.Enabled && On(c.Id) && SignaturePatterns.Problem(c.Pattern) is null))
        {
            entries.Add(new SignatureEntry(new AttackSignature(custom.Id, custom.Category, custom.Pattern, custom.Description ?? string.Empty, (AttackSeverity)(int)custom.Severity, custom.Level))
            {
                Locations = custom.Locations.Count == 0 ? null : [.. custom.Locations.Select(CompiledExclusion.LocationOf)],
                HeaderNames = custom.HeaderNames.Count == 0 ? null : [.. custom.HeaderNames.Select(n => n.Trim())],
            });
        }

        return entries;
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
    /// <param name="explainExclusions">
    /// Apply every exclusion finding by finding, so <see cref="DetectionResult.Skipped"/> shows what each one skipped
    /// ("Test a request"). The decision is the same; without it, exclusions that only depend on the request (path,
    /// routes, methods, categories) switch the categories off before inspecting, which is cheaper.
    /// </param>
    /// <param name="graphQl">
    /// A GraphQL request read by its route's endpoint (step 81): its arguments and variables are inspected one by one,
    /// each with its name (<c>login.password</c>), instead of the body (or, for a GET, the query-string parameters that
    /// carry the document), whose GraphQL syntax would otherwise look like an attack.
    /// </param>
    public DetectionResult Analyze(
        IWafRequest request, RequestBody? body, BodyInspectionPolicy policy, bool complete = false, bool explainExclusions = false, GraphQl.GraphQlCheck? graphQl = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(request);

        if (!IsEnabled)
        {
            return DetectionResult.None(policy.Threshold);
        }

        var active = explainExclusions ? _enabled.ToHashSet() : ActiveCategories(request);
        if (active.Count == 0)
        {
            return DetectionResult.None(policy.Threshold);
        }

        var scan = new Scan(active, Level(policy.SensitivityLevel), _logOnly, complete ? int.MaxValue : policy.Threshold, ValueExclusions(request, explainExclusions), _disabled)
        {
            Base64 = policy.InspectBase64 ? Level(AttackDetectionSettings.MinSensitivityLevel) : null,
        };
        InspectValue(request.Path, RequestLocation.Path, null, scan, ContentCategories, plusIsSpace: false);
        var query = graphQl is { FromQueryString: true } ? WithoutGraphQlParameters(request.QueryString) : request.QueryString;
        InspectPairs(query, '&', RequestLocation.QueryString, scan, ContentCategories, plusIsSpace: true);
        InspectIfSplit(query.TrimStart('?'), RequestLocation.QueryString, scan);
        InspectHeaders(request, scan);
        if (graphQl is not null)
        {
            var location = graphQl.FromQueryString ? RequestLocation.QueryString : RequestLocation.Body;
            foreach (var (name, value) in graphQl.Values)
            {
                if (scan.Full || !graphQl.FromQueryString && !policy.InspectBody)
                {
                    break;
                }

                InspectValue(value, location, name, scan, ContentCategories, plusIsSpace: false);
            }
        }
        else if (body is not null && policy.InspectBody && !scan.Full)
        {
            InspectBody(body, policy.MaxBodyBytes, scan);
        }

        var result = scan.Findings is null
            ? DetectionResult.None(policy.Threshold)
            : new DetectionResult(scan.Findings, policy.Threshold, StoppedAtThreshold: !complete && scan.Score >= policy.Threshold);
        return scan.Skipped is null ? result : result with { Skipped = scan.Skipped };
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

            if (string.Equals(name, "Referer", StringComparison.OrdinalIgnoreCase) && limited.IndexOf('?', StringComparison.Ordinal) is var query and >= 0)
            {
                // The query string of the page the visitor came from belongs to that page (?ref=../related): only the path
                // of the URL is checked for path traversal, which browsers resolve before they send it.
                InspectValue(limited, RequestLocation.Header, name, scan, RefererCategories, plusIsSpace: false);
                InspectValue(limited[..query], RequestLocation.Header, name, scan, [AttackCategory.PathTraversal], plusIsSpace: false);
                continue;
            }

            InspectValue(limited, RequestLocation.Header, name, scan, HeaderCategories(name), plusIsSpace: false);
        }
    }

    /// <summary>A Referer with a query string: as Origin, without path traversal (its path is checked on its own).</summary>
    private static readonly AttackCategory[] RefererCategories = [.. BrowserUrlHeaderCategories.Where(c => c != AttackCategory.PathTraversal)];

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
        var scan = new Scan(all, Level(Settings.SensitivityLevel), _logOnly, int.MaxValue, null, _disabled);
        InspectValue(raw, location, name, scan, categories ?? [.. all], plusIsSpace);
        return scan.Findings?[0];
    }

    /// <summary>The enabled categories without those that exclusions depending only on the request switch off.</summary>
    private HashSet<AttackCategory> ActiveCategories(IWafRequest request)
    {
        var active = _enabled.ToHashSet();
        foreach (var exclusion in _exclusions)
        {
            if (!exclusion.IsPerValue && exclusion.Matches(request))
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
    /// The exclusions that are checked finding by finding for this request (those that depend on the value, or all of
    /// them when explaining); null when there are none, so a request without them allocates nothing.
    /// </summary>
    private CompiledExclusion[]? ValueExclusions(IWafRequest request, bool all)
    {
        List<CompiledExclusion>? matching = null;
        foreach (var exclusion in _exclusions)
        {
            if ((all || exclusion.IsPerValue) && exclusion.Matches(request))
            {
                (matching ??= []).Add(exclusion);
            }
        }

        return matching?.ToArray();
    }

    /// <summary>
    /// One value: per category its most severe matching signature (one finding per category), then the code checks
    /// (SSRF and remote file inclusion, header injection). A finding an exclusion skips is recorded as skipped, and the
    /// category's other signatures still get their chance on the value.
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
                    && matcher.Match(normalized, null, location, name) is { } hit)
                {
                    var findingName = scan.NameOf(name);
                    if (!scan.Add(new AttackFinding(category, hit.Id, location, findingName, Snip(normalized, hit.Index, hit.Length), hit.TestMode, hit.Severity))
                        && !scan.AtCapacity)
                    {
                        AddUnexcludedSignature(normalized, matcher, category, location, findingName, scan);
                    }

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
            scan.Add(new AttackFinding(remote.Category, remote.Id, location, scan.NameOf(name), Snip(normalized, remote.Index, remote.Length)));
        }

        // Line breaks: in a body only those encoded once more than the body needs, since text areas have plain ones.
        var breaks = location == RequestLocation.Body ? EncodedLineBreaks(raw, decoded, plusIsSpace) : decoded;
        if (breaks is not null && active.Contains(AttackCategory.HeaderInjection) && Includes(categories, AttackCategory.HeaderInjection)
            && InspectHeaderInjection(breaks, location, name) is { } injection)
        {
            scan.Add(injection with { Name = scan.NameOf(name) });
        }

        if (breaks is not null && active.Contains(AttackCategory.CommandInjection) && Includes(categories, AttackCategory.CommandInjection)
            && InspectNewlineCommand(breaks, location, name) is { } command)
        {
            scan.Add(command with { Name = scan.NameOf(name) });
        }

        // The name is worked out only for a finding: in a JSON body it means reading the JSON up to the value.
        if (active.Contains(AttackCategory.MailInjection) && Includes(categories, AttackCategory.MailInjection)
            && InspectMailInjection(decoded, location, name) is { } mail)
        {
            scan.Add(mail with { Name = scan.NameOf(name) });
        }

        // Step 84: a value that is Base64 of readable text is inspected decoded too, with the signatures of level 1.
        if (scan.Base64 is { } precise && !scan.Full && location != RequestLocation.Cookie
            && !string.Equals(name, "authorization", StringComparison.OrdinalIgnoreCase)
            && Base64Text(location == RequestLocation.Path ? raw.TrimStart('/') : raw) is { } text)
        {
            InspectBase64(text, location, scan.NameOf(name), scan, categories, precise);
        }
    }

    /// <summary>The longest value that is tried as Base64 (characters).</summary>
    private const int MaxBase64Length = 64 * 1024;

    /// <summary>
    /// The text a value holds when it is Base64 (standard or URL-safe, with or without padding, percent-encoded or not)
    /// of readable UTF-8 text: at least 8 characters of the Base64 alphabet, decoding to at least 6 bytes in which no
    /// character is a control character other than tab, line breaks and the null character. Null for anything else: ordinary words, numbers, and
    /// random tokens (session ids, keys), which decode to binary data.
    /// </summary>
    internal static string? Base64Text(string raw)
    {
        // Every value goes through here: the checks before decoding allocate nothing, and most values fail them (a
        // space, a dot, a ':' or a '=' in the middle is not Base64).
        if (raw.Length is < 8 or > MaxBase64Length * 3)
        {
            return null;
        }

        var text = raw.AsSpan().Trim();
        string? percentDecoded = null;
        if (text.Contains('%'))
        {
            percentDecoded = InputNormalizer.PercentDecode(text.ToString());
            text = percentDecoded.AsSpan().Trim();
        }

        if (text.Length is < 8 or > MaxBase64Length)
        {
            return null;
        }

        var padding = 0;
        var digitsOrSymbols = false;
        var upper = false;
        foreach (var c in text)
        {
            if (c == '=')
            {
                if (++padding > 2)
                {
                    return null;
                }

                continue;
            }

            if (padding > 0 || !(char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '-' or '_'))
            {
                return null; // '=' only at the end
            }

            digitsOrSymbols |= !char.IsAsciiLetter(c);
            upper |= char.IsAsciiLetterUpper(c);
        }

        if (!digitsOrSymbols && !upper)
        {
            return null; // a word in lower case
        }

        var length = text.Length - padding;
        if (length % 4 == 1)
        {
            return null;
        }

        var padded = length + (4 - length % 4) % 4;
        Span<char> chars = padded <= 1024 ? stackalloc char[padded] : new char[padded];
        for (var i = 0; i < length; i++)
        {
            chars[i] = text[i] switch { '-' => '+', '_' => '/', var c => c };
        }

        chars[length..].Fill('=');
        Span<byte> bytes = padded <= 1024 ? stackalloc byte[padded / 4 * 3] : new byte[padded / 4 * 3];
        if (!Convert.TryFromBase64Chars(chars, bytes, out var written) || written < 6)
        {
            return null;
        }

        // Readable text only. A null byte or two is allowed (scr\0ipt: an attack signal of its own); more means binary
        // data, such as the A's of padding, which decode to zeros.
        var decoded = bytes[..written];
        var nulls = 0;
        foreach (var b in decoded)
        {
            if (b == 0 && ++nulls > 2 || b < 0x20 && b is not ((byte)'\t' or (byte)'\r' or (byte)'\n' or 0) || b == 0x7F)
            {
                return null;
            }
        }

        return System.Text.Unicode.Utf8.IsValid(decoded) ? Encoding.UTF8.GetString(decoded) : null;
    }

    /// <summary>The decoded text of a Base64 value, with the precise signatures (level 1) and the line-break checks.</summary>
    private static void InspectBase64(string text, RequestLocation location, string? name, Scan scan, IReadOnlyCollection<AttackCategory> categories, LevelMatchers precise)
    {
        var normalized = InputNormalizer.Normalize(text, plusIsSpace: false, out var decoded);
        if (precise.MatchesAny(normalized))
        {
            foreach (var category in categories)
            {
                if (scan.Active.Contains(category) && precise.Matchers.TryGetValue(category, out var matcher)
                    && matcher.Match(normalized, s => scan.IsExcluded(category, s.Id, location, name), location, name) is { } hit)
                {
                    scan.Add(new AttackFinding(category, hit.Id, location, name, "base64: " + Snip(normalized, hit.Index, hit.Length), hit.TestMode, hit.Severity));
                    if (scan.AtCapacity)
                    {
                        return;
                    }
                }
            }
        }

        if (scan.Active.Contains(AttackCategory.MailInjection) && Includes(categories, AttackCategory.MailInjection)
            && InspectMailInjection(decoded ?? text, location, name) is { } mail)
        {
            scan.Add(mail with { Snippet = "base64: " + mail.Snippet });
        }
    }

    /// <summary>
    /// Mail (SMTP or IMAP) command injection (step 84): a line break followed by <c>RCPT TO:</c> or <c>MAIL FROM:</c>, a
    /// tagged IMAP command (<c>V100 CAPABILITY</c>), <c>HELO</c>/<c>EHLO</c> with a host name, or, at the start of the value
    /// or of a path segment, an SMTP command alone on its line (<c>QUIT</c>, <c>RSET</c>). Checked everywhere, bodies too (contact forms send mail), on the decoded value with its
    /// line breaks.
    /// </summary>
    private static AttackFinding? InspectMailInjection(string? decoded, RequestLocation location, string? name)
    {
        if (decoded is null || decoded.AsSpan().IndexOfAny('\r', '\n') < 0)
        {
            return null;
        }

        var match = MailInjectionPattern().Match(decoded);
        if (!match.Success)
        {
            return null;
        }

        var snippet = Snip(decoded, match.Index, match.Length).Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal);
        return new AttackFinding(AttackCategory.MailInjection, MailInjectionSignatureId, location, name, snippet.ToLowerInvariant());
    }

    [GeneratedRegex(@"[\r\n][ \t]*(rcpt[ \t]+to|mail[ \t]+from)[ \t]*:|[\r\n][ \t]*[a-z]{1,3}\d{1,5}[ \t]+(capability|fetch|login|select|examine|logout|append|store|uid|authenticate|starttls|lsub|status|copy)\b|(^|/)[ \t]*[\r\n]+[ \t]*(quit|rset|noop|helo|ehlo|vrfy|expn|starttls|data)[ \t]*(\r|\n|$)|[\r\n][ \t]*(helo|ehlo)[ \t]+[a-z0-9.-]+[ \t]*(\r|\n|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MailInjectionPattern();

    /// <summary>
    /// After an exclusion skipped the best signature of a category on a value: the category's best signature that is not
    /// excluded there, if any. A method of its own, so the lambda's closure is only made in that case, not for every value.
    /// </summary>
    private static void AddUnexcludedSignature(string normalized, CategoryMatcher matcher, AttackCategory category, RequestLocation location, string? name, Scan scan)
    {
        if (matcher.Match(normalized, s => scan.IsExcluded(category, s.Id, location, name), location, name) is { } other)
        {
            scan.Add(new AttackFinding(category, other.Id, location, name, Snip(normalized, other.Index, other.Length), other.TestMode, other.Severity));
        }
    }

    /// <summary><c>categories.Contains(category)</c> without the interface call on an array, which runs for every value.</summary>
    private static bool Includes(IReadOnlyCollection<AttackCategory> categories, AttackCategory category) =>
        categories is AttackCategory[] array ? Array.IndexOf(array, category) >= 0 : categories.Contains(category);

    /// <summary>
    /// The decoded body value with only the line breaks that were encoded once more than the body format needs: plain
    /// line breaks (a text area in JSON or multipart) and, in a form, one level of <c>%0D%0A</c> are left out. Null when
    /// none remain. <c>%250A</c> in a form or <c>%0A</c> in JSON is how an attack gets a line break past a filter; a
    /// visitor's text never looks like that (steps 84+).
    /// </summary>
    private static string? EncodedLineBreaks(string raw, string? decoded, bool form)
    {
        if (decoded is null || decoded.AsSpan().IndexOfAny('\r', '\n') < 0)
        {
            return null;
        }

        var text = raw.Replace('\r', ' ').Replace('\n', ' ');
        if (form)
        {
            text = FormLineBreak().Replace(text, " ");
        }

        var deeper = InputNormalizer.Decode(text, form);
        return deeper.AsSpan().IndexOfAny('\r', '\n') >= 0 ? deeper : null;
    }

    /// <summary>A line break as a form encodes it: <c>%0D</c> or <c>%0A</c>.</summary>
    [GeneratedRegex("%0[ad]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FormLineBreak();

    /// <summary>The id of the line-break command check (a code check, like header injection: it needs the line breaks).</summary>
    public const string NewlineCommandSignatureId = "cmd-newline-command";

    /// <summary>
    /// Command injection through a line break, which a shell reads as the end of a command: a line that starts with a
    /// shell command with options (<c>%0a ping -i 30 …</c>) or that holds only a command that prints something about the
    /// system (<c>%0Aid%0A</c>, <c>%0A/usr/bin/id</c>). On the decoded value, since normalizing turns line breaks into spaces.
    /// </summary>
    private static AttackFinding? InspectNewlineCommand(string decoded, RequestLocation location, string? name)
    {
        if (decoded.AsSpan().IndexOfAny('\r', '\n') < 0)
        {
            return null;
        }

        var match = NewlineCommandPattern().Match(decoded);
        if (!match.Success)
        {
            return null;
        }

        var snippet = Snip(decoded, match.Index, match.Length).Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal);
        return new AttackFinding(AttackCategory.CommandInjection, NewlineCommandSignatureId, location, name, snippet.ToLowerInvariant());
    }

    [GeneratedRegex(@"[\r\n][ \t]*(/(usr/)?s?bin/[a-z]+|wget|curl|nc|ncat|netcat|bash|zsh|ksh|sh|powershell|pwsh|python[23]?|perl|ruby|certutil|whoami|uname|ifconfig|ipconfig|nslookup|netstat|cat|ls|id|echo|ping|rm|chmod|kill)[ \t]+-{1,2}[a-z]|[\r\n][ \t]*(/(usr/)?s?bin/[a-z]+|id|pwd|ls|whoami|uname|ifconfig|ipconfig|netstat|hostname)[ \t]*([\r\n;|&`]|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NewlineCommandPattern();

    /// <summary>
    /// CRLF / header injection: a line break (also encoded, %0d%0a) followed by a response header or a status line, in
    /// the path, the query, a header or a cookie, where a backend may copy it into its response. In a body only a line
    /// break encoded once more than the body needs (<see cref="EncodedLineBreaks"/>): text areas have plain line breaks
    /// and "Location:" lines of their own.
    /// </summary>
    private static AttackFinding? InspectHeaderInjection(string? decoded, RequestLocation location, string? name)
    {
        // Null: the value needed no decoding and has no control characters, so no line break either.
        if (decoded is null)
        {
            return null;
        }

        // U+560A and U+560D (嘊, 嘍) become a line feed and a carriage return in servers that keep the low byte of a
        // character (Node.js writing headers as Latin-1): a CRLF that a filter does not see (step 84).
        if (decoded.AsSpan().IndexOfAny('嘊', '嘍') >= 0)
        {
            decoded = decoded.Replace('嘊', '\n').Replace('嘍', '\r');
        }

        if (decoded.AsSpan().IndexOfAny('\r', '\n') < 0)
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
    /// <summary>A query string without the parameters a GraphQL GET request carries its document in.</summary>
    private static string WithoutGraphQlParameters(string queryString) =>
        string.Join('&', queryString.Split('&').Where(pair =>
        {
            var equals = pair.IndexOf('=', StringComparison.Ordinal);
            var name = Uri.UnescapeDataString((equals < 0 ? pair : pair[..equals]).Replace('+', ' '));
            return !GraphQl.GraphQlCheck.QueryParameters.Contains(name);
        }));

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

        // Step 84: the end of a body larger than the limit, so padding the start does not hide an attack at the end.
        if (!body.Tail.IsEmpty && string.IsNullOrWhiteSpace(body.ContentEncoding) && !scan.Full)
        {
            var text = BodyContent.Decode(body.Tail.Span, BodyContent.Parameter(body.ContentType, "charset"));
            if (BodyContent.MediaType(body.ContentType) == "application/x-www-form-urlencoded")
            {
                InspectPairs(text, '&', RequestLocation.Body, scan, ContentCategories, plusIsSpace: true);
            }
            else
            {
                InspectValue(text, RequestLocation.Body, TailName, scan, ContentCategories, plusIsSpace: false);
            }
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
            var form = BodyContent.Decode(content.Span, charset);
            InspectPairs(form, '&', RequestLocation.Body, scan, ContentCategories, plusIsSpace: true);
            InspectIfSplit(form, RequestLocation.Body, scan);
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
            var declared = BodyContent.Decode(content.Span, charset);
            InspectValue(BodyContent.IsUtf7Xml(declared) ? BodyContent.DecodeUtf7(declared) : declared, RequestLocation.Body, name, scan, ContentCategories, plusIsSpace: false);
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
        var reader = new Utf8JsonReader(json.Span, JsonOptions);

        // Findings name a value by its JSON path (items[3].description). The path is only worked out for a finding (see
        // JsonPathAt): tracking it on every token made clean JSON bodies 8% slower. The value is inspected with its own
        // property name (for the SSRF parameter names).
        string? property = null;
        scan.Json = json;
        try
        {
            while (reader.Read())
            {
                if (reader.TokenType is JsonTokenType.PropertyName or JsonTokenType.String)
                {
                    var value = reader.GetString();
                    var isValue = reader.TokenType == JsonTokenType.String;
                    scan.JsonOffset = isValue ? reader.TokenStartIndex : -1;
                    InspectValue(value, RequestLocation.Body, isValue ? property : null, scan, ContentCategories, plusIsSpace: false);
                    if (scan.Full)
                    {
                        return;
                    }

                    if (!isValue)
                    {
                        property = value;
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Malformed or truncated (size-limited) JSON: inspect it as plain text as well (what was found so far stays).
            scan.JsonOffset = -1;
            InspectValue(Encoding.UTF8.GetString(json.Span), RequestLocation.Body, null, scan, ContentCategories, plusIsSpace: false);
        }
        finally
        {
            scan.JsonOffset = -1;
        }
    }

    private static readonly JsonReaderOptions JsonOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        MaxDepth = 64,
    };

    /// <summary>The path of the string value that starts at <paramref name="offset"/> (<c>items[3].description</c>); null if none.</summary>
    private static string? JsonPathAt(ReadOnlyMemory<byte> json, long offset)
    {
        var reader = new Utf8JsonReader(json.Span, JsonOptions);
        var path = new JsonPath();
        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject or JsonTokenType.StartArray:
                        path.Enter(reader.TokenType == JsonTokenType.StartArray);
                        break;
                    case JsonTokenType.EndObject or JsonTokenType.EndArray:
                        path.Leave();
                        break;
                    case JsonTokenType.PropertyName:
                        path.Property(reader.GetString());
                        break;
                    default:
                        path.Value();
                        if (reader.TokenStartIndex == offset)
                        {
                            return path.ToString();
                        }

                        break;
                }
            }
        }
        catch (JsonException)
        {
            // Truncated: the value was before the end, so this is not reached; nothing to name otherwise.
        }

        return null;
    }

    /// <summary>The position of a JSON reader as a path: <c>items[3].description</c>. Kept cheap: it moves on every token.</summary>
    private sealed class JsonPath
    {
        private Frame[] _frames = new Frame[8];
        private int _count;

        /// <summary>The nearest property name (for a string in an array, that of the array): the value's own name.</summary>
        public string? Leaf => _count == 0 ? null : _frames[_count - 1].Leaf;

        /// <summary>A value starts (in an array: the next element).</summary>
        public void Value()
        {
            if (_count > 0 && _frames[_count - 1].IsArray)
            {
                _frames[_count - 1].Index++;
            }
        }

        public void Enter(bool isArray)
        {
            Value();
            if (_count == _frames.Length)
            {
                Array.Resize(ref _frames, _count * 2);
            }

            // An array's values are named by the property that holds the array.
            _frames[_count] = new Frame { IsArray = isArray, Index = -1, Leaf = isArray ? Leaf : null };
            _count++;
        }

        public void Leave()
        {
            if (_count > 0)
            {
                _count--;
            }
        }

        public void Property(string? name)
        {
            if (_count > 0 && !_frames[_count - 1].IsArray)
            {
                _frames[_count - 1].Leaf = name;
            }
        }

        public override string ToString()
        {
            var text = new StringBuilder();
            for (var i = 0; i < _count; i++)
            {
                ref var frame = ref _frames[i];
                if (frame.IsArray)
                {
                    text.Append('[').Append(Math.Max(frame.Index, 0).ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(']');
                }
                else if (frame.Leaf is not null)
                {
                    if (text.Length > 0)
                    {
                        text.Append('.');
                    }

                    text.Append(frame.Leaf);
                }
            }

            return text.ToString();
        }

        /// <summary>An object (Leaf: its current property) or an array (Index: its current element).</summary>
        private struct Frame
        {
            public bool IsArray;
            public int Index;
            public string? Leaf;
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
    /// <param name="exclusions">Exclusions checked finding by finding; null when there are none.</param>
    /// <param name="disabled">Signature ids switched off (also the code checks'); null when none.</param>
    private sealed class Scan(HashSet<AttackCategory> active, LevelMatchers level, HashSet<AttackCategory> logOnly, int stopAt, CompiledExclusion[]? exclusions, HashSet<string>? disabled)
    {
        public HashSet<AttackCategory> Active { get; } = active;

        /// <summary>The precise signatures for the text of Base64 values (step 84); null when they are not decoded.</summary>
        public LevelMatchers? Base64 { get; init; }

        /// <summary>The JSON body being read.</summary>
        public ReadOnlyMemory<byte> Json { get; set; }

        /// <summary>Where the string value being inspected starts in <see cref="Json"/>; -1 outside a JSON value.</summary>
        public long JsonOffset { get; set; } = -1;

        /// <summary>Findings an exclusion skipped; null until the first.</summary>
        public List<SkippedFinding>? Skipped { get; private set; }

        /// <summary>The name a finding gets: its JSON path inside a JSON body, otherwise <paramref name="name"/>.</summary>
        public string? NameOf(string? name) => JsonOffset >= 0 ? JsonPathAt(Json, JsonOffset) ?? name : name;

        /// <summary>True when an exclusion skips this signature for a value here.</summary>
        public bool IsExcluded(AttackCategory category, string signatureId, RequestLocation location, string? name) =>
            Exclusion(category, signatureId, location, name) is not null;

        private CompiledExclusion? Exclusion(AttackCategory category, string signatureId, RequestLocation location, string? name)
        {
            if (exclusions is null)
            {
                return null;
            }

            foreach (var exclusion in exclusions)
            {
                if (exclusion.Excludes(category, signatureId, location, name))
                {
                    return exclusion;
                }
            }

            return null;
        }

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

        /// <summary>Adds a finding; false when an exclusion skips it (then it is recorded as skipped) or the cap is reached.</summary>
        public bool Add(AttackFinding finding)
        {
            if (AtCapacity || (disabled is not null && disabled.Contains(finding.SignatureId)))
            {
                return false;
            }

            if (Exclusion(finding.Category, finding.SignatureId, finding.Location, finding.Name) is { } exclusion)
            {
                (Skipped ??= []).Add(new SkippedFinding(finding, exclusion.Index));
                return false;
            }

            // A category in "log only" mode, or a pack signature in its test period (already marked).
            var logged = finding.LogOnly || logOnly.Contains(finding.Category);
            (Findings ??= []).Add(logged && !finding.LogOnly ? finding with { LogOnly = true } : finding);
            if (!logged)
            {
                Score += finding.Score;
            }

            return true;
        }
    }

    /// <summary>A signature in use, with where it applies (custom signatures) and its test period (pack signatures).</summary>
    private sealed record SignatureEntry(AttackSignature Signature)
    {
        /// <summary>Only in these parts of the request; null: everywhere.</summary>
        public HashSet<RequestLocation>? Locations { get; init; }

        /// <summary>Only in these headers (patterns with *); null: every header.</summary>
        public string[]? HeaderNames { get; init; }

        /// <summary>Until when it only logs; null: it blocks.</summary>
        public DateTimeOffset? TestUntil { get; init; }

        public bool AppliesTo(RequestLocation location, string? name) =>
            (Locations is null || Locations.Contains(location))
            && (HeaderNames is null || (location == RequestLocation.Header && name is not null && HeaderNames.Any(h => CompiledExclusion.Glob(h, name))));
    }

    /// <summary>The signatures of one sensitivity level, for the enabled categories.</summary>
    private sealed class LevelMatchers
    {
        /// <summary>One pattern over every signature (or as few as the regex engine allows): a clean value is scanned once.</summary>
        private readonly IReadOnlyList<Regex> _any;

        public LevelMatchers(int level, HashSet<AttackCategory> enabled, IReadOnlyList<SignatureEntry> entries, TimeProvider time)
        {
            var signatures = entries.Where(e => e.Signature.Level <= level && enabled.Contains(e.Signature.Category)).ToList();
            Matchers = signatures.GroupBy(s => s.Signature.Category).ToDictionary(g => g.Key, g => new CategoryMatcher([.. g], time));
            _any = AttackSignatures.CompileCombined([.. signatures.Select(s => s.Signature.Pattern)]);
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
        private readonly (SignatureEntry Entry, Lazy<Regex> Regex)[] _signatures;
        private readonly TimeProvider _time;

        /// <summary>True when every signature applies everywhere (all but custom ones with places): no per-value check.</summary>
        private readonly bool _everywhere;

        public CategoryMatcher(SignatureEntry[] signatures, TimeProvider time)
        {
            var combined = string.Join('|', signatures.Select(s => $"(?:{s.Signature.Pattern})"));
            _combined = new Lazy<Regex>(() => AttackSignatures.Compile(combined));
            _signatures = [.. signatures.Select(s => (s, new Lazy<Regex>(() => AttackSignatures.Compile(s.Signature.Pattern))))];
            _time = time;
            _everywhere = signatures.All(s => s.Locations is null && s.HeaderNames is null);
        }

        /// <summary>
        /// The most severe matching signature (the first of those, in the order of <see cref="AttackSignatures.All"/>,
        /// then pack, then custom), leaving out the signatures <paramref name="skip"/> says to and those that do not
        /// apply at <paramref name="location"/> / <paramref name="name"/>. TestMode: a pack signature in its test period.
        /// </summary>
        public (string Id, int Index, int Length, AttackSeverity Severity, bool TestMode)? Match(
            string normalized, Func<AttackSignature, bool>? skip, RequestLocation location, string? name)
        {
            if (!_combined.Value.IsMatch(normalized))
            {
                return null;
            }

            (string Id, int Index, int Length, AttackSeverity Severity, bool TestMode)? best = null;
            foreach (var (entry, regex) in _signatures)
            {
                var signature = entry.Signature;
                if ((best is { } found && found.Severity >= signature.Severity) || (skip is not null && skip(signature))
                    || (!_everywhere && !entry.AppliesTo(location, name)))
                {
                    continue; // cannot do better, excluded, or not here
                }

                var match = regex.Value.Match(normalized);
                while (match.Success && !AttackSignatures.Confirms(signature.Id, normalized, match))
                {
                    match = match.NextMatch(); // a harmless shape of this signature: try its next match
                }

                if (match.Success)
                {
                    var testMode = entry.TestUntil is { } until && _time.GetUtcNow() < until;
                    best = (signature.Id, match.Index, match.Length, signature.Severity, testMode);
                    if (signature.Severity == AttackSeverity.Critical)
                    {
                        break;
                    }
                }
            }

            return best;
        }
    }

    /// <summary>An exclusion ready to match: the request part (path, routes, methods), then per finding.</summary>
    private sealed class CompiledExclusion(DetectionExclusion exclusion, int index)
    {
        private readonly string _prefix = exclusion.PathPrefix.TrimEnd('/');
        private readonly HashSet<string>? _routes = exclusion.Routes.Count == 0 ? null : new HashSet<string>(exclusion.Routes, StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string>? _methods = exclusion.Methods.Count == 0 ? null : new HashSet<string>(exclusion.Methods, StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<RequestLocation>? _locations = exclusion.Locations.Count == 0 ? null : [.. exclusion.Locations.Select(LocationOf)];
        private readonly string[]? _names = exclusion.Names.Count == 0 ? null : [.. exclusion.Names.Select(n => n.Trim())];
        private readonly HashSet<string>? _signatures = exclusion.SignatureIds.Count == 0 ? null : new HashSet<string>(exclusion.SignatureIds, StringComparer.OrdinalIgnoreCase);

        /// <summary>Its position in the settings.</summary>
        public int Index { get; } = index;

        /// <summary>It depends on the value: checked finding by finding, not for the request as a whole.</summary>
        public bool IsPerValue { get; } = exclusion.IsPerValue;

        public HashSet<AttackCategory>? Categories { get; } = exclusion.Categories.Count == 0 ? null : [.. exclusion.Categories];

        /// <summary>True when this exclusion skips a finding of <paramref name="category"/> by that signature, there.</summary>
        public bool Excludes(AttackCategory category, string signatureId, RequestLocation location, string? name) =>
            (Categories is null || Categories.Contains(category))
            && (_signatures is null || _signatures.Contains(signatureId))
            && (_locations is null || _locations.Contains(location))
            && (_names is null || (name is not null && _names.Any(pattern => Glob(pattern, name))));

        public bool Matches(IWafRequest request)
        {
            if (_routes is not null && (request.RouteName is null || !_routes.Contains(request.RouteName)))
            {
                return false;
            }

            if (_methods is not null && !_methods.Contains(request.Method))
            {
                return false;
            }

            var path = request.Path;
            return _prefix.Length == 0
                || (path.StartsWith(_prefix, StringComparison.OrdinalIgnoreCase)
                    && (path.Length == _prefix.Length || path[_prefix.Length] == '/'));
        }

        internal static RequestLocation LocationOf(ExclusionLocation location) => location switch
        {
            ExclusionLocation.Path => RequestLocation.Path,
            ExclusionLocation.Query => RequestLocation.QueryString,
            ExclusionLocation.Header => RequestLocation.Header,
            ExclusionLocation.Cookie => RequestLocation.Cookie,
            _ => RequestLocation.Body,
        };

        /// <summary><paramref name="text"/> matches <paramref name="pattern"/>, where <c>*</c> stands for any text; case-insensitive.</summary>
        internal static bool Glob(string pattern, string text)
        {
            int p = 0, t = 0, star = -1, mark = 0;
            while (t < text.Length)
            {
                if (p < pattern.Length && pattern[p] != '*' && char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(text[t]))
                {
                    p++;
                    t++;
                }
                else if (p < pattern.Length && pattern[p] == '*')
                {
                    star = p++;
                    mark = t;
                }
                else if (star >= 0)
                {
                    p = star + 1;
                    t = ++mark;
                }
                else
                {
                    return false;
                }
            }

            while (p < pattern.Length && pattern[p] == '*')
            {
                p++;
            }

            return p == pattern.Length;
        }
    }

    /// <summary>For tests: <paramref name="text"/> matches the exclusion name <paramref name="pattern"/>.</summary>
    internal static bool NameMatches(string pattern, string text) => CompiledExclusion.Glob(pattern, text);
}
