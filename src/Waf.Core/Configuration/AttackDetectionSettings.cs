namespace FASoft.Waf.Core.Configuration;

/// <summary>
/// Built-in detection of common attack payloads (SQL injection, XSS, path traversal, command injection,
/// scanner user agents) in the path, query string, every request header (cookie by cookie) and optionally the body.
/// </summary>
public sealed class AttackDetectionSettings
{
    /// <summary>Master switch for all detectors.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Detect SQL injection (e.g. <c>' OR '1'='1</c>, <c>UNION SELECT</c>).</summary>
    public bool SqlInjection { get; set; } = true;

    /// <summary>Detect cross-site scripting (e.g. <c>&lt;script&gt;</c>, <c>onerror=</c>, <c>javascript:</c>).</summary>
    public bool CrossSiteScripting { get; set; } = true;

    /// <summary>Detect path traversal (e.g. <c>../../etc/passwd</c>).</summary>
    public bool PathTraversal { get; set; } = true;

    /// <summary>Detect OS command injection (e.g. <c>; cat /etc/passwd</c>, <c>$(id)</c>).</summary>
    public bool CommandInjection { get; set; } = true;

    /// <summary>Block known attack and scanner tools by User-Agent (e.g. sqlmap, nikto).</summary>
    public bool BadUserAgents { get; set; } = true;

    /// <summary>
    /// Also inspect request bodies (form fields, JSON, multipart forms and uploads, text). On by default since step 63;
    /// a configuration stored before keeps its own value. Routes can override it (<c>Inspection</c> of a route).
    /// </summary>
    public bool InspectBody { get; set; } = true;

    /// <summary>Largest part of a body that is inspected, in bytes (after decompression); see <see cref="WhenBodyTooLarge"/>.</summary>
    public int MaxBodyBytes { get; set; } = DefaultMaxBodyBytes;

    /// <summary>Default for <see cref="MaxBodyBytes"/>: 64 KB.</summary>
    public const int DefaultMaxBodyBytes = 64 * 1024;

    /// <summary>What happens to a body larger than <see cref="MaxBodyBytes"/>. Routes can override it.</summary>
    public BodyTooLargeAction WhenBodyTooLarge { get; set; } = BodyTooLargeAction.InspectFirstPart;

    /// <summary>Places where detection is switched off, e.g. to allow a known false positive.</summary>
    public IList<DetectionExclusion> Exclusions { get; } = [];
}

/// <summary>What happens to a request body larger than the inspection limit.</summary>
public enum BodyTooLargeAction
{
    /// <summary>Inspect the first part (up to the limit) and forward the request; the rest is not inspected.</summary>
    InspectFirstPart,

    /// <summary>Refuse the request with 413: nothing that was not inspected reaches the backend.</summary>
    Refuse,

    /// <summary>Inspect the first part, forward the request and record in the request log that the rest was not inspected.</summary>
    LogOnly,
}

/// <summary>Turns detection off for matching requests, for all or some categories.</summary>
public sealed class DetectionExclusion
{
    /// <summary>Path prefix (whole segments), e.g. <c>/cms/editor</c>. Default <c>/</c>: every path.</summary>
    public string PathPrefix { get; set; } = "/";

    /// <summary>Routes the exclusion applies to. Empty means all routes.</summary>
    public IList<string> Routes { get; } = [];

    /// <summary>Categories to switch off. Empty means all categories.</summary>
    public IList<AttackCategory> Categories { get; } = [];

    /// <summary>Optional note on why the exclusion exists.</summary>
    public string? Reason { get; set; }
}

/// <summary>Kind of attack.</summary>
public enum AttackCategory
{
    SqlInjection,
    CrossSiteScripting,
    PathTraversal,
    CommandInjection,
    BadUserAgent,
}
