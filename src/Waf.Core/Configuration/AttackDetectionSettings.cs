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

    // The categories added in step 64 have a mode instead of a switch: an installation from before starts them in
    // "log only" (see GatewayConfiguration.Upgrade), a new one blocks.

    /// <summary>Log4Shell and other JNDI lookups (<c>${jndi:ldap://…}</c>, also obfuscated).</summary>
    public DetectionMode JndiInjection { get; set; } = DetectionMode.Block;

    /// <summary>Server-side template injection (<c>{{7*7}}</c>, <c>__class__</c>, <c>${…getClass()}</c>).</summary>
    public DetectionMode TemplateInjection { get; set; } = DetectionMode.Block;

    /// <summary>NoSQL (MongoDB) operator injection (<c>user[$ne]=</c>, <c>{"$where": …}</c>).</summary>
    public DetectionMode NoSqlInjection { get; set; } = DetectionMode.Block;

    /// <summary>CRLF / header injection: a line break followed by a header (<c>%0d%0aSet-Cookie:</c>).</summary>
    public DetectionMode HeaderInjection { get; set; } = DetectionMode.Block;

    /// <summary>XML external entities and XInclude (<c>&lt;!ENTITY x SYSTEM "file:///etc/passwd"&gt;</c>).</summary>
    public DetectionMode XmlExternalEntity { get; set; } = DetectionMode.Block;

    /// <summary>Serialized objects and gadget types (Java, .NET, PHP, YAML, Node).</summary>
    public DetectionMode Deserialization { get; set; } = DetectionMode.Block;

    /// <summary>Server-side request forgery: URLs to cloud metadata, internal addresses or the backends, dangerous schemes (step 65).</summary>
    public DetectionMode ServerSideRequestForgery { get; set; } = DetectionMode.Block;

    /// <summary>Remote file inclusion: PHP stream wrappers, remote scripts in include-like parameters (step 65).</summary>
    public DetectionMode RemoteFileInclusion { get; set; } = DetectionMode.Block;

    /// <summary>LDAP injection: filters that widen or break out of a directory search (<c>*)(|(uid=*</c>, <c>(&amp;(uid=admin)</c>) (step 84).</summary>
    public DetectionMode LdapInjection { get; set; } = DetectionMode.Block;

    /// <summary>Mail (SMTP/IMAP) command injection: a line break followed by <c>RCPT TO:</c>, <c>QUIT</c> or an IMAP command (step 84).</summary>
    public DetectionMode MailInjection { get; set; } = DetectionMode.Block;

    /// <summary>Server-side includes: <c>&lt;!--#exec</c>, <c>&lt;!--#include</c> and the other SSI directives (step 84).</summary>
    public DetectionMode ServerSideInclude { get; set; } = DetectionMode.Block;

    /// <summary>
    /// Also decode values that are Base64 of readable text and inspect that text, with the precise signatures of level 1
    /// only (step 84). Routes can override it.
    /// </summary>
    public bool InspectBase64 { get; set; } = true;

    /// <summary>The mode of a category: <see cref="DetectionMode.Block"/> or <see cref="DetectionMode.Off"/> for the switches.</summary>
    public DetectionMode ModeOf(AttackCategory category) => category switch
    {
        AttackCategory.SqlInjection => SqlInjection ? DetectionMode.Block : DetectionMode.Off,
        AttackCategory.CrossSiteScripting => CrossSiteScripting ? DetectionMode.Block : DetectionMode.Off,
        AttackCategory.PathTraversal => PathTraversal ? DetectionMode.Block : DetectionMode.Off,
        AttackCategory.CommandInjection => CommandInjection ? DetectionMode.Block : DetectionMode.Off,
        AttackCategory.BadUserAgent => BadUserAgents ? DetectionMode.Block : DetectionMode.Off,
        AttackCategory.JndiInjection => JndiInjection,
        AttackCategory.TemplateInjection => TemplateInjection,
        AttackCategory.NoSqlInjection => NoSqlInjection,
        AttackCategory.HeaderInjection => HeaderInjection,
        AttackCategory.XmlExternalEntity => XmlExternalEntity,
        AttackCategory.Deserialization => Deserialization,
        AttackCategory.ServerSideRequestForgery => ServerSideRequestForgery,
        AttackCategory.RemoteFileInclusion => RemoteFileInclusion,
        AttackCategory.LdapInjection => LdapInjection,
        AttackCategory.MailInjection => MailInjection,
        AttackCategory.ServerSideInclude => ServerSideInclude,
        AttackCategory.Custom => DetectionMode.Block, // custom and pack signatures: each has its own on/off
        _ => DetectionMode.Off,
    };

    /// <summary>The categories that have a <see cref="DetectionMode"/> (added in step 64).</summary>
    public static IReadOnlyList<AttackCategory> ModeCategories { get; } =
    [
        AttackCategory.JndiInjection, AttackCategory.TemplateInjection, AttackCategory.NoSqlInjection,
        AttackCategory.HeaderInjection, AttackCategory.XmlExternalEntity, AttackCategory.Deserialization,
        AttackCategory.ServerSideRequestForgery, AttackCategory.RemoteFileInclusion,
        AttackCategory.LdapInjection, AttackCategory.MailInjection, AttackCategory.ServerSideInclude,
    ];

    /// <summary>
    /// The configuration schema version that introduced a category with a mode: a configuration of an older version
    /// gets it in "log only" when it is upgraded (see GatewayConfiguration.Upgrade).
    /// </summary>
    public static int AddedInSchemaVersion(AttackCategory category) => category switch
    {
        AttackCategory.ServerSideRequestForgery or AttackCategory.RemoteFileInclusion => 3, // step 65
        AttackCategory.LdapInjection or AttackCategory.MailInjection or AttackCategory.ServerSideInclude => 4, // step 84
        _ => 2,                                                                              // step 64
    };

    /// <summary>Sets the mode of one of <see cref="ModeCategories"/>.</summary>
    public void SetMode(AttackCategory category, DetectionMode mode)
    {
        switch (category)
        {
            case AttackCategory.JndiInjection: JndiInjection = mode; break;
            case AttackCategory.TemplateInjection: TemplateInjection = mode; break;
            case AttackCategory.NoSqlInjection: NoSqlInjection = mode; break;
            case AttackCategory.HeaderInjection: HeaderInjection = mode; break;
            case AttackCategory.XmlExternalEntity: XmlExternalEntity = mode; break;
            case AttackCategory.Deserialization: Deserialization = mode; break;
            case AttackCategory.ServerSideRequestForgery: ServerSideRequestForgery = mode; break;
            case AttackCategory.RemoteFileInclusion: RemoteFileInclusion = mode; break;
            case AttackCategory.LdapInjection: LdapInjection = mode; break;
            case AttackCategory.MailInjection: MailInjection = mode; break;
            case AttackCategory.ServerSideInclude: ServerSideInclude = mode; break;
            default: throw new ArgumentOutOfRangeException(nameof(category), category, "This category is switched on or off, it has no mode.");
        }
    }

    /// <summary>
    /// Also inspect request bodies (form fields, JSON, multipart forms and uploads, text). On by default since step 63;
    /// a configuration stored before keeps its own value. Routes can override it (<c>Inspection</c> of a route).
    /// </summary>
    public bool InspectBody { get; set; } = true;

    /// <summary>
    /// Anomaly score at which a request is blocked (step 67): every finding adds the score of its signature's severity
    /// (critical 5, error 4, warning 3, notice 2). With the default of 5 one critical finding blocks, as before. Findings
    /// of a category in "log only" mode, and all findings in detection-only mode, are logged and do not count. Routes
    /// can override it.
    /// </summary>
    public int Threshold { get; set; } = DefaultThreshold;

    /// <summary>
    /// How many signatures are used, 1 to 4 (step 67). Level 1 (default) is the precise set; every higher level adds
    /// broader signatures that catch more attacks and also flag more normal traffic, so they need more exclusions.
    /// Routes can override it.
    /// </summary>
    public int SensitivityLevel { get; set; } = MinSensitivityLevel;

    public const int DefaultThreshold = 5;
    public const int MinThreshold = 1;
    public const int MaxThreshold = 100;
    public const int MinSensitivityLevel = 1;
    public const int MaxSensitivityLevel = 4;

    /// <summary>Largest part of a body that is inspected, in bytes (after decompression); see <see cref="WhenBodyTooLarge"/>.</summary>
    public int MaxBodyBytes { get; set; } = DefaultMaxBodyBytes;

    /// <summary>Default for <see cref="MaxBodyBytes"/>: 64 KB.</summary>
    public const int DefaultMaxBodyBytes = 64 * 1024;

    /// <summary>What happens to a body larger than <see cref="MaxBodyBytes"/>. Routes can override it.</summary>
    public BodyTooLargeAction WhenBodyTooLarge { get; set; } = BodyTooLargeAction.InspectFirstPart;

    /// <summary>Places where detection is switched off, e.g. to allow a known false positive.</summary>
    public IList<DetectionExclusion> Exclusions { get; } = [];

    /// <summary>Signatures written by an administrator (step 69), at most <see cref="MaxCustomSignatures"/>.</summary>
    public IList<CustomSignature> CustomSignatures { get; } = [];

    /// <summary>Built-in (or signature pack) signatures switched off one by one, by id (step 69).</summary>
    public IList<string> DisabledSignatures { get; } = [];

    /// <summary>Whether the gateway looks for new signature packs from FA-Soft (step 69). Off by default.</summary>
    public SignatureUpdateMode SignatureUpdates { get; set; } = SignatureUpdateMode.Off;

    /// <summary>
    /// For how many days new signatures of a pack only log ("would block") before they block, unless the pack marks
    /// them as urgent (0 to 90; default 7).
    /// </summary>
    public int NewSignatureTestDays { get; set; } = DefaultNewSignatureTestDays;

    public const int MaxCustomSignatures = 200;
    public const int DefaultNewSignatureTestDays = 7;
    public const int MaxNewSignatureTestDays = 90;
}

/// <summary>What happens to a request body larger than the inspection limit.</summary>
public enum BodyTooLargeAction
{
    /// <summary>
    /// Inspect the first part (up to the limit) and the last 8 KB (step 84, for bodies up to 1 MB), and forward the
    /// request; the middle is not inspected.
    /// </summary>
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

    // Step 68: narrower exclusions. Every field is optional; the ones that are set must all match (AND). Empty lists
    // are left out of the JSON, so exclusions from before keep their exact JSON.

    /// <summary>Only in these parts of the request. Empty means everywhere.</summary>
    public IList<ExclusionLocation> Locations { get; } = [];

    /// <summary>
    /// Only for values with one of these names: query parameters, form fields, multipart fields, JSON paths
    /// (<c>items[3].description</c>), headers or cookies. <c>*</c> matches any text (<c>content</c>,
    /// <c>items[*].html</c>, <c>X-Custom-*</c>, <c>_ga*</c>). Case-insensitive. Empty means every name; a name never
    /// matches the path or a plain body, which have none.
    /// </summary>
    public IList<string> Names { get; } = [];

    /// <summary>Only these signatures (e.g. <c>xss-script-tag</c>), not their whole category. Empty means the categories.</summary>
    public IList<string> SignatureIds { get; } = [];

    /// <summary>Only for these HTTP methods (e.g. <c>POST</c>). Empty means every method.</summary>
    public IList<string> Methods { get; } = [];

    /// <summary>Optional note on why the exclusion exists.</summary>
    public string? Reason { get; set; }

    /// <summary>True when the exclusion depends on the value (where it is, its name or the signature), not only on the request.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsPerValue => Locations.Count > 0 || Names.Count > 0 || SignatureIds.Count > 0;

    /// <summary>Longest name pattern, signature id or method.</summary>
    public const int MaxNameLength = 200;
}

/// <summary>A part of the request, for <see cref="DetectionExclusion.Locations"/>.</summary>
public enum ExclusionLocation
{
    Path,
    Query,
    Header,
    Cookie,
    Body,
}

/// <summary>Kind of attack.</summary>
public enum AttackCategory
{
    SqlInjection,
    CrossSiteScripting,
    PathTraversal,
    CommandInjection,
    BadUserAgent,
    JndiInjection,
    TemplateInjection,
    NoSqlInjection,
    HeaderInjection,
    XmlExternalEntity,
    Deserialization,
    ServerSideRequestForgery,
    RemoteFileInclusion,

    /// <summary>Signatures written by an administrator or from a signature pack that fit no other category (step 69).</summary>
    Custom,

    // Step 84: added after Custom, so the numbers of the categories before stay the same.
    LdapInjection,
    MailInjection,
    ServerSideInclude,
}

/// <summary>What attack detection does with a category.</summary>
public enum DetectionMode
{
    /// <summary>Block the request (403).</summary>
    Block,

    /// <summary>Only record the finding ("would be blocked"); the request is let through.</summary>
    LogOnly,

    /// <summary>Do not look for this category.</summary>
    Off,
}
