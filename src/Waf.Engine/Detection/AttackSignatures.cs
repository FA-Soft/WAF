using System.Text.RegularExpressions;
using FASoft.Waf.Core.Configuration;

namespace FASoft.Waf.Engine.Detection;

/// <summary>How strongly a finding points to an attack: its score in the anomaly total (step 67).</summary>
public enum AttackSeverity
{
    /// <summary>A weak signal: only a few together reach the default threshold.</summary>
    Notice = 2,

    /// <summary>Suspicious, but common in normal traffic too.</summary>
    Warning = 3,

    /// <summary>Very likely an attack.</summary>
    Error = 4,

    /// <summary>An attack: one is enough to reach the default threshold of 5.</summary>
    Critical = 5,
}

/// <summary>A named pattern that indicates an attack.</summary>
/// <param name="Severity">Its score when it matches (step 67); every signature of level 1 is critical.</param>
/// <param name="Level">The lowest sensitivity level that uses it (1 to 4, step 67).</param>
public sealed record AttackSignature(
    string Id, AttackCategory Category, string Pattern, string Description, AttackSeverity Severity = AttackSeverity.Critical, int Level = 1);

/// <summary>
/// The built-in signatures. Patterns run against <see cref="InputNormalizer"/> output (decoded,
/// lower-case, whitespace collapsed) on the non-backtracking regex engine (linear time, no ReDoS).
/// </summary>
/// <remarks>
/// Patterns favour precision over recall: they look for attack structure (e.g. <c>union … select</c>,
/// a quote followed by <c>or … =</c>) rather than single keywords, so ordinary text such as
/// "select a size" or "O'Brien" is not flagged. Known false positives can be excluded per path.
/// </remarks>
public static class AttackSignatures
{
    private const string ShellCommandsStrong =
        "wget|curl|nc|ncat|netcat|bash|zsh|ksh|powershell|pwsh|cmd|cmd\\.exe|python[23]?|perl|ruby|certutil|bitsadmin|whoami|uname|ifconfig|ipconfig|nslookup|telnet|getent|/bin/[a-z]+|/usr/bin/[a-z]+";

    private const string ShellCommandsWeak = "cat|ls|id|pwd|echo|ping|sleep|rm|chmod|chown|kill|net|sh";

    public static IReadOnlyList<AttackSignature> All { get; } =
    [
        // ---- SQL injection ----
        new("sqli-union-select", AttackCategory.SqlInjection,
            @"\bunion\b(\s+(all|distinct))?\s*\(?\s*select\b",
            "UNION SELECT: appends a second query to read other data."),
        new("sqli-quoted-tautology", AttackCategory.SqlInjection,
            @"['""`]\s*\)?\s*(or|and|\|\||&&|xor)\s*\(?\s*['""`]?[a-z0-9_ ]*['""`]?\s*(=|<>|!=|<=?|>=?|\blike\b|\bis\b)",
            "Quote followed by OR/AND comparison, e.g. ' OR '1'='1."),
        new("sqli-numeric-tautology", AttackCategory.SqlInjection,
            @"(^|[\s'""`)=/])(or|and|xor|\|\||&&)\s+\(?\d+\)?\s*(=|<>|!=|<|>)\s*\(?\d+",
            "Always-true comparison such as OR 1=1."),
        new("sqli-comment-terminator", AttackCategory.SqlInjection,
            @"['""`]\s*\)*\s*(--|#|/\*|;\s*(--|#|$))",
            "Quote followed by a comment that cuts off the rest of the query, e.g. admin'-- or admin'/*. Confirmed in code: the quote must close a string the value did not open itself (an odd number of them), or the comment must run to the end, so \"best\" -- a customer, href=\"#top\" and console.log(\"done\"); are not matched."),
        new("sqli-boolean-literal", AttackCategory.SqlInjection,
            @"['""`)]\s*(or|and|xor|\|\||&&)\s+(not\s+)?(true|false)\b|(^|[\s/])(or|and)\s+(true|false)\s*(--|#|/\*)|['""`]\)+\s*(or|and)\s*\(+\s*['""`]|(^|[\s/])['""]\s*(or|and)\s+(''|"""")",
            "OR/AND with a boolean literal, a bracketed comparison or an empty string, e.g. ' or true--, ') or ('x')=('x, ' or ''-'."),
        new("sqli-structure-probe", AttackCategory.SqlInjection,
            @"(^|['""`)/])\s*(order|group)\s+by\s+\d+\s*(--|#|/\*|$)|(^|['""`)\s/])having\s+\d+\s*(=|<>|<|>)\s*\d+|(^|/)\s*(or|and)\s+[a-z_][a-z0-9_]*\s*=\s*[a-z_][a-z0-9_]*\s*(--|#|$)",
            "Probes for the shape of the query: ORDER BY 3--, HAVING 1=1, OR x=x# (a value or path segment that is only that)."),
        new("sqli-conditional", AttackCategory.SqlInjection,
            @"\bcase\s+when\s*\(?\s*\d+\s*(=|<>|<|>)\s*\d+|\bif\s*\(\s*\d+\s*(=|<>|<|>)\s*\d+\s*[,)]|\brandomblob\s*\(\s*\d|\bconvert\s*\(\s*int\s*,\s*\(|\b(char|chr)\s*\(\s*\d+\s*\)\s*(\+|\|\|)\s*(char|chr)\s*\(\s*\d+\s*\)",
            "Blind-injection building blocks: CASE WHEN (1=1), IF(1=2,…), RANDOMBLOB(…), CONVERT(INT,(…)) and CHAR(…)+CHAR(…)."),
        new("sqli-stacked-query", AttackCategory.SqlInjection,
            @";\s*(drop\s+(table|database|user)|delete\s+from|truncate\s+table|insert\s+into|update\s+[a-z0-9_.\[\]`""]+\s+set\b|exec(ute)?\s+(xp_|sp_|master\.)|declare\s+@|shutdown\b|alter\s+(table|user|login))",
            "A second, destructive statement after a semicolon."),
        new("sqli-time-based", AttackCategory.SqlInjection,
            @"\b(sleep|pg_sleep|benchmark)\s*\(\s*\d+(\.\d+)?\s*[-+*/,)]|waitfor\s+(delay|time)\s+'",
            "Time-based blind injection (SLEEP, BENCHMARK, WAITFOR DELAY)."),
        new("sqli-system-objects", AttackCategory.SqlInjection,
            @"\b(information_schema|sysobjects|syscolumns|sys\.tables|pg_catalog|xp_cmdshell|sp_executesql|sp_oacreate|load_file\s*\(|into\s+(out|dump)file)\b|@@(version|datadir|hostname)\b",
            "Access to database system objects or files."),
        new("sqli-char-encoding", AttackCategory.SqlInjection,
            @"\b(char|chr|nchar)\s*\(\s*\d+\s*(,\s*\d+\s*){2,}\)",
            "Strings built with CHAR(…) to hide keywords."),
        new("sqli-quote-boolean-function", AttackCategory.SqlInjection,
            @"['""`]\s*\)*\s*(or|and|xor|\|\||&&)\s+\(?\s*(json_[a-z_]+|extractvalue|updatexml|ascii|ord|substring|substr|mid|length|char|concat|sleep|benchmark|pg_sleep|exp|floor|rand|if|elt|make_set|exists|row|database|version|user)\s*\(",
            "Quote, OR/AND and an SQL function, e.g. ') OR JSON_EXTRACT(…)."),
        new("sqli-declare-variable", AttackCategory.SqlInjection,
            @"\bdeclare\s+@[a-z_][a-z0-9_]*\s+(n?varchar|n?char|int|bigint|sysname|table|varbinary)\b",
            "DECLARE @x varchar(…): a T-SQL batch, as in stacked queries."),
        new("sqli-time-subselect", AttackCategory.SqlInjection,
            @"\(\s*select\s*\(?\s*(sleep|pg_sleep|benchmark)\s*\(",
            "SLEEP in a sub-select: (SELECT(SLEEP(5)))."),

        // ---- Cross-site scripting ----
        new("xss-script-tag", AttackCategory.CrossSiteScripting,
            @"<\s*/?\s*script\b",
            "<script> tag."),
        new("xss-event-handler-tag", AttackCategory.CrossSiteScripting,
            @"<\s*[a-z][a-z0-9-]*\b[^>]*[\s/""']on[a-z]{3,}\s*=",
            "HTML tag with an event handler, e.g. <img onerror=…>."),
        new("xss-event-handler-attribute", AttackCategory.CrossSiteScripting,
            @"['""`]([^'""`<>]{0,100}[\s/])?\s*on(error|load|unload|mouse[a-z]+|focus[a-z]*|blur|click|dblclick|key[a-z]+|submit|change|input|animation[a-z]+|transition[a-z]+|toggle|pointer[a-z]+|begin|end|wheel|copy|paste|drag[a-z]*|touch[a-z]+|scroll|resize|hashchange|message|pageshow)\s*=",
            "Breaking out of an attribute to add an event handler."),
        new("xss-script-uri", AttackCategory.CrossSiteScripting,
            @"\b(j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t|v\s*b\s*s\s*c\s*r\s*i\s*p\s*t|livescript)\s*:\s*[a-z_$][a-z0-9_$.]*\s*[(\[=`]",
            "javascript: / vbscript: URL running code (also with whitespace inside the scheme, which browsers ignore)."),
        new("xss-dangerous-tag", AttackCategory.CrossSiteScripting,
            @"<\s*(iframe|frame|frameset|object|embed|applet|base)\b|<\s*meta\b[^>]*http-equiv|<\s*svg\b[^>]*>\s*<\s*(script|animate|set)\b",
            "Tags that load or run active content."),
        new("xss-data-html", AttackCategory.CrossSiteScripting,
            @"\bdata\s*:\s*(text/html|image/svg\+xml|application/(x-)?javascript)",
            "data: URL with HTML or script."),
        new("xss-dom-sink", AttackCategory.CrossSiteScripting,
            @"\bdocument\s*\??\.\s*(cookie|domain|write(ln)?)\b|\bdocument\s*\[\s*['""`](cookie|domain|write(ln)?)['""`]|\beval\s*\(|\bstring\s*\.\s*fromcharcode\s*\(|\bexpression\s*\(|\bsrcdoc\s*=|\binnerhtml\s*=",
            "Script constructs used to steal cookies or run code (also document?.cookie and document[\"cookie\"])."),
        new("xss-call-trick", AttackCategory.CrossSiteScripting,
            @"\b(alert|prompt|confirm|eval)\s*\.\s*(call|apply|bind)\s*\(|\(\s*(alert|prompt|confirm|eval)\s*\)\s*\(|\b(alert|prompt|confirm)\s*\?\.\s*\(|['""`]\s*[-+*/%^|&]\s*(alert|prompt|confirm|eval)\s*[(`]",
            "A script call written to get past filters: alert.call(…), (alert)(1), alert?.(…), or after a quote and an operator ('-alert(1))."),
        new("xss-handler-call", AttackCategory.CrossSiteScripting,
            @"\bon[a-z]{3,}\s*=\s*['""`]?\s*(alert|prompt|confirm|eval|fetch|import|settimeout|setinterval|top\s*\[|window\s*\[|self\s*\[|document\s*\.|location\s*=)",
            "An event handler that calls a script function, e.g. onerror=alert(1) or onauxclick=alert'xss', also without a tag."),
        new("xss-script-uri-global", AttackCategory.CrossSiteScripting,
            @"\b(javascript|vbscript)\s*:\s*((alert|prompt|confirm|eval|fetch|import|atob|settimeout|setinterval|msgbox)|(document|window|top|self|this|location)\b)",
            "A javascript: or vbscript: URL that starts with a script global (alert, document, window, …)."),
        new("xss-prototype-gadget", AttackCategory.CrossSiteScripting,
            @"\b__proto__\s*[\[.]|\bconstructor\s*\(\s*['""`]|\bconstructor\s*\.\s*constructor\b|\bconstructor\s*\[\s*['""`]constructor",
            "Prototype pollution or the Function constructor used to run code (__proto__[…], constructor('alert(1)')())."),
        new("xss-legacy-binding", AttackCategory.CrossSiteScripting,
            @"<\?\s*import\b[^>]*\bimplementation\s*=|\bdataformatas\s*=\s*['""]?html\b|<\s*xml\b[^>]*\bsrc\s*=|[;}]\s*(alert|prompt|confirm)\s*\(\s*[/'""`\d]",
            "Old Internet Explorer script loading (<?import implementation=…>, XML data islands with DATAFORMATAS=html) or a script call after breaking out of a statement (};alert(1)."),

        // ---- Path traversal ----
        new("traversal-dot-dot", AttackCategory.PathTraversal,
            @"(^|[/;=:])\.{2,}(/[^ ]|/$|;|%|$)",
            "Parent-directory steps (../) to escape the web root (not ../ followed by a space, as in \"../ is the parent folder\")."),
        new("traversal-sensitive-file", AttackCategory.PathTraversal,
            @"(^|/)etc/(passwd|shadow|group|hosts|issue|sudoers)\b|(^|/)inetpub/|\bglobal\.asa\b|/proc/(self|\d+)/|(^|/)(boot|win|system)\.ini\b|\bc:/windows/|/windows/(system32|win\.ini)|(^|/)\.(htaccess|htpasswd|git/|svn/|env\b|aws/|ssh/)|(^|/)web\.config\b|\bid_(rsa|dsa|ecdsa|ed25519)\b|ntuser\.dat\b|\bsam\.(sav|bak)\b",
            "Request for a well-known sensitive file."),
        new("traversal-null-byte", AttackCategory.PathTraversal,
            @"\x00",
            "Null byte, used to cut off a file extension (file.php%00.jpg)."),
        new("traversal-unc-share", AttackCategory.PathTraversal,
            @"(^|[\s'""=(])//[a-z0-9.:\[\]_-]+/[a-z]\$(/|$)",
            "A Windows network path to an administrative share (\\\\host\\c$\\…)."),

        // ---- Command injection ----
        new("cmd-chained-command", AttackCategory.CommandInjection,
            $@"(;|\|\|?|&&|\n|`|\$\()\s*({ShellCommandsStrong})\b",
            "Shell command chained after ;, |, && or in a substitution."),
        new("cmd-chained-weak-command", AttackCategory.CommandInjection,
            $@"(;|\|\|?|&&|`|\$\()\s*({ShellCommandsWeak})(\s+(-[a-z]|/|\.\.?/|[a-z0-9.]+\s*[;|&`)])|\s*[;|&`)]|\s*$)",
            "Common shell command with arguments after a separator, e.g. ; cat /etc/passwd."),
        new("cmd-substitution", AttackCategory.CommandInjection,
            @"(\$\(|`)\s*(\.?/[a-z]|[a-z0-9_.-]+\s+-{1,2}[a-z])",
            "Command substitution $(…) or `…` running a path or a command with options (known commands are covered by cmd-chained-*)."),
        new("cmd-shell-artifacts", AttackCategory.CommandInjection,
            @"/bin/(ba|z|da|k)?sh\b|/dev/(tcp|udp)/|\bcmd(\.exe)?\s*/[ck]\b|\bpowershell(\.exe)?\s+-(e|enc|encodedcommand|c|command|nop|w)\b|\$\{ifs\}|\bnc\s+-[a-z]*e\b",
            "Shell binaries, reverse-shell devices or encoded PowerShell."),
        new("cmd-known-substitution", AttackCategory.CommandInjection,
            @"(\$\(|`)\s*(printf|echo|base64|rev|xxd|id|whoami|hostname|uname|cat|ls|curl|wget|sleep|ping|nslookup|getent|dig|host)\b",
            "Command substitution $(…) or `…` with a command that prints, decodes or reaches out, e.g. $(printf …|rev)."),
        new("cmd-arithmetic", AttackCategory.CommandInjection,
            @"\$\(\(\s*\d+\s*[-+*/%]\s*\d+\s*\)\)|(^|[|&;])\s*set\s+/a\s+\d",
            "Shell or cmd.exe arithmetic, the classic probe that the command ran: $((3482*7301)) or set /a 3482*7301."),
        new("cmd-php-code", AttackCategory.CommandInjection,
            @"\$\{\s*@?\s*(print|eval|system|exec|passthru|shell_exec|assert|phpinfo|include|require|file_get_contents)\s*\(|\b(eval|assert|system|passthru|shell_exec|popen|proc_open)\s*\(\s*\$_(get|post|request|cookie|server)\b|<\?php\b|[;)]\s*(system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*['""]|[;)]\s*phpinfo\s*\(\s*\)|\bphp\s*:\s*function\s*\(\s*['""](system|passthru|exec|shell_exec|popen|proc_open|assert|eval)",
            "PHP code: ${@print(…)}, eval($_GET[…]), <?php, ;system('id') after a statement, ;phpinfo() or php:function('passthru', …) in XSLT."),
        new("cmd-ampersand-command", AttackCategory.CommandInjection,
            $@"(^|[\s'""/])&\s*({ShellCommandsWeak}|{ShellCommandsStrong}|netstat)\s+-[a-z]|(^|[\s'""/])&\s*(id|whoami|uname|netstat)\s*(&|$)|(;|\|\|?|&&)\s*netstat\b",
            "A shell command with options after a single & (& ping -n 30 127.0.0.1 &), or netstat after a separator."),
        new("cmd-escaped-newline", AttackCategory.CommandInjection,
            @"(^|['""`;|&\s/])/n(/(usr/)?s?bin/[a-z]+\b|(id|whoami|uname|ls|netstat|ifconfig|pwd)(/n(['""`;|&\s]|$)|\s*[;|&]))|[;|&]\s*n?(id|whoami|uname|ls|netstat|ifconfig|pwd)/n(['""`;|&\s]|$)|\|\s*usr/s?bin/[a-z]+\b",
            "A written line break (\\n, a slash once normalized) and a command, for code that turns \\n into a line break: \\n/bin/ls -al, \\nid\\n, ;id\\n; or a pipe into usr/bin/…"),
        new("cmd-asp-code", AttackCategory.CommandInjection,
            @"\bserver\.(scripttimeout\s*=|createobject\s*\()|\bon\s+error\s+resume\s+next\s*:|\bresponse\.(write|end)\b[^:]*:\s*(ex|ev|response\.)",
            "Classic ASP / VBScript code: Server.ScriptTimeout=…, Server.CreateObject(…), On Error Resume Next: …"),

        // ---- JNDI / Log4Shell (step 64). Lookups that only produce text are resolved first (InputNormalizer). ----
        new("jndi-lookup", AttackCategory.JndiInjection,
            @"\$\{\s*jndi\s*:",
            "JNDI lookup (Log4Shell, CVE-2021-44228): ${jndi:ldap://…}, also when hidden with ${lower:j} or ${::-j}."),
        new("jndi-base64-lookup", AttackCategory.JndiInjection,
            @"\$\{\s*base64\s*:\s*[a-z0-9+/=]{8,}\s*\}",
            "Log4j base64 lookup that decodes to a hidden payload."),

        // ---- Server-side template injection (step 64) ----
        new("ssti-expression", AttackCategory.TemplateInjection,
            @"(\{\{|\$\{|#\{|\[\[|<%=?|@\()\s*[0-9'""]+\s*[*+/-]\s*[0-9'""]+\s*(\}\}|\}|\]\]|%>|\))",
            "A template expression that computes something, e.g. {{7*7}}, ${7*7}, <%= 7*7 %>: the classic probe."),
        new("ssti-object-access", AttackCategory.TemplateInjection,
            @"\b__(class|globals|builtins|subclasses|mro|init|import|base)__\b|\{\{\s*(config|self|request|lipsum|cycler|joiner|namespace|settings|app|range)\b[^}]*(\.|\[|\||\()|\{%\s*(import|include|extends|debug|macro)\b|\{\{[^}]*(\.\s*(class|mro|subclasses|base|iteritems|getclass|touppercase)\s*[(.\[]|\bdump\s*\(|\bconfig\.)|\{%[^%]*\bconfig\.",
            "Template access to the interpreter's objects (__class__, {{config.items()}}, {{self.__init__}}) or file includes."),
        new("ssti-engine-probe", AttackCategory.TemplateInjection,
            @"\{\{\s*(self|_self|request|config|settings)\s*\}\}|\{\$?smarty\.(version|template|current_dir|now)\b|\$\{\s*self\s*\.\s*(module|template|attr|context)\b|\|\s*(filter|map|reduce|sort)\s*\(\s*['""](system|passthru|exec|shell_exec|popen)['""]",
            "A template probe or command: {{self}}, {{request}}, {$smarty.version}, Mako ${self.module…}, Twig |filter('system')."),
        new("ssti-method-call", AttackCategory.TemplateInjection,
            @"[$#]\{[^}]*(\.\s*(getclass|forname|getruntime|getmethod|newinstance|invoke)\s*\(|\bruntime\b|java\.lang\.|processbuilder)|\bt\s*\(\s*java\.lang|freemarker\.template\.utility\.execute|<#assign\b|\$class\.inspect|#set\s*\(\s*\$",
            "Template expression calling into the runtime (Java EL, Spring, FreeMarker, Velocity)."),

        // ---- NoSQL injection (step 64) ----
        new("nosql-operator-name", AttackCategory.NoSqlInjection,
            @"\[\s*\$(ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|or|and|not|nor|elemmatch|function|accumulator)\s*\]",
            "MongoDB operator in a parameter name, e.g. user[$ne]=x or password[$regex]=.*"),
        new("nosql-operator-key", AttackCategory.NoSqlInjection,
            @"^\$(ne|gt|gte|lt|lte|nin|regex|where|exists|expr|elemmatch|function|accumulator)$|(^|[{,\s'""])\$(ne|gt|gte|lt|lte|nin|regex|where|exists|expr|function|accumulator)['""]?\s*:|[{,'""]\s*\$(or|and|nor)\s*:\s*\[",
            "MongoDB operator as a JSON key or in injected query text, e.g. {\"$gt\": \"\"} or , $where: '1 == 1'."),
        new("nosql-where-javascript", AttackCategory.NoSqlInjection,
            @"['""\d]\s*;\s*(return\s*\(?\s*(true|1)\b|while\s*\(\s*true|it\s*=\s*new\s+date)|\bthis\.[a-z_]+\.(match|length)\b|\bdb\.[a-z_]+\.(find|drop|insert|remove)\s*\(|\|\|\s*(\d+)\s*==\s*\d+\b",
            "JavaScript for a MongoDB $where clause, e.g. '; return true; or this.password.match(…)."),
        new("nosql-javascript-delay", AttackCategory.NoSqlInjection,
            @"(^|[;'""\d])\s*;?\s*(var|let|const)\s+[a-z_$][a-z0-9_$]*\s*=\s*new\s+date\s*\(|\bdo\s*\{[^}]*\bnew\s+date\s*\(",
            "JavaScript that loops on new Date(): a time-based probe of a MongoDB $where clause."),

        // ---- XML external entities (step 64) ----
        new("xxe-entity", AttackCategory.XmlExternalEntity,
            @"<!entity\s+(%\s*)?[a-z0-9_.:-]+\s+(system|public)\b|<!entity\s+%|<!doctype[^>]*\[\s*<!(entity|element)",
            "XML entity declaration: external (SYSTEM/PUBLIC), a parameter entity, or a DOCTYPE with its own entities."),
        new("xxe-xinclude", AttackCategory.XmlExternalEntity,
            @"<\s*xi\s*:\s*include\b|xmlns\s*:\s*xi\s*=",
            "XInclude, which makes an XML parser read another file."),
        new("xxe-external-dtd", AttackCategory.XmlExternalEntity,
            @"<!doctype\s+[a-z0-9_:.-]+\s+system\s+['""]\s*(https?:|ftp:|file:|netdoc:|jar:|php:|gopher:|//|/)",
            "A DOCTYPE whose DTD is a URL or an absolute path (SYSTEM \"//host/x\", \"http://…\"), which the parser may fetch. A DTD next to the document (\"note.dtd\") is not matched."),
        new("xxe-schema-include", AttackCategory.XmlExternalEntity,
            @"<\s*xsd?\s*:\s*(include|import|redefine)\b|\bxsi\s*:\s*(no)?namespaceschemalocation\s*=\s*['""][^'""]*(https?|ftp|file):|\bxsi\s*:\s*schemalocation\s*=\s*['""]\s*(https?|ftp|file):",
            "An XML schema include or schema location the parser may fetch (xs:include, xsi:schemaLocation=\"http://…\")."),

        // ---- LDAP injection (step 84) ----
        new("ldap-filter-operator", AttackCategory.LdapInjection,
            @"\(\s*[&|]\s*\(\s*[a-z][a-z0-9.;-]*\s*[~<>]?=|\(\s*!\s*\(\s*[&|]?\s*\(",
            "An LDAP filter with AND, OR or NOT, e.g. (&(uid=admin)(!(…))) or (|(objectclass=*))."),
        new("ldap-filter-breakout", AttackCategory.LdapInjection,
            @"\*\s*\)\s*\(\s*[|&!]|\*\s*\)\s*\(\s*[a-z][a-z0-9-]*\s*=\s*\*|\(\s*\(\s*[|&!]\s*[a-z][a-z0-9-]*\s*=|\)\s*\(\s*[|&!]\s*\(\s*[a-z][a-z0-9-]*\s*[~<>]?=|\(\s*(objectclass|uid|cn|userpassword|samaccountname|mail|memberof|objectcategory)\s*=\s*\*\s*\)",
            "Closing an LDAP filter and starting another, or a wildcard on a directory attribute: *)(|(uid=*), (objectclass=*)."),
        new("ldap-extensible-match", AttackCategory.LdapInjection,
            @"\b[a-z][a-z0-9-]*(:dn)?:\d+(\.\d+){2,}:\s*=|:dn:[a-z0-9.]*:?=",
            "An LDAP extensible match with a matching rule OID, e.g. userPassword:2.5.13.18:=…"),

        // ---- Server-side includes (step 84) ----
        new("ssi-directive", AttackCategory.ServerSideInclude,
            @"<!--\s*#\s*(exec|include|echo|config|set|printenv|fsize|flastmod|if|elif)\b",
            "A server-side include directive: <!--#exec cmd=…-->, <!--#include virtual=…-->."),

        // ---- Deserialization (step 64) ----
        new("deser-java", AttackCategory.Deserialization,
            // Distinctive class names only (not the full package), to keep the combined pattern small.
            @"(^|[^a-z0-9+/])ro0ab|(^|[^0-9a-f])aced0005|\.(processbuilder|eventhandler|jdbcrowsetimpl|jndiconverter|jndiconnectionsource|scriptenginemanager|urlclassloader)\b|collections\d?\.functors|\bserialization\s*=\s*['""]custom['""]",
            "Java serialized object (rO0AB…, aced0005…) or a known gadget class."),
        new("deser-dotnet", AttackCategory.Deserialization,
            @"\b(objectdataprovider|assemblyinstaller|workflowdesigner|xamlreader|objectstateformatter|losformatter|typeconfusedelegate|activitysurrogateselector)\b|diagnostics\.process\s*,|d/////aqa{9}m",
            ".NET gadget type (ObjectDataProvider, AssemblyInstaller, …) or a BinaryFormatter stream (…AAAAD/////AQAAAAAAAAAM…, also inside a ViewState)."),
        new("deser-php", AttackCategory.Deserialization,
            // Backslashes of namespaces (Monolog\Handler) are slashes after normalizing.
            @"(^|[;{\s])[oc]:\d+:""[a-z_/][a-z0-9_/]*"":\d+:\{",
            "PHP serialized object, e.g. O:8:\"stdClass\":1:{…}."),
        new("deser-yaml-node", AttackCategory.Deserialization,
            @"!!python/(object|name|module)|!!(javax|java)\.|!ruby/(object|hash|struct)|_\$\$nd_func\$\$_",
            "YAML tag that builds an object (!!python/object, !!javax.script…, !ruby/object) or a node-serialize function."),

        // ---- Bad user agents ----
        new("ua-attack-tool", AttackCategory.BadUserAgent,
            @"\b(sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|netsparker|w3af|dirbuster|dirb|gobuster|wpscan|joomscan|havij|fimap|nessus|arachni|skipfish|wfuzz|ffuf|feroxbuster|commix|jaeles|xsstrike|whatweb|zmeu|morfeus|paros|webinspect|appscan|hydra|medusa|interactsh)\b|\bopenvas|\bfuzz faster u fool\b|\.nasl\b|\b(burpcollaborator\.net|oastify\.com|interact\.sh|dnslog\.cn|canarytokens\.com)\b|\.oast\.(pro|live|site|online|fun|me)\b",
            "User-Agent of a known attack or vulnerability-scanning tool, or with an out-of-band testing domain (Burp Collaborator, interact.sh)."),

        // ---- Sensitivity level 2 (step 67): broader, still mostly attack-specific. ----
        new("sqli-quote-keyword", AttackCategory.SqlInjection,
            @"['""`]\s*\)*\s*;?\s*(union|select|having|order\s+by|group\s+by|waitfor|exec|execute|insert|delete|update|drop|procedure|limit)\b",
            "Quote followed by an SQL keyword, e.g. ' UNION or ') ORDER BY.", AttackSeverity.Critical, 2),
        new("sqli-function-call", AttackCategory.SqlInjection,
            @"\b(concat|concat_ws|group_concat|substring|substr|mid|ascii|hex|unhex|version|database|schema|current_user|system_user|user|extractvalue|updatexml|load_file|sleep|benchmark|pg_sleep|randomblob)\s*\(",
            "SQL function used to read data or delay the answer, e.g. version(), extractvalue(…).", AttackSeverity.Critical, 2),
        new("xss-active-tag", AttackCategory.CrossSiteScripting,
            @"<\s*(svg|math|body|marquee|isindex|xss|style|link|form|keygen|template|xmp|noscript)\b",
            "HTML tag that can carry script or change the page (<svg>, <body>, <style>, <form>).", AttackSeverity.Critical, 2),
        new("xss-any-event-handler", AttackCategory.CrossSiteScripting,
            @"\bon[a-z]{3,}\s*=",
            "Any on…= event handler, also without a tag or quote before it.", AttackSeverity.Critical, 2),
        new("traversal-dot-dot-anywhere", AttackCategory.PathTraversal,
            @"\.\./|/\.\.",
            "A parent-directory step anywhere in the value.", AttackSeverity.Critical, 2),
        new("cmd-weak-command-anywhere", AttackCategory.CommandInjection,
            $@"(;|\|\|?|&&|`|\$\()\s*({ShellCommandsWeak}|head|tail|more|less|grep|find|uname|env|printenv)\b",
            "Common shell command after a separator, also without arguments, e.g. ;id or |sh.", AttackSeverity.Critical, 2),
        new("nosql-operator-anywhere", AttackCategory.NoSqlInjection,
            @"\$(ne|gt|gte|lt|lte|nin|regex|where|exists|expr|elemmatch)\b",
            "MongoDB operator anywhere in a value.", AttackSeverity.Critical, 2),
        new("jndi-any-lookup", AttackCategory.JndiInjection,
            @"\$\{\s*[a-z]+\s*:",
            "Any Log4j lookup (${env:…}, ${sys:…}), which can leak secrets in a log line.", AttackSeverity.Error, 2),
        new("sqli-quote-arithmetic", AttackCategory.SqlInjection,
            @"['""`]\s*[-+*/^&|%]\s*['""`]",
            "Two quotes joined by an operator ('-', '&', '^'): probing how the query is built.", AttackSeverity.Critical, 2),
        new("xss-script-call", AttackCategory.CrossSiteScripting,
            @"\b(alert|prompt|confirm)\s*[(`]|\bconsole\s*\.\s*log\s*\(",
            "A script call used to prove cross-site scripting, e.g. alert(1).", AttackSeverity.Critical, 2),
        new("cmd-binary-path", AttackCategory.CommandInjection,
            @"(^|[^a-z0-9])/(usr/)?s?bin/[a-z]",
            "A path to a program in /bin or /usr/bin, also without a separator before it.", AttackSeverity.Critical, 2),
        new("cmd-recon-command", AttackCategory.CommandInjection,
            @"(;|\|\|?|&&|`|\$\(|^)\s*(netstat|ifconfig|ipconfig|systeminfo|tasklist|hostname|ps\s+-?a)\b",
            "A command that looks around the server (netstat, ipconfig, ps aux).", AttackSeverity.Critical, 2),
        new("ssti-object-probe", AttackCategory.TemplateInjection,
            @"\{\{\s*(self|request|config|settings|app|_self|this)\s*\}\}|\{\$smarty\.|\{\{[^}]*\|\s*(filter|map|attr|join|reduce)\s*\(|\$\{[^}]*\.(system|exec|popen|eval)\s*\(",
            "A template expression that probes the engine ({{self}}, {$smarty.version}) or calls the system through a filter.", AttackSeverity.Critical, 2),

        // ---- Sensitivity level 3: weaker signals, also common in normal text. ----
        new("sqli-or-true", AttackCategory.SqlInjection,
            @"\b(or|and|\|\||&&)\s+(true|false)\b",
            "OR TRUE / AND FALSE, an always-true or always-false condition without quotes.", AttackSeverity.Critical, 3),
        new("traversal-sensitive-name", AttackCategory.PathTraversal,
            @"\betc/(passwd|shadow|hosts|group)\b|\bglobal\.asa\b|/inetpub/|\bboot\.ini\b",
            "The name of a sensitive file without a full path (etc/passwd, global.asa).", AttackSeverity.Critical, 3),
        new("nosql-operator-key-loose", AttackCategory.NoSqlInjection,
            @"[{,\[]\s*['""]?[$&](exists|ne|gt|gte|lt|lte|nin|regex|where|comment)\b|\$comment\s*:",
            "A MongoDB operator (also written with &) as a key in injected text.", AttackSeverity.Critical, 3),
        new("sqli-select-from", AttackCategory.SqlInjection,
            @"\bselect\b[^;]*\bfrom\b",
            "SELECT … FROM, also in a sentence.", AttackSeverity.Critical, 3),
        new("sqli-quote-boolean", AttackCategory.SqlInjection,
            @"['""`]\s*\)?\s*(or|and|xor|\|\||&&)\b",
            "Quote followed by OR or AND.", AttackSeverity.Warning, 3),
        new("sqli-trailing-comment", AttackCategory.SqlInjection,
            @"--\s*$",
            "A value ending in an SQL comment (--).", AttackSeverity.Warning, 3),
        new("xss-html-tag", AttackCategory.CrossSiteScripting,
            @"<\s*(img|input|details|video|audio|textarea|button|select|a|div|span|image)\b",
            "Common HTML tag in a value (<img>, <a>, <input>).", AttackSeverity.Critical, 3),
        new("traversal-system-path", AttackCategory.PathTraversal,
            @"(^|[^a-z0-9])/(etc|proc|var|usr|bin|boot|root|windows|winnt|sys|dev)/",
            "A system folder such as /etc/ or /proc/.", AttackSeverity.Warning, 3),
        new("cmd-read-file", AttackCategory.CommandInjection,
            @"\b(cat|head|tail|more|less|nl|tac|grep|type)\s+/[a-z]",
            "A command that prints a file, e.g. cat /…", AttackSeverity.Critical, 3),
        new("ssti-braces-operator", AttackCategory.TemplateInjection,
            @"(\{\{|\$\{|#\{|<%)[^}%]*[*+()\[\]|]",
            "Template braces with an operator, call or filter inside.", AttackSeverity.Warning, 3),

        // ---- Sensitivity level 4: single characters and tags; only several together reach the default threshold. ----
        new("xss-tag-open", AttackCategory.CrossSiteScripting,
            @"<\s*/?\s*[a-z!]",
            "< followed by a letter: the start of any HTML tag.", AttackSeverity.Notice, 4),
        new("cmd-metacharacter", AttackCategory.CommandInjection,
            // Not ";": browser headers are full of it (";q=0.9", "Windows NT 10.0; Win64").
            @"[|`]|\$\(|&&",
            "A shell metacharacter (| ` $( &&).", AttackSeverity.Notice, 4),
        new("sqli-quote-space-quote", AttackCategory.SqlInjection,
            @"^\s*['""`]\s+['""`]",
            "A value that starts with two quotes and a space between them: a fuzzing probe.", AttackSeverity.Critical, 4),
        new("sqli-quote-operator", AttackCategory.SqlInjection,
            @"['""`]\s*(;|\)|=|\+|\|\|)",
            "Quote followed by ; ) = + or ||.", AttackSeverity.Notice, 4),
    ];

    /// <summary>The signatures used at a sensitivity level: every signature of that level and the levels below.</summary>
    public static IEnumerable<AttackSignature> AtLevel(int level) => All.Where(s => s.Level <= level);

    /// <summary>The signature whose matches are confirmed in code (<see cref="Confirms"/>).</summary>
    public const string CommentTerminatorId = "sqli-comment-terminator";

    /// <summary>
    /// False when a match of a built-in signature is a known harmless shape that a regular expression cannot tell apart
    /// (it has no way to count). Only <see cref="CommentTerminatorId"/> has such a check: its quote must close a string
    /// the value did not open itself, or its comment must run to the end of the value. A signature pack or custom
    /// signature with that id gets the same check.
    /// </summary>
    internal static bool Confirms(string signatureId, string normalized, Match match) =>
        !string.Equals(signatureId, CommentTerminatorId, StringComparison.Ordinal) || QuoteEndsInjectedString(normalized, match);

    /// <summary>
    /// For <c>admin'--</c>: the value is put inside a string the query opened, so the quote that ends it is the value's
    /// first, third, fifth … quote of that kind (an odd number; an apostrophe between two letters does not count). An
    /// even number means the value closed its own strings
    /// (<c>"It's the best" -- a customer</c>, <c>console.log("done");</c>): that is only an injection when the comment
    /// runs to the end (<c>1 and 'a'='a'--</c>, a number field). A quote right after <c>= : ( , [</c> opens a value
    /// (<c>href="#top"</c>, <c>color: "#fff"</c>, <c>$('#main')</c>): an injection there would end the string with that
    /// character (<c>admin('#</c> looks for the user "admin("), which matches no real value. An escaped quote (<c>\'</c>, a slash once normalized) makes the
    /// count unreliable, so it counts as an injection.
    /// </summary>
    private static bool QuoteEndsInjectedString(string text, Match match)
    {
        var at = match.Index;
        var quote = text[at];
        var before = at - 1;
        while (before >= 0 && text[before] == ' ')
        {
            before--;
        }

        if (before >= 0 && text[before] is '=' or ':' or '(' or ',' or '[')
        {
            return false;
        }

        var count = 0;
        for (var i = 0; i <= at; i++)
        {
            if (text[i] == quote)
            {
                if (i > 0 && text[i - 1] == '/')
                {
                    return true;
                }

                // An apostrophe inside a word (it's, O'Brien) cannot end a string: the letter after it would be an error.
                if (quote == '\'' && i > 0 && i + 1 < text.Length && char.IsAsciiLetter(text[i - 1]) && char.IsAsciiLetter(text[i + 1]))
                {
                    continue;
                }

                count++;
            }
        }

        if (count % 2 == 1)
        {
            return true;
        }

        // Even: only a comment (not a ';') that runs to the end of the value cuts off the rest of a query.
        var end = at + match.Length;
        return text[end - 1] != ';' && text.AsSpan(end).Trim(" -+#").IsEmpty;
    }

    /// <summary>
    /// Checked only on the file names of uploads (multipart file parts), not on other values: <c>/index.php</c> in a URL
    /// is ordinary, an uploaded <c>shell.php</c> is a web shell. Matches the extensions a web server runs as code, also
    /// as a double extension (<c>image.php.jpg</c>) or followed by a null byte, <c>;</c> or <c>::$DATA</c> (IIS). Server
    /// configuration files (<c>.htaccess</c>, <c>web.config</c>) are already caught by <c>traversal-sensitive-file</c>,
    /// which every file name goes through first. Executables for a computer (<c>.exe</c>, <c>.sh</c>) are not matched:
    /// a web server does not run them, and file-sharing sites take them.
    /// </summary>
    public static AttackSignature UploadScriptFileName { get; } = new("upload-script-filename", AttackCategory.PathTraversal,
        @"\.(php[3-8]?|phtml|pht|phar|phps|asp|aspx|ascx|ashx|asmx|asa|axd|cer|jsp|jspx|jspf|cfm|cfc|cgi|pl|shtml)(\.|$|[\s;:\x00])",
        "Upload with a name a web server would run as code (shell.php, image.php.jpg).");

    /// <summary>Most patterns kept in <see cref="Compiled"/>: the signatures, their categories and a few combinations.</summary>
    private const int MaxCompiled = 256;

    /// <summary>
    /// Compiled patterns, shared by every detector: the signatures never change, and compiling them costs tens of
    /// milliseconds each, so a new engine (after every configuration change) reuses them. A <see cref="Regex"/> is
    /// immutable and safe to use from many threads.
    /// </summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Regex> Compiled = new(StringComparer.Ordinal);

    internal static Regex Compile(string pattern)
    {
        if (Compiled.TryGetValue(pattern, out var regex))
        {
            return regex;
        }

        if (Compiled.Count >= MaxCompiled)
        {
            Compiled.Clear(); // many different category combinations: start over rather than grow
        }

        return Compiled.GetOrAdd(pattern, p => new Regex(p, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant));
    }

    /// <summary>The .NET setting for the largest automaton the non-backtracking engine builds (default 10,000 nodes).</summary>
    internal const string AutomatonLimitSetting = "REGEX_NONBACKTRACKING_MAX_AUTOMATA_SIZE";

    /// <summary>The limit set when the process has none of its own: room for every signature in one pattern.</summary>
    internal const int AutomatonLimit = 40_000;

    /// <summary>
    /// Raises the non-backtracking engine's automaton limit (a .NET runtime setting) unless the process set one itself.
    /// All signatures together (since step 64) need about 15,000 nodes: one combined pattern scans a clean value once,
    /// where the split fallback of <see cref="CompileCombined"/> would scan it twice (measured: +48% detection time).
    /// Matching stays linear in the input; only the fixed signatures can grow the automaton.
    /// </summary>
    internal static void EnsureAutomatonLimit()
    {
        if (AppContext.GetData(AutomatonLimitSetting) is null)
        {
            AppContext.SetData(AutomatonLimitSetting, AutomatonLimit);
        }
    }

    /// <summary>
    /// One pattern matching any of <paramref name="patterns"/>, or as few as possible when one would be larger than the
    /// non-backtracking engine allows (its automaton limit): the list is split in halves until each part compiles. A
    /// value matches none of the signatures when it matches none of the returned patterns.
    /// </summary>
    internal static IReadOnlyList<Regex> CompileCombined(IReadOnlyList<string> patterns)
    {
        EnsureAutomatonLimit();
        if (patterns.Count == 0)
        {
            return [];
        }

        try
        {
            return [Compile(string.Join('|', patterns.Select(p => $"(?:{p})")))];
        }
        catch (NotSupportedException) when (patterns.Count > 1)
        {
            var half = patterns.Count / 2;
            return [.. CompileCombined([.. patterns.Take(half)]), .. CompileCombined([.. patterns.Skip(half)])];
        }
    }
}
