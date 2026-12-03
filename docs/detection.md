# Detection quality

How well attack detection works, measured: how many real attack payloads are caught (detection rate) and how many
normal values are wrongly flagged (false positives), per attack category and per place in the request. Every change to
detection is measured against these numbers, and CI does not let them get worse unnoticed.

Two measurements:

| | What | Where | Gate |
|---|---|---|---|
| **Corpus run** | Our own corpus, in process, through the attack detector | `tests/Waf.DetectionTests`, part of `dotnet test` | Yes: may not get worse than `baseline.json` |
| **GoTestWAF scan** | [GoTestWAF](https://github.com/wallarm/gotestwaf)'s payloads, over HTTP, against the published `linux-x64` package | CI job *GoTestWAF scan* | No, a report for now |

## What is inspected

Attack detection (`Settings.AttackDetection`, [README](../README.md#full-configuration-model-and-json-schema)) inspects:

- the path;
- every query parameter name and value;
- every request header, name and value, up to 8 KB per value (since step 61; before, only `Referer`, `Cookie` and
  `User-Agent`). The `Cookie` header is inspected cookie by cookie, and attack tools are only looked for in `User-Agent`.
  Not inspected: `Host` (matched against the routes), `Content-Length`, `Transfer-Encoding` and `Connection` (parsed and
  checked by Kestrel), and `X-Forwarded-For`, `-Proto`, `-Host`, `-Prefix` and `Forwarded` (always overwritten or
  removed before the request reaches a backend). Header names of only letters, digits and hyphens are not matched,
  because no signature can match them;
- with `InspectBody` on (on by default since step 63; per route in the route editor), the first `MaxBodyBytes` (64 KB) of the body, after undoing gzip, deflate or
  Brotli compression (`Content-Encoding`; at most 64 KB of output, so a compression bomb costs no more than a normal
  body) and decoding its character set (`charset`, or a byte-order mark):
  - form fields and JSON string values one by one, other text and XML as a whole;
  - multipart bodies part by part (since step 62): field names and values, the file name of each upload, the content
    of uploaded files that are text, one level of nested `multipart/mixed`. A file name a web server would run as code
    (`shell.php`, `image.php.jpg`, `shell.asp;.jpg`; signature `upload-script-filename`) is blocked; executables for a
    computer (`.exe`, `.sh`) are not, because file-sharing sites take them. A body that is not well-formed multipart
    (no boundary, boundary not found, more than 1,000 parts) is inspected as text as a whole;
  - a body whose type does not say how to read it (`application/octet-stream`, `image/png`, or none) by what it
    contains (since step 62): known binary formats (PNG, JPEG, GIF, WebP, PDF, ZIP and Office files, gzip, 7-Zip, RAR,
    MP4, Ogg, web fonts) and other binary data are skipped; text that parses as JSON is inspected as JSON, text that
    looks like `a=1&b=2` as a form, other text as a whole. So a wrong Content-Type does not hide a payload from the
    detector while a backend still reads it.

On a route with GraphQL limits (step 81), a request to its GraphQL endpoint is inspected differently: the document is
parsed, and every argument value, directive argument, variable default and variable of the `variables` JSON is
inspected on its own, named as in the query (`login.password`, `user.filter.name`, `@include.if`, `$id`,
`$input.email`; at most 2,000 values). The other query parameters and the headers are inspected as usual, the
GraphQL document itself (`query`) is not: its syntax (`{`, `}`, `$`, `...`, `#` comments) matched SQL injection and
template injection signatures as a whole. A request over the GraphQL limits is refused before detection runs.

Every value is normalized first (`InputNormalizer`): percent-decoding up to three times (also `%uXXXX`), HTML entities,
Unicode compatibility folding (full-width `＜` becomes `<`), control characters and backslashes, SQL block comments,
whitespace and case. Since step 84 also, as browsers, shells and databases read them:

- overlong UTF-8 (`%C0%AE` is `.`, `%C0%AF` is `/`);
- numeric HTML references without their `;` (`j&#X41vascript:`) and the HTML5 names of punctuation (`&lpar;`,
  `&equals;`, `&colon;`, …);
- zero-width characters, the byte-order mark and the soft hyphen are removed (`java%E2%80%8Bscript:`);
- `$IFS`, `${IFS}` and `$IFS$9` are a space (`cat${IFS}/etc/passwd`);
- the content of MySQL versioned comments is kept (`/*!UNION*/ /*!50000SELECT*/`), other comments are removed, and an
  unterminated `/*` is no longer a comment: before, it removed everything after it, so `/*` in front of a payload hid it;
- an empty one- or two-letter tag inside a word is removed (`o<x>nfocus=alert<x>(1)`);
- an XML body that declares UTF-7 is read as UTF-7 (`+ADwAIQ-DOCTYPE`), and U+560A and U+560D (`嘊`, `嘍`), which
  servers that keep the low byte of a character turn into a line feed and a carriage return, count as line breaks for
  the header injection check;
- XML CDATA markers are removed (`<![CDATA[<]]>SCRIPT<![CDATA[>]]>` is `<script>` to an XML parser);
- in a value with real HTML tags, an escaped `<` or `>` (`&lt;`, `&#60;`, `&#x3c;`) stays escaped: in HTML it is text
  the browser shows (`<p>&lt;script&gt; tags are not allowed</p>`), never a tag. Without tags around it, it is decoded
  as before (`&lt;script&gt;alert(1)` is caught).

**Base64** (step 84, `InspectBase64`, on by default, per route in the route editor): a value of at least 8 characters
of the Base64 alphabet (standard or URL-safe, with or without padding, also percent-encoded) that decodes to at least
6 bytes of readable UTF-8 text (no control characters but tabs, line breaks and at most two null bytes) is inspected
decoded as well, with the signatures of level 1 only, whatever the sensitivity level. Words, numbers, random tokens and
padding (which decode to binary data) are not. Cookies and `Authorization` are not decoded. A finding says
`base64: …`. On the normal-traffic corpus (with 19 Base64 values: JWTs, OAuth states, encoded text and images,
padding) it adds no false positive; it costs about 8% of the detection time of a request.

**Split values** (step 84): a query string or form body with an empty field (`&&`) or a field name no form has (with
brackets, quotes, `;`, `<` or `#`, also percent-encoded) is also inspected as a whole, for command injection,
cross-site scripting and LDAP injection: `cmd=127.0.0.1 && ls`, `(&(uid=admin)(…))` and `&lt;svg/onload&equals;…`
sent unencoded are split by the form decoder at their `&`, and the parts alone look harmless.

**The end of a large body** (step 84): of a body larger than `MaxBodyBytes` and at most 1 MB, the last 8 KB are read
and inspected as well (as a form when it is one), so padding the start of a body does not hide an attack at its end.
The body stays buffered for the proxy, as before. Larger bodies only have their first part inspected; refuse them
(`WhenBodyTooLarge: Refuse`) where that matters.

The categories and their signatures are in `src/Waf.Engine/Detection/AttackSignatures.cs`. At level 1: SQL injection
(14 signatures), cross-site scripting (12), path traversal (4), command injection (10) and attack-tool user agents (1),
and since step 64 JNDI/Log4Shell (2), template injection (4), NoSQL injection (4), XML external entities (4) and
deserialization (4). Header (CRLF) injection is a check in code: it needs the line breaks that normalizing turns into
spaces, so it looks at the decoded value. In the path, query, headers and cookies every line break counts; in a body
only one encoded once more than the body needs (`%250D%250A` in a form, `%0D%0A` in JSON, multipart or XML), since
text areas have plain line breaks and lines such as "Location: Antwerp" of their own. `cmd-newline-command` is a check
of the same kind for a shell command after a line break (`%0Aid%0A`, `%0a ping -i 30 …`). Before matching, Log4j lookups that only produce text
(`${lower:j}`, `${::-j}`, `${env:X:-j}`, `${date:'j'}`) are resolved, so obfuscated JNDI strings read plainly.

LDAP injection, mail (SMTP/IMAP) command injection and server-side includes (step 84) have a mode like the categories
of step 64 (`LdapInjection`, `MailInjection`, `ServerSideInclude`; "log only" on an installation from before):

- `ldap-filter-operator`, `ldap-filter-breakout` and `ldap-extensible-match`: filters with AND, OR or NOT
  (`(&(uid=admin)(!(…)))`), closing a filter and opening another (`*)(|(uid=*`), wildcards on directory attributes
  (`(objectclass=*)`) and extensible matches with a rule OID (`userPassword:2.5.13.18:=…`);
- `mail-command-injection`, a check in code on the decoded value with its line breaks, also in bodies (contact forms
  send mail): a line break followed by `RCPT TO:` or `MAIL FROM:`, a tagged IMAP command (`V100 CAPABILITY`), `HELO` or
  `EHLO` with a host name, or, at the start of the value or of a path segment, an SMTP command alone on its line
  (`QUIT`, `RSET`);
- `ssi-directive`: `<!--#exec`, `<!--#include` and the other SSI directives.

Step 84 also strengthened other categories with what GoTestWAF got past: `JSON_EXTRACT` and other functions after a
quote and `OR` (`sqli-quote-boolean-function`), `DECLARE @x varchar` and `SLEEP` in a sub-select; script calls written
to get past filters (`alert.call(…)`, `(alert)(1)`, `alert?.(…)`, `'-alert(1)//`), event handlers that call a script
function without a tag (`onauxclick=alert'xss'`), `javascript:` followed by a script global, prototype pollution and
the Function constructor, `document?.cookie` and `document["cookie"]`; UNC paths to an administrative share and
`ntuser.dat`; command substitutions and arithmetic (`$(printf …|rev)`, `$((3482*7301))`, `set /a`), `getent`, PHP code
(`${@print(…)}`) and classic ASP; MongoDB `$where` delay loops (`new Date()`); DOCTYPEs with an external DTD and XML
schema includes; and the user agents of OpenVAS, ffuf, Nessus plugins and out-of-band testing domains (Burp
Collaborator, interact.sh).

After step 84 the corpus misses and false positives were worked through (80% → 98% caught, 54 → 14 false positives):

- `sqli-comment-terminator` (a quote and `--`, `#`, `/*` or `;`) is confirmed in code
  (`AttackSignatures.Confirms`, also for a pack signature with that id). An injected string is opened by the query, so
  the quote that ends it is the value's first, third, fifth … quote of that kind; an apostrophe inside a word (`it's`)
  does not count, and an escaped quote (`\'`) always counts as an injection. With an even number the value closed its
  own strings, and only a comment that runs to the end still counts (`1 and 'a'='a'--`). A quote right after `=`, `:`,
  `(`, `,` or `[` opens a value. So `admin'--`, `admin'#` and `admin'/*` are caught, and `"It's the best" -- a
  customer`, `href="#top"`, `fill="#c00"`, `console.log("done");` and `$('#main')` are not.
- New SQL signatures: `sqli-boolean-literal` (`' or true--`, `') or ('x')=('x`, `' or ''-'`), `sqli-structure-probe`
  (`ORDER BY 3--`, `HAVING 1=1`, a value or path segment that is only `OR x=x#`) and `sqli-conditional` (`CASE WHEN
  (1=1)`, `IF(1=2,…)`, `RANDOMBLOB(…)`, `CONVERT(INT,(…))`, `CHAR(88)+CHAR(88)`). `OR 1=1` is also caught as a path
  segment. `sqli-time-based` needs a number and then an operator or `)`, so `sleep(8 hours)` is no longer flagged.
- Command injection: `cmd-newline-command` (above), `cmd-ampersand-command` (a command with options after a single
  `&`: `& ping -n 30 127.0.0.1 &`; `netstat`), `cmd-escaped-newline` (a written `\n` before a command, for code that
  turns it into a line break: `\nid\n`, `\n/bin/ls -al`), and in `cmd-php-code` `;system('id')`, `;phpinfo()` and
  XSLT's `php:function('passthru', …)`.
- Template injection: `ssti-engine-probe` (`{{self}}`, `{{request}}`, `{$smarty.version}`, Mako's `${self.module…}`,
  Twig's `|filter('system')`).
- Cross-site scripting: `xss-legacy-binding` (`<?import implementation=…>`, XML data islands with
  `DATAFORMATAS=html`, `};alert(1)` after breaking out of a statement).
- Path traversal: `etc/passwd` without its leading slash, `inetpub` and `global.asa`, and `..` before a `%` (`%25%5c..`);
  `../` followed by a space is prose (`../ is the parent folder`). Of a `Referer` with a query string only the path is
  checked for path traversal: the query string belongs to the page the visitor came from (`?ref=../related`).

The other misses are left on purpose: remote script URLs in a parameter with an ordinary name (see below), CRLF
encoded in ways no server decodes (`%%0a0a`, four layers), XML documents without an attack (`<test></test>`,
`&foo;`), and bare probes such as `'-'` or `" "` that would flag normal text.

Server-side request forgery and remote file inclusion (step 65) are also checks in code
(`src/Waf.Engine/Detection/RemoteRequestInspector.cs`), because an address has to be parsed, not matched. A value is
looked at when it contains `://`, starts with `//`, or is the value of a URL-like parameter (`url`, `redirect`,
`callback`, `host`, `next`, names ending in `url` or `uri`, ...). Its host is taken out (after the last `@`, IPv6 in
brackets, ideographic dots) and read the way `inet_aton` does: `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1` and
`::ffff:127.0.0.1` are all 127.0.0.1. Then:

- `ssrf-cloud-metadata`: a cloud metadata service (169.254.169.254, 169.254.170.2, 100.100.100.200, fd00:ec2::254,
  `metadata.google.internal`);
- `ssrf-internal-address`: loopback, private, link-local, carrier-grade NAT and unique-local addresses, `localhost`
  and names that resolve to it (`*.localhost`, `localtest.me`), and DNS names with an internal address in them
  (`127.0.0.1.nip.io`);
- `ssrf-backend-address`: an address of a route's backend or a target, and a backend host name that is clearly
  internal (no dot, or `.internal`, `.local`, `.lan`, `.corp`, `.home`);
- `ssrf-dangerous-scheme`: `gopher:`, `dict:`, `file:`, `ldap:`, `tftp:`, `netdoc:`, `jar:`, `sftp:`;
- `rfi-stream-wrapper`: PHP stream wrappers (`php://`, `phar://`, `zip://`, `data://`, `expect://`, `glob://`,
  `compress.zlib://`, ...);
- `rfi-remote-script`: a remote URL ending in `?` or a null byte (the classic trick to cut off an appended
  extension), or a URL to a script (`.php`, `.txt`, `.sh`, ...) in an include-like parameter (`page`, `file`,
  `include`, `template`, ...).

A bare value (no scheme) only counts in a URL-like parameter and only when it looks like a host (`127.0.0.1`,
`localhost:8080`), so `next=5` passes. A public URL passes (`returnUrl=https://www.example.com/basket`). `Referer`
and `Origin` are not checked for these two: browsers fill them in, also with `http://localhost:3000` during
development. A remote script URL in a parameter with an ordinary name passes as well: it cannot be told apart from
a link. Both categories have a mode; a configuration of schema version 2 or older gets them in `LogOnly`.

All signatures are combined into one non-backtracking pattern, so a clean value is scanned once. Together they need a
larger automaton than .NET allows by default (about 15,000 nodes against 10,000); the gateway raises the limit
(`REGEX_NONBACKTRACKING_MAX_AUTOMATA_SIZE`, unless the process sets it) and falls back to splitting the pattern if it
cannot. Matching stays linear in the input.

### Custom signatures and signature packs (step 69)

Besides the built-in signatures (`AttackSignatures.All`), the detector uses the signatures of the installed signature
pack and the custom signatures of the configuration, minus the ids in `DisabledSignatures` (which also switches off
the checks written in code, such as `ssrf-internal-address`). They join the same combined pattern per sensitivity
level, so a clean value is still scanned once; a custom signature limited to some parts of the request or some
headers is only reported there. A pack signature in its test period gives a "log only" finding: it does not count in
the score and the request log shows "would block". The test period is computed when a value matches, so a signature
starts blocking when its period ends without a new engine.

A pack (`signatures-<version>.json`) is a JSON file with the pack content (version, minimum gateway version,
changelog, signatures in the shape of the built-in ones, and `Urgent`) as base64 and an ECDSA P-256 / SHA-256
signature over exactly those bytes. The source is `signatures/pack.json`; the "Signature pack" workflow checks it
against the normal-traffic corpus (`SignaturePackSourceTests`), signs it with `wafctl signatures sign` and uploads it
to the `signatures` release.

### Exclusions per field and signature (step 68)

An exclusion (`Settings.AttackDetection.Exclusions`) has a path prefix, routes and categories as before, and optionally
`Locations`, `Names` (with `*`), `SignatureIds` and `Methods`; every field that is set must match. Exclusions that only
depend on the request (path, routes, methods, categories) switch the categories off before inspecting, as before, so
they cost nothing. The others are checked finding by finding: a finding they match is skipped (and listed as skipped in
"Test a request"), and the category's other signatures still get their chance on the same value. A request without
such exclusions allocates nothing extra. Values in a JSON body are named by their path (`items[3].description`), so an
exclusion can name `items[*].description`; the SSRF parameter-name check still uses the value's own property name.

### Anomaly scoring and sensitivity levels (step 67)

Detection no longer stops at the first match. Every value gets one finding per category (its most severe matching
signature), and each finding adds the score of its signature's severity: critical 5, error 4, warning 3, notice 2. The
request is blocked when the total reaches the threshold (`Settings.AttackDetection.Threshold`, default 5, 1 to 100;
routes can override it in their `Inspection`). Findings of a category in "log only" mode are logged but do not count.
At most 20 findings are collected per request.

Every signature also has a **sensitivity level** (`SensitivityLevel`, 1 to 4, default 1, per route as well). Level 1
is the precise set from before: all critical, so with the default threshold one finding blocks, and decisions are
exactly as before step 67 (the corpus baseline did not change). Higher levels add broader signatures:

| Level | Adds | Examples |
|---:|---|---|
| 2 | Attack-specific constructs that level 1 misses (critical) | `' ORDER BY`, `version()`, `<svg`, any `on…=` handler, `../` anywhere, `;id`, `$gt`, `'-'`, `alert(1)`, `/bin/ls`, `netstat`, `{{self}}`; a Log4j `${env:…}` lookup (error) |
| 3 | Constructs that also occur in normal text | `SELECT … FROM`, `<img`, `<a`, `cat /…`, `OR TRUE`, `etc/passwd` (critical); a quote before `OR`, a trailing `--`, `/etc/`, template braces with operators (warning) |
| 4 | Single characters and tags (notice), only a few together block | `<` before a letter, `\|`, backquote, `$(`, `&&`, a quote before `;` or `=`; and a value that starts with two quotes |

`;` is not a level 4 metacharacter: browser headers are full of it (`;q=0.9`, `Windows NT 10.0; Win64`), so every
request would collect notices.

When a request is blocked, inspection stops after the value whose findings made the score reach the threshold (every
category of that value is still reported): a blocked request is cheap, and inspecting its other headers as well would
add about 30% to it (measured with the load test), which an attack flood could use. In detection-only mode, below the
threshold and in "Test a request", the whole request is inspected. The request log keeps every finding with the score
(`Findings` and `Score` columns of `events.db`), the log can be filtered by "attack score at least", and its search also
looks in the findings. A request with findings below the threshold is forwarded and logged as "below the threshold"
(`AttackBelowThreshold`), so the findings can be seen while tuning. The traffic counts name the deciding category: the
finding with the highest score.

**Tuning:** start in detection-only mode (or on one route), raise the level, and look at the request log with the
score filter: add exclusions for what normal traffic triggers, then switch blocking on. A threshold above 5 needs
several findings together; below 5 a single error or warning blocks.

## Corpus run

`tests/Waf.DetectionTests` sends every corpus value through `AttackDetector.Inspect`, built into the request the
gateway would see (`HttpContextWafRequest` over a real `HttpContext`, with ordinary browser headers around it). Each
value is encoded once, as a client must send it: percent-encoded in the path, query, cookie and form; escaped in JSON;
as is in a header, the User-Agent and multipart fields and files. The path is decoded the way Kestrel decodes it. Values Kestrel
would refuse (line breaks or non-ASCII in a header, a null byte in the path) are left out of that place.

The detector runs with the default settings plus `InspectBody`, so the numbers show what the product can catch when
body inspection is on. A value counts as **caught** when the detector reports any finding, in any category: that is
what blocks the request.

### Places

| Place | Request |
|---|---|
| `path` | `GET /p/<value>` |
| `query` | `GET /?page=2&q=<value>` |
| `header` | `GET /` with `X-Request-Info: <value>`: a header the detector does not look at by name |
| `cookie` | `Cookie: session=…; pref=<value>` |
| `form` | `POST`, `application/x-www-form-urlencoded`, field `comment` |
| `json` | `POST`, `application/json`, `{"name":"Anna","comment":"<value>"}` |
| `multipart` | `POST`, `multipart/form-data`, text field `comment` |
| `multipart-file` | `POST`, `multipart/form-data`, the content of an uploaded `note.txt` (`text/plain`) |
| `json-mislabelled` | as `json`, but sent with `Content-Type: image/png` |
| `form-gzip` | as `form`, compressed with gzip (`Content-Encoding: gzip`) |
| `xml` | `POST`, `application/xml`, the value is the whole body |
| `user-agent` | the `User-Agent` header |
| `raw-path`, `raw-header`, `raw-cookie`, `raw-json`, `raw-xml` | normal traffic only: the value is the whole path, header line (`Name: value`), Cookie header or body |

### The corpus

`tests/Waf.DetectionTests/Corpus/`, listed in `corpus.json`. Each file has one value per line, exactly as written:
leading spaces count, and there are no comments (some payloads start with `#`). For each file, `corpus.json` gives
the category it counts towards (`name`), its source and the places it is sent to (attacks without `locations` go to
`path`, `query`, `header`, `cookie`, `form`, `json` and `multipart`). A test fails when a file is not listed, or a listed
file is missing.

**Attacks:**

- `patt/`: lists from [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT, `patt/LICENSE.txt`),
  unchanged, from commit `08ea40e77db3f42ef8f20c65196f3936a19b6c86` (30 October 2026): SQL injection (authentication
  bypass, error-based, time-based, UNION, polyglots), XSS (quick payloads, Brute Logic, polyglots), directory traversal,
  local file inclusion, Unix command execution, server-side template injection, XXE, NoSQL injection and CRLF injection.
  Lists that are fuzzing fragments rather than attacks (event-handler names alone, iconv charset names, single
  characters) were left out.
- `attacks/`: written for this project, for categories without a usable list: Log4Shell/JNDI lookups (with the usual
  obfuscations), server-side request forgery (cloud metadata, loopback and private addresses in decimal, hex, octal and
  IPv6 forms, dangerous schemes), remote file inclusion and PHP stream wrappers, deserialization payloads (Java, .NET,
  PHP, YAML, Node) and attack-tool user agents.

SSRF and remote file inclusion were measured before they had a check (6% and 8%, caught by other categories), so
the numbers of step 65 show its effect.

**Normal traffic** (`benign/`, written for this project): names and prose with quotes and SQL or shell words, CMS
HTML and Markdown, code snippets, URLs, file names, paths, browser and tool user agents, browser headers, real-world
cookies (analytics, consent, session), JSON API bodies and XML documents.

To add payloads, add lines to a file (or a new file plus its entry in `corpus.json`), then update the baseline (below).

### Report

Every run writes a Markdown report: caught/sent per category and place, false positives per kind and place, the
differences with the baseline, every false positive with the signature that matched, up to five missed payloads per
category and place, and the corpus files. In CI it is on the summary page of *Build & test (ubuntu-latest)* and in the
`test-results-*` artifact (`detection-report.md`).

```bash
dotnet test --project tests/Waf.DetectionTests
# report: tests/Waf.DetectionTests/bin/Debug/net11.0/detection-report.md, or set WAF_DETECTION_REPORT=<file>
```

### The baseline (ratchet)

`tests/Waf.DetectionTests/baseline.json` holds, per category and place, the number of values sent (`total`) and caught
or wrongly flagged (`flagged`). The test `Detection_is_not_worse_than_the_baseline` compares every run with it:

- **Worse** (same values, fewer attacks caught or more false positives): the test fails, with the cells concerned. The
  report lists the payloads.
- **Better**, **corpus changed** (a different number of values), **added** or **removed** places: the test fails too,
  until the baseline is updated, so the file always shows the current numbers and an improvement is locked in.

Update it in the same change as the code or corpus change:

```bash
WAF_DETECTION_BASELINE=update dotnet test --project tests/Waf.DetectionTests
```

`update` refuses to write numbers that got worse. When that is intended (for example a signature removed because of
false positives), use `WAF_DETECTION_BASELINE=accept-worse` and explain why in the pull request. The diff of
`baseline.json` shows reviewers exactly what changed.

### Robustness tests

`DetectionFuzzTests` (seeded, so a failure can be repeated) checks that random and mutated input (encodings, case,
HTML entities, full-width characters, comments, inserted fragments, null bytes, lone surrogates):

- never makes the normalizer or detector throw, in any place; neither do random, cut and corrupted bodies with every
  declared type and content encoding (`Random_and_corrupted_bodies_never_throw`);
- never takes more than 250 ms for one value, and large hostile values (64 KB of `%25`, `<`, `' or '`, `../`, …) stay
  well under 2 seconds: linear time;
- normalizes stably: normalizing a normalized value changes nothing. The exception is a value with more encoding layers
  than the three that are decoded: a backend decodes once, so the deeper layers stay inert text.

These tests found three problems in the normalizer, now fixed: a lone surrogate (`%uD800`) made Unicode folding throw,
so the request got 503 and an error with a stack trace in the application log for each such request; `%d` followed by a
null character was decoded as `%0D`; and a comment written with backslashes (`\* … *\`) was only removed by a second
pass. The body fuzz test of step 62 found two more, with the same effect as the lone surrogate: a corrupt Brotli body
(`BrotliStream` throws `InvalidOperationException`), and U+FFFE from UTF-16 read in the wrong byte order (Unicode
folding refuses it).

### Current numbers

From `baseline.json` (December 2026), at sensitivity level 1 with threshold 5 (the defaults). The full report, with
the missed payloads, is on every CI run.

| Category | path | query | header | cookie | form | json | multipart |
|---|---:|---:|---:|---:|---:|---:|---:|
| SQL injection | 98% | 98% | 98% | 98% | 98% | 98% | 98% |
| Cross-site scripting | 98% | 98% | 98% | 98% | 98% | 98% | 98% |
| Path traversal | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| Command injection | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| JNDI / Log4Shell | 97% | 97% | 97% | 97% | 97% | 97% | 97% |
| Template injection | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| NoSQL injection | – | 92% | 92% | 92% | 92% | 92% | 92% |
| CRLF / header injection | 94% | 88% | 94% | 88% | 88% | 94% | 94% |
| Deserialization | – | 96% | 96% | 96% | 96% | 96% | 96% |
| SSRF | – | 100% | 100% | 100% | 100% | 100% | 100% |
| Remote file inclusion | – | 72% | 72% | 72% | 72% | 72% | 72% |
| LDAP injection | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| Mail command injection | 100% | 100% | – | – | 100% | 100% | 100% |
| Server-side include | 100% | 100% | 100% | 100% | 100% | 100% | 100% |

Header injection in a body counts only a line break encoded once more than the body needs (see above), hence the
slightly lower form number (two payloads use an encoding no server decodes). Multipart fields, uploaded text files,
JSON sent as `image/png` and gzip-compressed forms (`multipart-file`, `json-mislabelled`, `form-gzip`) each catch what
a plain form or JSON body catches. XXE in XML bodies: 85% (the misses are documents without an attack in the
PayloadsAllTheThings list). Attack-tool user agents: 100%. Overall: 14,258 of 14,539 attack values caught (98%; 80%
after step 84, 79% before it, 75% before step 65, 65% before step 64, 45% before step 61). The remote file inclusion
misses are remote script URLs in a parameter with an ordinary name (see above).

**False positives:** 14 of 2,109 normal values (1%; 54 of 2,006 before the corpus work after step 84). The corpus has
22 more normal values since then (103 in all places), chosen to look like the new signatures: quotes and `--` in prose, `#` anchors and
colours, `$('#main')`, `Order by 5 pm`, `Tom & Jerry`, escaped tags in HTML, `/nls/` and `/nid/` paths. What is
left is prose that mentions a real attack construct, `Use $(pwd) in your shell script` and `see /etc/hosts in the
docs`, in each of the seven places it is sent: `$(pwd)` is a working command substitution and `/etc/hosts` a
sensitive file wherever they appear, so they stay flagged; an exclusion for the field allows them where such text is
normal.

**Per sensitivity level** (the report's "Sensitivity levels" table; a value counts when its score reaches the
threshold):

| Level | Threshold | Attacks caught | False positives |
|---:|---:|---:|---:|
| 1 | 5 | 14,258 of 14,539 (98%) | 14 of 2,109 (1%) |
| 2 | 5 | 14,368 of 14,539 (99%) | 40 of 2,109 (2%) |
| 3 | 5 | 14,386 of 14,539 (99%) | 98 of 2,109 (5%) |
| 4 | 5 | 14,404 of 14,539 (99%) | 99 of 2,109 (5%) |
| 4 | 3 | 14,414 of 14,539 (99%) | 135 of 2,109 (6%) |

Level 1 now catches nearly what the broader levels catch: level 2 adds one point for 26 more false positives, so it is
worth it only where the extra findings are welcome (an API without free text, say). Levels 3 and 4 mostly add false
positives on prose and HTML (`<a href>`, "select a size from the list"), so they need exclusions. In the corpus each
value is sent alone; in real traffic level 4 notices add up over the values of one request.

## GoTestWAF scan

The CI job *GoTestWAF scan (linux-x64)* builds the `linux-x64` package, starts it with `waf-loadtest serve` (the
load-test backend behind it, body inspection on, ports 18080 and 18500) and runs `wallarm/gotestwaf:0.5.8` against it.
GoTestWAF sends its own attack payloads in many encodings and places (URL, headers, body, JSON, XML, multipart) and a
set of normal requests; 403 counts as blocked, 200 and 404 as passed. `serve` switches off the automatic bans and raises
the per-client connection limits: the scanner is one client that sends every attack, and banning it would cut its
connections (GoTestWAF then reports nearly everything as "unresolved", no answer) instead of measuring detection. The summary page shows the overall score and the
results per test set; the JSON and HTML reports are in the `gotestwaf-linux-x64` artifact.

Since step 84 it is a ratchet: the job fails when the share of attacks blocked falls below
`min_attacks_blocked_percent` or the share of normal requests passed below `min_normal_passed_percent` in
`.github/gotestwaf-ratchet.json` (99% and 100%), and when the scan gives no report. Raise the minimums when detection
gets better. It complements the corpus run because it goes through the real HTTP stack (Kestrel, routing, body
reading) and uses payloads we did not choose.

| | Before step 84 (PR #213) | Step 84 |
|---|---:|---:|
| Attacks blocked | 278 of 674 (41%) | 674 of 674 (100%) |
| of which Base64 | 0 of 235 | 235 of 235 |
| Normal requests passed | 141 of 141 (100%) | 141 of 141 (100%) |

One attack stays "unresolved": a path with a null byte, which Kestrel refuses with 400 before the gateway sees it.

**The same cases offline.** `tests/Waf.DetectionTests/Corpus/gotestwaf` holds GoTestWAF 0.5.8's test cases (MIT,
Wallarm; `LICENSE.txt`). `GoTestWafTests` builds each request as the scanner does (its encoders `Plain`, `URL`,
`Base64Flat`; its placeholders URL path and parameter, form, multipart, JSON request, header, User-Agent, XML and SOAP
body, raw request; GraphQL and gRPC cases are not sent to a plain URL) and runs it through the detector, with the body
read as the gateway reads it. It matched the CI scan request for request (278 of 674 before step 84) and holds the
numbers per test case to `tests/Waf.DetectionTests/gotestwaf-baseline.json`: no normal request may be blocked and no
test case may block fewer attacks (`WAF_DETECTION_BASELINE=update` writes new numbers). The report
(`gotestwaf-report.md`, next to the detection report) lists every attack that got through.

To run it yourself (Linux, or Docker with Linux containers):

```bash
dotnet build tests/Waf.LoadTests -c Release
tests/Waf.LoadTests/bin/Release/net11.0/waf-loadtest serve --gateway "$PWD/artifacts/linux/wafgateway-linux-x64/WafGateway" &
mkdir -p gotestwaf && chmod 777 gotestwaf
docker run --rm --network host -v "$PWD/gotestwaf:/app/reports" wallarm/gotestwaf:0.5.8 \
  --url=http://127.0.0.1:18080/ --noEmailReport --skipWAFIdentification --reportFormat=json,html --reportName=gotestwaf
python3 .github/scripts/gotestwaf_summary.py gotestwaf/gotestwaf.json
```
