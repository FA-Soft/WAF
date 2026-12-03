# Security review

Review of the gateway before its first release (step 36, November 2026): HTTP headers, secrets, fail-closed behavior,
exposure of the admin UI, plus dependencies and static analysis. Method: reading the code of each area, attacking it
in tests, scanning (below), and load tests ([performance.md](performance.md)), which found one of the issues.

**Result: no open high-severity findings.** One high and one medium finding were fixed, two low ones as well; four
low or informational points are accepted and documented.

## Findings

| ID | Severity | Area | Finding | Status |
|---|---|---|---|---|
| SR-1 | High | Admin exposure | DNS rebinding against the loopback admin listener | Fixed |
| SR-2 | Medium | Availability, logging | One application-log line per blocked request: an attack flood slowed all traffic | Fixed |
| SR-3 | Low | Headers | No HSTS for remote admin access | Fixed |
| SR-4 | Low | Headers | Admin UI without Permissions-Policy and cross-origin isolation headers | Fixed |
| SR-5 | Low | Secrets | Data protection keys are not encrypted at rest on Linux | Accepted |
| SR-6 | Low | Detection | Request bodies are inspected only up to `MaxBodyBytes` | Accepted; on by default and with a refuse option since step 63 |
| SR-7 | Info | Availability | No gateway-wide connection limit | Fixed in step 72 |
| SR-8 | Info | Secrets | The first-run setup token is written to the service log | Accepted |

### SR-1 DNS rebinding against the loopback admin listener (high, fixed)

The admin listener binds to `127.0.0.1` and `::1` only, but answered to any `Host` header. A web page open in a
browser **on the gateway machine** could point its own host name at 127.0.0.1 (DNS rebinding) and then use the admin
UI as its own origin. It could read the sign-in and first-run setup forms with their antiforgery tokens, and while no
admin account exists yet, create one, since requests from this machine need no setup token. The real admin's sign-in
cookie is not sent to the attacker's host name, so after setup the risk was limited to guessing passwords (throttled).

Fix: the loopback listener now answers only to `localhost`, `127.0.0.1` and `[::1]`, with any port, so SSH tunnels
keep working. Any other host gets 400 with a one-line explanation (`LoopbackHostGuardMiddleware`). Remote admin
access was not affected: it only answers to its registered host name, over HTTPS, with a matching certificate name
(SNI). Tests: `ListenerTests.Admin_listener_refuses_other_host_names` and
`Admin_listener_answers_to_loopback_host_names`.

### SR-2 WAF events flooding the application log (medium, fixed)

Each blocked or flagged request was written as a warning to the application log as well as to the request log. Under
an attack flood:

- **Every request slowed down.** The console logger blocks its callers once its queue is full, and that included
  legitimate requests. In the load test, blocked requests ran at about 7,000/s with the gateway mostly idle (3 of 20
  cores busy).
- **Very high write volume.** journald on a Raspberry Pi's SD card, or the Windows Event Log for the service, would
  have taken thousands of writes per second.

Fix: at most 60 WAF events a minute go to the application log, and the rest are summarized in one line
(`LoggingWafEventSink.MaxLinesPerMinute`, event ID 201). The summary is written when the minute ends, with the next
event, or at shutdown. The request log (`events.db`) still records every request. Blocked requests now run at about
82,000/s in the same test. Tests: `LoggingWafEventSinkTests`.

### SR-3 and SR-4 Admin UI headers (low, fixed)

- **HSTS:** remote admin access (HTTPS only) now sends `Strict-Transport-Security: max-age=31536000`, so a browser
  never tries plain HTTP for the admin host name. It doesn't cover subdomains, because other sites may run under
  them. The loopback listener is plain HTTP and doesn't send it.
- **More headers:** every admin response now also has `Permissions-Policy` (camera, microphone, geolocation, payment,
  USB, serial and Bluetooth off), `Cross-Origin-Opener-Policy: same-origin` and
  `Cross-Origin-Resource-Policy: same-origin`.
- **Headers already in place:** a strict Content-Security-Policy (no inline scripts or styles, `frame-ancestors
  'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
  `Cache-Control: no-store`.
- **Tests:** `AdminUiTests.Pages_are_sent_with_strict_security_headers`, and
  `RemoteAdminTests.Before_sign_in_only_the_sign_in_page_answers_and_everything_else_is_not_found`, which also checks
  that the 404s reveal none of these headers.

### Accepted

- **SR-5 Keys at rest on Linux.** Certificate private keys, the ACME account key and the AI API key are encrypted with
  ASP.NET Core Data Protection.
  - On Windows the keys themselves are protected with DPAPI for the service account.
  - On Linux there is no equivalent, so the key ring in `/var/lib/wafgateway/keys` is protected only by file
    permissions: the folder is mode 0750 and owned by the `wafgateway` user. Only root and the service user can read
    it, and they can read the data anyway.
  - Use disk encryption if the machine can be stolen.
- **SR-6 Body inspection limits.** Attack detection inspects request bodies when `InspectBody` is on, and only the
  first `MaxBodyBytes` (64 KB). A payload placed after that is not inspected. Since step 63 body inspection is on by
  default for new installations (an existing configuration keeps its value; the dashboard offers to switch it on), and
  `WhenBodyTooLarge` (global and per route) can **refuse** larger bodies with 413, so nothing uninspected reaches a
  backend that only takes small requests, or **log** them. The default stays "inspect the first part", because refusing
  would break uploads. Memory stays bounded: the reader keeps at most `MaxBodyBytes` (plus one byte) in memory and the
  rest of a body spills to a temporary file while it is forwarded; measured with 1 MB and 8 MB uploads on 32
  connections ([performance.md](performance.md)).
  Both settings are documented; switch inspection on for routes that take form or JSON input. Since step 62 the
  limit also applies after decompression, so a compression bomb costs no more than a 64 KB body; multipart bodies
  and bodies with a misleading Content-Type are inspected (see [detection.md](detection.md)).
- **SR-7 Connections (fixed in step 72).** Until step 72 the gateway set no limit on simultaneous connections.
  - Now the public ports limit open connections and new connections per second per client address (IPv6 per /64),
    all connections together and WebSockets, in Kestrel's connection pipeline before TLS, so a refused connection
    costs no handshake. A trusted proxy has its own, higher limit. The admin listener is not limited, so it stays
    reachable during a flood (`FloodProtectionTests`, and the `flood` load test in
    [performance.md](performance.md#flood-protection)).
  - Kestrel limits what one connection can do: 32 KB of headers, 30 MB per body, a header timeout against slowloris,
    a minimum body rate, a maximum of HTTP/2 streams, and its own protection against HTTP/2 rapid reset.
  - Addresses that keep getting blocked are banned for a while (see "Automatic bans" below).
  - On a Raspberry Pi, `install.sh --memory-max` caps the memory the gateway can take.
  - Against floods from very many addresses (a botnet filling the uplink), the network's own protection is still
    needed: limits per address cannot help there.
- **SR-8 Setup token in the log.** Until the first admin account exists, the service log shows a one-time token for
  creating it from another machine. Whoever can read the service log (administrators; on Linux the `adm` and
  `systemd-journal` groups) can use it during that window. The token is single-use and becomes invalid once an
  account exists.

## Checked, no findings

- **Fail-closed.**
  - Public traffic gets 503 while no WAF engine is active, and when evaluating a request throws.
  - There is no fail-open setting.
  - An invalid configuration never replaces the last working one: at startup the gateway falls back to the
    last-known-good version in `config.db`.
  - ACME challenges and the admin UI keep working.
  - Tests: `FailClosedTests`, `WafMiddlewareTests`.
- **Admin exposure.**
  - The admin listener binds to loopback only, and that is not configurable.
  - Requests are classified by the connection's local address, never by the `Host` header (`ListenerTests`).
  - Remote access is off by default. When on, it is HTTPS only, needs a certificate matching the host name (SNI),
    two-factor sign-in and an optional address allowlist. Before sign-in everything except the sign-in pages is an
    empty 404, the same as an unknown address.
  - Sign-in: failed attempts are throttled, accounts lock out, sessions end after an idle timeout.
  - Route sign-in: users and teams are named on a route (`Access`), validated (ranges, at least one name, at least one
    limit). Unknown names grant nothing, are warned about and kept; renaming follows on the routes; deleting one that a
    route names needs a confirmation.
  - Enforcement (`RouteAccessMiddleware`, after the WAF, before the proxy): no session → 302 to `/.waf/access/sign-in`
    (browsers) or 401 (others). Sessions are server-side; the cookie is a 256-bit random token (only its hash is kept),
    `HttpOnly`, `SameSite=Lax`, per route and path, never forwarded. The visitor chooses the idle and maximum time at
    signing in, within the fixed ranges (1 to 60 minutes, 1 to 12 hours, at least one; anything else is refused); they
    are stored with the session and checked against the server's own last-seen time, so an old cookie cannot extend a
    session. Since step 73 the sessions survive a restart: they are written in the background to `identity.db`
    (table `RouteSessions`: the SHA-256 of the token, never the token, so the table cannot open a route; route, user id,
    security stamp, chosen limits, signed-in and last-seen time), restored at start and checked as before, so a password
    or two-factor change made while the gateway was down still ends them. `identity.db` is readable only by the service
    account, and is not part of exports or backups. Off with `KeepSignInsAcrossRestarts: false`. Every request is
    checked against an
    in-memory picture of users and teams (rebuilt before a directory change is answered, and every 2 seconds); the
    security stamp is part of the check. No picture: protected routes 503.
  - Sign-in page: same lockout and per-address throttle as the admin UI, the same message for unknown user, wrong
    password and wrong code, a double-submit token against forged posts, return path limited to this site and never
    the sign-in pages, page only on the route's host names, `default-src 'none'` Content-Security-Policy, no cache.
    Tests: `RouteSignInTests`, `RouteAccessSessionTests`.
  - Users and teams: the admin UI needs the WAF Administrator role (directly or through a team), checked against
    `identity.db` on every request, so removing access is immediate. Other users reach only their own account page
    and a "no access" page. The set of administrators can never become empty: every change that could do it runs in one
    transaction with a count before the commit, one at a time (`AdminDirectoryTests`, `UsersAndTeamsUiTests`).
  - E-mail (MailKit): STARTTLS or TLS; no encryption only for a loopback or local-network relay (checked on save).
    The SMTP password is encrypted with Data Protection, never shown, logged or exported. One receiver per message,
    receivers and subjects without line breaks (no header injection), at most 30 messages per hour, 30-second
    time-out. Messages are logged with receiver and subject only. Tests: `EmailSettingsTests` (with a fake SMTP
    server), `MailSettingsFormTests`.
  - Invited users get a random 20-character one-time password (cryptographic generator, only in the e-mail, stored as
    a hash like every password, one use, 72 hours). It leads to a forced setup of their own password and two-factor
    sign-in; until then no admin page opens. An expired one fails like a wrong password. The e-mail needs a trusted
    channel: whoever reads it within the validity can start the setup first.
  - Cookies are `HttpOnly`, `SameSite=Strict` and `Secure` over HTTPS.
  - Every form has an antiforgery token.
- **Live traffic hub (SignalR, `/hubs/traffic`).** It pushes the dashboard's live numbers once a second.
  - Mapped in the admin pipeline only. On a public port the path is an ordinary public path: 404 without a route,
    or forwarded to the route's backend like any other path.
  - Signed-in admins only: negotiating, WebSockets, Server-Sent Events and long polling all need the session cookie
    (401 without). Remote access applies too: before sign-in the hub is the same empty 404 as everything else.
  - Cross-site use is refused: a request with an `Origin` header other than the admin address itself gets 403. The
    session cookie is `SameSite=Strict` as well, so another site's page cannot use it.
  - An open connection does not outlive its session. Every 10 seconds the gateway checks each connection's session:
    idle timeout, the 8-hour maximum, and the security stamp (sign out other sessions, password or 2FA change).
    When the session has ended, it tells the page and closes the connection. A live connection does not count as
    activity, so it does not keep a session alive.
  - Clients can only call `Watch(route)`. Messages are limited to 4 KB, the route name is checked, and detailed
    errors are off.
  - Load: nothing is counted or built while no dashboard is open. With dashboards open, one snapshot a second is
    built per view (all traffic, or one route), not per viewer.
  - The browser client is `@microsoft/signalr` 11.0.0, served by the gateway itself, unchanged. Its SHA-256 is
    checked by `LicenseTests`. The Content-Security-Policy stays `script-src 'self'; connect-src 'self'`.
  - Tests: `LiveTrafficTests` (unit and integration).
- **Performance page (`/performance`, `/performance/export.csv`).**
  - Signed-in admins only, like every page; the CSV export is a read-only GET (401 without a session).
  - Every parameter of the address is checked: periods from a fixed list, custom times within ten years and never in
    the future, kinds from the known list, sources must be IP addresses, at most 20 of each, route names of normal
    length. Unknown values are ignored. The queries use parameters only.
  - The CSV holds only times and numbers, so a spreadsheet cannot run anything from it.
  - The chart data is a JSON attribute that the page's own script reads; everything is written with `textContent`.
  - The chart library, `uplot` 1.6.32, is served by the gateway itself, unchanged. Its SHA-256 is checked by
    `LicenseTests`. It uses no `eval` and no inline styles, so the Content-Security-Policy stays strict.
  - Tests: `PerformancePageTests`, `PerformanceTests`, `MetricsQueryTests`.
- **Secrets.**
  - Authorization headers, cookie values, request bodies and query strings are not logged; the request log stores the
    path without the query.
  - Since attack detection inspects every header (step 61), a finding in a header could quote part of its value. It
    never does for cookies, `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token` and every header named
    in a header condition of the configuration (API keys): the request log names the header and records
    "(header value not logged)" (`WafEngine.SecretHeaders`; `RequestLogTests`).
  - Exports and backups replace header-condition values (API keys) with a placeholder unless "Include secrets" is
    chosen.
  - The AI API key never leaves the machine.
  - Certificate private keys are encrypted at rest.
  - The traffic counts (`metrics.db`) store only counts per kind, rule name and route, and for bad requests the
    client IP and the requested host and path (as the request log does): no query strings, headers or bodies.
    Client IPs are removed when the request log's age limit removes the request log's entries; networks (/24, /48)
    and countries stay. Countries come from a file on the gateway (`Gateway:Metrics:GeoIpFile`); with that alone no
    address is sent to an outside service.
  - Client locations (ip2location.io) are off by default. Switched on by an admin (audited), the IP address of each
    new public client is sent to `api.ip2location.io` from a background job (never on the request path); local,
    private and reserved ranges are never sent. Answers are kept in `locations.db` (a cache, not in backups) and
    deleted with the request log's age limit. The optional API key is encrypted at rest like the AI key and never
    shown again or exported. "Block" and "Rate limit" on the Performance page only open the editors pre-filled: nothing
    changes until the admin saves, which creates an audited configuration version.
    Response times are kept as counts per histogram bin, route and minute; backends by the address the request log
    shows; nothing per request.
  - IP reputation lists (step 70) are downloaded only when an admin subscribes to one: the gateway fetches the list
    files (https only, no credentials in the address, a generic User-Agent) and sends nothing about its traffic. A list
    source cannot run code or change the configuration: a list only adds addresses that rules choose to use. A bad or
    hostile list can at most block the clients on it (availability), which is why local and private addresses never
    count unless an admin asks for it, why a failed or empty download keeps the last good list, and why the size is
    limited (10 MB, 500,000 entries). The lists are built off the request path; a lookup is a binary search without
    allocations.
- **Traffic counts cannot be used to exhaust memory or disk.** Counts wait in memory up to a fixed limit
  (`Gateway:Metrics:MaxPendingCounts`); beyond it requests are still served but not counted (and that is counted).
  Sources and requested destinations are each limited to 100 per minute plus "other", and in memory to a fifth of
  that limit, so an attack from many addresses or a scan of many paths cannot grow either. Counting never blocks or throws on the request path (`TrafficMetricsTests`). On disk,
  every tier is removed after its retention (at most three years by default; ten years is the hard limit), and the
  coarser tiers keep the top 100 sources and destinations plus "other" as well (`MetricsRollupTests`).
- **Proxy.**
  - `X-Forwarded-For/Proto/Host` are always overwritten, and a client's `Forwarded` header is removed.
  - The client IP comes from forwarded headers only when the request comes from a trusted proxy.
  - The `Server` header is not sent.
  - Error responses when no backend answers (502, 503, 504, and SOAP Faults) never contain backend addresses,
    ports, route or target names, or exception texts; those go to the request log only. They are not cached
    (`no-store`), and the HTML page has no scripts and a `default-src 'none'` Content Security Policy. Tests:
    `BackendErrorTests` (unit and integration, every format). The same holds in every visitor language (English,
    Dutch, French, German): only the texts change, and responses carry `Vary: Accept-Language` so a shared cache
    cannot mix languages (`VisitorLanguageTests`).
  - Only TLS 1.2 and 1.3 are accepted.
  - A host name without a certificate gets no TLS handshake, so no default certificate is ever served.
- **Service accounts.**
  - Linux: a system user without login, `CAP_NET_BIND_SERVICE` as its only capability, `NoNewPrivileges`,
    `ProtectSystem=strict` with only its data folder writable (checked by `deploy/linux/test-install.sh`).
  - Windows: a virtual service account, with the data folder restricted to SYSTEM, Administrators and the service.

## Container image and container mode (step 77)

- **Container mode** (`Gateway:Admin:ContainerMode`) moves the admin listener from loopback to every interface of the
  container, because the host cannot reach a container's loopback. What stays: the listener is still only the admin
  port, chosen by the connection's local port (never the Host header); the Host-header check against DNS rebinding
  (only `localhost`, `127.0.0.1`, `[::1]`); sign-in with the same throttling; first-run setup without an account
  only with the one-time token from the log, because the connection comes from Docker's address, not from loopback
  (`deploy/docker/smoke-test.sh` checks both). What changes: anything that can reach the container's address on port
  8900 reaches the sign-in page and `/metrics`, for example other containers on the same Docker network. The docs
  only show publishing it as `127.0.0.1:8900`; the compose example gives the gateway its own network.
- **Only from the environment:** the setting is accepted only as the environment variable
  `Gateway__Admin__ContainerMode` (the image sets it); in `appsettings.json` or on the command line the gateway refuses
  to start (`ContainerModeTests`), so a normal installation cannot open its admin port by a stray setting. Without it
  the admin listener stays loopback-only: the smoke test starts the image with it switched off and finds the admin port
  closed from another container.
- **The image:** chiseled Ubuntu (no shell, no package manager), the same self-contained build as the packages, a
  non-root user (UID 1654) with no capabilities, `HEALTHCHECK` through `wafctl health` (no curl in the image). The
  compose example adds a read-only root file system, `cap_drop: [ALL]` and `no-new-privileges`, and still works.
- **Supply chain:** release images are built by the release workflow from the packages it just built and tested, scanned
  with Trivy (high or critical findings, with a fix available, stop the release), pushed with an SBOM and a provenance
  attestation (SLSA, `mode=max`), and signed with cosign keyless (the GitHub OIDC identity of the release workflow,
  recorded in Sigstore's transparency log). Trivy sees the Ubuntu packages; the .NET dependencies inside the
  single-file programs are checked by the NuGet vulnerability audit in CI.

## Metrics (step 75)

- **What `/metrics` exposes:** counts and times by outcome, kind, route, rule, limit, list, attack category, cluster,
  destination and host name; the configuration version; queue lengths. No client address, path, query string, header,
  cookie or user name is ever a label (`WafMetersTests`, `MonitoringTests` check the output). Rule and route names and
  the configuration version can tell an attacker something about the setup, so the endpoint is not public:
  - on the admin listener only (127.0.0.1, with the loopback host check against DNS rebinding); a request for
    `/metrics` through remote admin access or on the public ports never reaches it (`MonitoringTests`);
  - on its own port only when switched on: every request needs the bearer token (256 random bits, stored as a
    SHA-256 hash only, compared in constant time) and an address on the allowlist when there is one. Plain HTTP: the
    token can be read on the network path, so the port belongs on a private network.
- **OTLP:** the export goes to the configured endpoint only; its headers (API keys) are encrypted with the Data
  Protection keys, never shown again, and copied to a high-availability standby re-encrypted, like the other secrets.
- **Signature ids** as labels are opt-in: they multiply the series (memory in Prometheus), not the gateway's.
- **Dependency:** `OpenTelemetry.Exporter.Prometheus.AspNetCore` is a prerelease (beta) package of the OpenTelemetry
  project; it only formats the metrics, it receives no input but the scrape request.

## API contract (step 79, part 1)

- **Untrusted document, compiled once:** the OpenAPI document is administrator input, but it may come from anywhere.
  It is read with OpenAPI.NET with external references off (no file or network access from the configuration check:
  a reference to another file is refused) and the YAML reader's limits on depth, nodes and alias expansion (no
  "billion laughs"); at most 5 MB. It is compiled when the configuration is activated, never on the request path; a
  document that cannot be compiled refuses the configuration, also when its contract is off.
- **No slow regex on the request path:** every `pattern` runs on .NET's non-backtracking engine (linear time) with a
  100 ms timeout as a second guard; a pattern it cannot run is not checked and listed as a warning. Schemas that refer
  to themselves are compiled once; JSON nesting is limited to 64 levels; unique-items checks stop at 1,000 items.
- **Positive model, not a replacement:** a request the contract accepts still goes through attack detection (a valid
  string can hold an injection); the contract runs after the rules and rate limits, so an Allow rule still skips it.
- **What is logged:** the reason names the operation and the location (`Body.items[2].price`, `Query limit`) and what
  is wrong, never a string from the request (it could be a password or token); numbers only for parameters. The
  visitor gets a generic text.
- **Credentials:** the security schemes only require that a credential is present (an API key, a bearer token, Basic);
  validating tokens is the route's token requirement (step 80). Mutual TLS and unknown schemes are not checked and
  listed as warnings.
- **Fail-closed:** an exception while checking is handled like any WAF evaluation error: `503`, never forwarded.
- **Responses (part 2):** checked only to log, never to change or hold a response: a tee stream passes every write
  through at once and keeps a copy of at most the inspection limit (64 KB at most, from the shared array pool) for the
  check after the response is complete; an error in that check is logged and cannot affect the response. Properties
  that are not in the response schema are reported by name only, never with their value.
- **Grouped violations:** the contract page groups the request log's contract events by operation and reason with a
  bounded SQL query (one route, at most 30 days, at most 100 groups); the reasons hold no request strings (see above).

## GraphQL (step 81, part 1)

- **Parser cost:** a document is lexed and its tokens counted (`MaxTokens`, default 10,000) before it is parsed, so a
  large document costs a lexer pass only; the parser (GraphQL-Parser, MIT, no reflection, no code execution) is given a
  nesting limit of 256 and its depth error is reported as "depth > N", never a crash. The body is read once, up to the
  inspection limit (64 KB, after decompression with the same output cap as attack detection); a larger body is
  refused as "larger than the inspection limit", not checked in part.
- **Amplification:** depth and field counts follow fragment spreads, memoized per fragment and depth, with counts capped
  at 1,000,000 and at most 100,000 visits, so a document of fragments that each spread the previous one twice (2^n
  fields) is measured in linear time and refused. Fragment cycles are refused outright. Batches are counted before any
  of their operations is parsed.
- **Introspection:** `__schema` and `__type` anywhere in the document (also inside a fragment, under an alias) count as
  introspection; `__typename` does not. `AllowFromNetworks` uses the client address after the trusted-proxy rules.
- **What the client gets:** `400` with a fixed, translated GraphQL error; the reason (with the counts) is in the request
  log only. Log only and global detection-only forward and log instead.
- **Detection:** the GraphQL document itself is not matched against the signatures (its syntax gave false positives);
  every argument, directive argument, variable default and variable is, under its own name, with exclusions per field
  as elsewhere. Variables are taken from the JSON `variables` object, nested to their leaves. A request that is not
  within the limits (also one that does not parse) is refused in Enforce; when it is forwarded (Log only,
  detection-only) its body is inspected as a whole, like any other body, so a broken document hides nothing.
- **Rate limits per operation:** the operations of a request are counted from the parsed document (every operation of
  a batch, every aliased root field), so aliases and batches cannot get around a limit on `login`.

## API discovery (step 82)

- **Request path:** a forwarded request of a route with discovery only builds a small record (names and types) and
  writes it to a bounded channel (`TryWrite`; full: dropped and counted); templates, shapes and the database are
  handled by one background writer. A body sample is taken for at most `ShapeSamplesPerSecond` requests per route
  and only while less than 16 MB of samples wait; the request body is the one the WAF already read (or at most 64 KB
  more), the response is copied by the same tee as the contract's response check, at most 64 KB, uncompressed JSON only.
- **Bounds:** per route at most `MaxEndpointsPerRoute` endpoints and four times as many path nodes; paths with more
  than 20 segments, 404 and 405 answers and static files are not learned. Per endpoint at most 100 query parameters,
  10 media types, 30 status codes, 10 sources (space-saving: a new network replaces the least busy one) and one day
  counter per retention day; per shape 300 properties and 12 levels. A scan of 100,000 random paths stays within the
  limit (unit test) and every request of a 2,000-path scan is answered (integration test).
- **Privacy:** the database is checked by a test for the values a request carried (query values, a path id, JSON
  values, a bearer token, a session cookie): none is in `discovery.db` or its write-ahead log. Sensitive values are
  classified in memory (e-mail pattern, Luhn, IBAN mod 97) and only the verdict is kept. Sources are networks (/24,
  /64), not addresses. Path words before folding can be personal (`/users/anna`); documented, and removed by the
  retention.
- **Credentials:** "with credentials" is an `Authorization` header or a cookie whose name looks like a session
  (`session`, `sid`, `auth`, `token`, `.AspNetCore.`, `PHPSESSID`, …), noted before the gateway removes a token or
  claims. It is a hint for the admin, not an access check.
- **Alerts:** a new endpoint on a stable route and the first 2xx answer without credentials of an endpoint with at least
  20 calls that all had credentials: once per endpoint, in English, with the route and the template (never a value).
- **The draft contract:** generated from names and types only; loose by design (optional parameters and bodies, open
  objects), and set in Log only, so it cannot refuse traffic until an admin reviews it and switches it to Enforce.
- **Admin actions:** the settings are part of the configuration (versioned, audited); the download is a POST with an
  antiforgery token; "Forget" and "Mark as reviewed" change only `discovery.db`.

## GraphQL (step 81, part 2)

- **Schema:** parsed with the same parser when the configuration is activated (5 MB at most); one that does not parse,
  has no query type, or contains queries refuses the configuration, also when the GraphQL checks are off. Only names
  are kept (types, fields, arguments, `@cost` weights). Every field and argument of every operation and fragment is
  checked once (fragments by their type condition, not where they are spread), with `__typename` everywhere and
  `__schema`/`__type` on the query type left to the introspection setting.
- **Cost:** saturating arithmetic up to 10^12, so a document of fragments that each multiply the next by 1,000 is
  refused, never overflows; a fragment's cost is worked out once per operation (cost is linear in the list size).
  List sizes come from literals, the variables sent, or variable defaults; a variable that is missing counts 1, as the
  API then uses its own default.
- **Recursion:** every walk (cycle search, depth, schema, cost) stops at 512 nested calls, so a chain of thousands of
  fragments spreading the next cannot exhaust the stack; such a document is refused for depth.
- **Persisted queries:** a query is matched by the SHA-256 of its text or of its normalized tokens; a request with a
  hash and a query is matched by the query, never by the hash the client claims. A hash-only request passes only when
  the hash is on the list, or the gateway itself checked a query with exactly that hash (remembered in memory, at most
  10,000, forgotten on a configuration change). Otherwise it is answered `PersistedQueryNotFound` in Enforce; in Log
  only it is forwarded unchecked (its variables are still inspected), as Log only forwards everything.
- **Field suggestions:** on the endpoint path only. `Accept-Encoding` is removed toward the backend; an uncompressed
  JSON response is held until complete up to the route's inspection limit, then `errors[].message` lose
  "Did you mean …?" (a non-backtracking pattern) and `Content-Length` is set again. A larger, compressed or non-JSON
  response is passed through unchanged as it streams; nothing else in the response is changed.

## Access tokens (step 80, part 1)

- **Algorithm confusion:** only RS, PS and ES signatures (256/384/512) are accepted; the token's `alg` is read before
  anything else and `none` and every HMAC algorithm are refused, whatever key id they name. The provider's key set is
  filtered to RSA and EC keys for signatures: a symmetric (`oct`) key in it is never used, so a token "signed" with the
  public key as an HMAC secret cannot pass. Encrypted tokens (JWE) are refused as malformed; tokens are read up to 16 KB.
- **What is checked:** the signature with the provider's keys, the issuer exactly as configured (the discovery document
  must name the same issuer, or its keys are not used), at least one audience (a route without one is refused by the
  configuration check: otherwise any token of the tenant for any application would pass), expiry (required) and
  not-before with the route's clock skew (0 to 10 minutes, the gateway's clock), then scopes, roles and claims.
- **Key refresh limits:** keys are read in the background over HTTPS (http only to the machine itself), at most 1 MB per
  document, 15 s per request, no redirects, every 6 hours. A token with an unknown key id triggers a refresh at most once
  a minute per provider, so made-up key ids cannot make the gateway flood the provider; the request itself is refused
  without waiting. A read that fails keeps the last good keys; keys read from another address than the configured one
  are not used. Without keys the route answers `503` (fail-closed), never forwards.
- **Header spoofing:** the headers that carry claims to the backend are removed from every request on the route
  (also on open paths and in Log only) before the claims of a valid token are set; claim values lose control
  characters and are percent-encoded outside ASCII, at most 1,000 characters. Reserved headers (`Host`,
  `Authorization`, `Cookie`, `X-Forwarded-*`, hop-by-hop headers) cannot carry a claim. A token sent in another header
  is treated as a secret header (its value is never logged by attack detection).
- **What is logged:** the reason and, once the signature is valid, the subject (`sub`, else `oid`); never the token or
  a claim of a token whose signature is not valid. The client gets `401`/`403` with `WWW-Authenticate` and a generic
  text. The admin's **Test a token** checks a pasted token in memory only (not stored, logged or sent); the claims it
  shows are marked as not verified.
- **Order:** after the rules (Block and the browser check still come first) and before the rate limits; an Allow rule
  does not skip it. Global detection-only and the route's Log only forward and log instead of refusing.
- **Secrets:** the cached discovery documents and key sets in `config.db` are public data. The client secret of part 2
  is in its own table, encrypted with Data Protection (like the other secrets), never in a configuration version, an
  export or a log; the admin page shows its last four characters only; a standby gets it over the mutual-TLS
  replication channel, re-encrypted with its own keys.

## Sign-in through an identity provider (step 80, part 2)

- **Authorization code flow with PKCE:** a random 256-bit `state`, `nonce` and code verifier per sign-in; the challenge
  is S256. The sign-in under way is kept in memory (at most 10 minutes, 10,000 at a time, used once: a replayed or late
  callback gets 400) and bound to the browser that started it by an `HttpOnly`, `SameSite=Lax` cookie under
  `/.waf/access` whose hash must match (a callback opened in another browser, a login CSRF, is refused) and to the host
  it started on.
- **ID token:** RS/PS/ES only (never `none` or HMAC), signed with the provider's published keys, the discovery
  document's issuer, the client ID as audience, expiry and not-before (2 minutes skew), and the nonce compared in
  constant time. The code is redeemed over HTTPS at the discovery document's `token_endpoint` (http only to the
  machine itself) with the code verifier and the client secret; endpoints that are not https are ignored.
- **Session:** the same server-side session as the local sign-in (random 256-bit token, only its hash kept, per-route
  cookie, idle and maximum time from the route). The provider's tokens are discarded after the check: nothing of them
  is kept, logged or sent to the browser. The session is bound to the provider and to a hash of who may enter: when an
  administrator changes the provider or the groups, roles or domains, the route's sessions end at their next request.
- **Who may enter** is decided once, at sign-in, from the checked ID token's `groups`, `roles` and e-mail claims;
  groups are compared case-insensitively (object ids), roles exactly, e-mail domains as a whole domain after `@`.
- **Redirects:** the return address is a path on the same site (as for the local sign-in); the provider's sign-out
  address gets the route's own address as `post_logout_redirect_uri`. Provider errors are logged with the error code
  and description (control characters removed); the visitor sees a generic page.
- **Logged:** sign-ins and refusals in the login history and the audit log with the provider's subject and name.

## Alert webhooks (step 76, part 2)

- **What is sent:** a title, a short text and facts made by the gateway (host names, account names, addresses of
  sign-ins, the reason the WAF is unavailable, traffic figures). No request content, no secrets. Values in Slack
  messages have `&`, `<` and `>` escaped, so a host or account name cannot become a link or a mention; JSON is written by
  `Utf8JsonWriter`.
- **Where to:** `https://` only, or `http://` to a loopback address; no user name or password in the URL; redirects are
  not followed (a webhook cannot send the gateway elsewhere); connect 10 s and request 15 s time limits. The URL is chosen
  by an administrator, so it is not an SSRF from outside; it may point inside the network.
- **Secrets:** the URL (Teams and Slack put their key in it) and the signing secret (256 random bits) are encrypted with
  the Data Protection keys, never shown again (the secret once, when made), not part of backups or configuration exports,
  and copied to a high-availability standby re-encrypted with its keys. The audit log names the host only.
- **Authenticity:** every message has `X-WAF-Signature`, HMAC-SHA256 over the timestamp and the body; the documented check
  compares in constant time and refuses messages older than 5 minutes. `X-WAF-Delivery` lets a receiver drop repeats.
- **No floods:** each alert once per change (fail-closed and back, a certificate once per certificate and state, a
  Let's Encrypt failure at most daily per host, a traffic notice when it starts and ends); a bounded queue of 100 per
  webhook; retries only for network errors, 408, 429 and 5xx, at most four, Retry-After honoured up to a minute. Alerts
  are raised off the request path.
- **A pair:** only the active gateway sends; the standby keeps quiet, so an alert is not sent twice.

## Event export (step 76, part 1)

- **What leaves the gateway:** only the fields listed in the admin guide. The query string, cookies and other header
  values, bodies, the detail of an event (it can hold the matching snippet), the findings and the details of an audit
  entry are never sent (`SyslogMessagesTests`, `EventExportTests` send secrets in each of these places and look for them
  in every message). Client addresses, paths, host names and user names are sent: that is the purpose of a SIEM; the
  destination is chosen by an administrator.
- **Transport:** TLS checks the server's certificate (host name and chain) against the system's CAs or one CA entered
  for the destination (custom root trust: only that CA, not the system's), without a way to switch the check off.
  Revocation is not checked (syslog servers are often offline from CRLs). UDP and TCP are plain text; the page says so.
- **Secrets:** the client certificate (PKCS#12 with its key) is encrypted with the Data Protection keys, never shown again
  (only its thumbprint), not part of configuration exports, and copied to a high-availability standby re-encrypted with
  its keys. The PFX password is not stored.
- **Injection into the SIEM:** attacker-controlled values (path, host, method, rule names from the configuration) are
  escaped for their format: JSON by `Utf8JsonWriter`; CEF header fields (backslash, pipe) and extension values
  (backslash, equals sign, line breaks); the syslog header fields are reduced to printable ASCII without spaces. No
  message contains a line break, so neither framing (octet counting or one per line) can be broken out of.
- **Never on the request path:** `Offer` checks the filter and writes a struct to a bounded channel per destination
  (`TryWrite`, no waiting); formatting and sending run in the background. A flood of blocked requests, or an unreachable
  or slow server, fills the queue and drops events (counted, a metric and an alert) instead of slowing requests or
  growing memory (lesson of SR-2). Connect and write have time limits; reconnects back off up to a minute.
- **Audit log:** read every two seconds after the newest entry at the time the first destination became active, so
  history is not sent and `wafctl` changes (another process) are included; copies of a primary's entries are skipped.

## Replication channel (step 74, parts 1 to 3)

- **Authentication:** each gateway makes its own self-signed certificate (ECDSA P-256), kept in `ha.json` encrypted
  with its Data Protection keys. Pairing needs a one-time code (16 characters, about 80 bits, valid 10 minutes, usable
  once) shown on the primary to an administrator. The standby proves it knows the code with an HMAC over the code, its
  own and the primary's certificate fingerprint; the primary answers with an HMAC in the other direction. A man in the
  middle without the code cannot produce either, and with the code it would have to present the fingerprints it
  intercepted, which the other side rejects. A wrong code is logged and changes nothing.
- **Transport:** mutual TLS 1.2/1.3 on its own port (`Gateway:HighAvailability:Port`, default 8901). The TLS handshake
  only completes with the paired certificate (or, while a pairing is open, with any certificate, for the pairing
  endpoint only); every endpoint checks the client certificate again. The port is only open while paired or while a
  pairing is open (`HighAvailabilityTests`: no certificate and a foreign certificate are refused).
- **What crosses it:** the active configuration (JSON with its secrets, such as header values of rules) and the audit
  log (part 1); certificates with their private keys, the ACME account key, password hashes, two-factor keys and
  recovery codes, and the SMTP password, Microsoft Graph secret and certificate, AI and location API keys (part 2);
  route sign-in sessions (the hash of the token, never the token, with user id and security stamp), bans, the signed
  signature pack and the downloaded IP lists (part 3). The standby installs the pack only after verifying its signature
  with its own trusted keys, as for any pack.
  The primary decrypts them with its Data Protection keys only to send them over this channel, at the paired standby's
  request; the standby encrypts them with its own keys before storing them (`HighAvailabilityTests`: the stored bytes
  differ, the standby serves the certificate and checks the password). Nothing of it is logged. The standby validates
  and activates the configuration like any change.
- **Trust:** the standby runs what the primary sends: whoever controls the primary's admin UI controls both. A standby
  never sends configuration to the primary. In a split brain the older configuration refuses changes, so the pair
  cannot silently diverge.

## State kept across restarts (step 73)

What the gateway writes so that a restart forgets nothing, all in the data folder (readable only by the service account;
not in exports or backups), all written in the background and never waited for on the request path:

- **Route sign-in sessions** in `identity.db`, table `RouteSessions`: the SHA-256 of the cookie's token (never the
  token), the route, user id, the user's security stamp at signing in, the chosen idle and maximum time, signed-in and
  last-seen time (written at most every 30 seconds per session). Restored at start before the first request, within
  the visitor's limits; the security stamp is checked at the next request as always. Closing an access, signing out
  and expiry delete the row. Off with `Settings.KeepSignInsAcrossRestarts: false`, which also deletes the table's rows.
- **Rate-limit counters** in `ratelimits.bin` (mode 0600 on Linux, written to a new file and moved over the old one):
  per counter the fingerprint of its limit's definition, the client network or route, the window number and two
  counts; no addresses in clear text beyond what the counter key is (an IPv4 address or IPv6 /64 as a number). Taken
  over only by a limit with the same definition. A damaged or foreign file is ignored with a warning; the gateway
  then starts with empty counters, as before.
- **Bans** in `bans.db` (step 72).

## Automatic bans (step 72)

- **What counts:** requests refused by a rule, attack detection, a rate limit or a failed browser check, counted per
  client address (IPv6 per /64) after X-Forwarded-For from trusted proxies is resolved, so one attacker behind a
  proxy does not ban the proxy. Counters, bans and repeat offenders are kept in memory-bounded tables (at most
  100,000 each); a ban is one dictionary lookup on the request path.
- **What cannot be banned automatically:** the loopback address, trusted proxies, the networks of enabled Allow
  rules, and for a day an address an administrator signed in from; "Ban now" refuses them too, so an administrator
  cannot lock themselves out of the remote admin UI by a ban. A spoofed address cannot be banned through
  X-Forwarded-For, because that header is only honoured from trusted proxies.
- **Abuse of the ban itself:** an attacker can only get its own addresses banned. A ban lasts at most `MaxBanHours`
  (24 hours by default) and can be lifted from the admin UI or with `wafctl bans remove`.
- **Logging:** refused connections are counted and summarized once a minute; automatic bans are written to the service
  log at most 30 a minute (the rest summarized), so a flood cannot flood the log (SR-2). Manual bans and unbans are in
  the audit log. `bans.db` holds addresses, times and reasons only.

## Browser check (step 71)

The Challenge action sends browsers to a proof-of-work at `/.waf/challenge` and gives them a pass cookie. What keeps it
from being bypassed or abused:

- **The pass cannot be forged or moved.** Tokens and passes are encrypted and authenticated with the gateway's Data
  Protection keys (purpose `FASoft.Waf.Challenge.v1`; the same key ring as the stored certificates, protected with DPAPI
  on Windows). Each carries its own expiry and is bound to the client's network (IPv4 /24, IPv6 /64), a SHA-256 hash of
  its User-Agent and the host name, compared in constant time; a changed, expired or copied cookie used from another
  network, browser or site is refused (`ChallengeTests`, unit and integration). A pass is checked in memory on every
  request; validation never touches a database.
- **No replay.** The difficulty and nonce are inside the server-issued token, which expires after 5 minutes and gives
  one pass: used nonces are remembered until the token expires (bounded at 200,000). The page cannot lower its own
  difficulty.
- **The check itself is protected.** `/.waf/challenge` is throttled per network (30 requests a minute, memory-bounded),
  is judged by the WAF like every public request (Block rules, attack detection and other rate limits still apply), is
  never challenged itself and is not counted by a limit that sends clients to it, so no redirect loop is possible.
- **No open redirect.** The return address is a path on the same site only (no scheme, no `//`, no backslash, no
  control characters, never a `/.waf/` page); a posted form is not replayed: the visitor returns to the same-site
  `Referer`, otherwise to `/`.
- **The page.** Strict Content-Security-Policy (`default-src 'none'`, the one inline script by its SHA-256 hash,
  `form-action 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`), `no-store`, `nosniff`, `Referrer-Policy:
  no-referrer`, `noindex`; nothing is loaded from another site. The cookie is `HttpOnly`, `SameSite=Lax`, `Secure` over
  HTTPS, and removed from every request before it is forwarded.
- **Limits of a proof-of-work:** it makes each new client network pay CPU time; it does not stop a determined attacker
  with a real browser, and a pass is valid for the whole network for its lifetime. Combine it with rate limits, which
  still refuse a client with a pass that stays over the limit.
- **Search engine verification** trusts the reverse DNS name only when it is under the crawler's documented domain
  (`googlebot.com`, `search.msn.com`, …, with a dot boundary) *and* resolves back to the same address, so an attacker
  who controls the PTR record of its own address is not verified (`SearchEngineVerifierTests`). Lookups run in a
  bounded background queue with a 5-second timeout, only for public addresses whose User-Agent claims a known crawler;
  results are cached in memory (at most 50,000).

## Signature packs (step 69)

Signature packs let FA-Soft add signatures between releases. What protects a gateway from a bad pack:

- **Only FA-Soft can sign a pack.** The gateway has FA-Soft's public key built in (`SignaturePackKeys.Production`,
  ECDSA P-256) and installs only packs with a valid signature by it over the exact pack bytes; a pack changed after
  signing, signed by another key or with an unknown key id is refused, logged and audited (`signatures.refused`). The
  private key exists only as the `WAF_SIGNATURE_KEY` secret of the release workflow (and an offline backup at FA-Soft);
  it is not in the repository or in any package. Changing the key needs a gateway release with the new public key.
- **Every pattern is checked** before a pack is used: it must compile with the non-backtracking engine (no
  backreferences or lookarounds, linear time, no ReDoS), must not match an empty value, ids must not clash with the
  built-in ones, and an engine is built with the pack before anything changes. A stored pack is verified again every
  time it is loaded.
- **What a compromised key or pack could still do:** add signatures that flag normal traffic (false positives that
  block legitimate requests: availability, not confidentiality) or that are deliberately weak. It cannot run code, read
  data, change routes, rules, exclusions or settings, or switch off built-in signatures: a pack only adds patterns. New
  signatures only log during the test period (7 days by default) unless marked urgent, and an administrator can switch
  off a single signature or return to the previous pack at once (also with `wafctl signatures rollback`).
- **Privacy:** updates are off by default. When on, the gateway downloads one file once a day from
  `Gateway:SignatureUpdates:Url` (https only) with a generic User-Agent; nothing about the gateway is sent.

Custom signatures are part of the configuration: they are validated the same way (non-backtracking patterns, at most
2,000 characters and 200 signatures), versioned and audited like every other change.

## Detection quality

How well attack detection works is measured since step 60 ([detection.md](detection.md)): an attack corpus and a
normal-traffic corpus run through the detector in every place of a request, with a committed baseline that CI holds the
numbers to, and a GoTestWAF scan of the published package. Every header and every cookie are inspected since step
61; multipart bodies, compressed bodies and bodies with a misleading Content-Type since step 62; Log4Shell/JNDI,
template injection, NoSQL injection, header (CRLF) injection, XML external entities and unsafe deserialization since
step 64; server-side request forgery and remote file inclusion since step 65 (addresses parsed like `inet_aton`, so
decimal, hex, octal and IPv4-mapped forms of internal addresses are recognized; `Referer` and `Origin` are not checked
for these). New categories start in "log only" on an installation from before the step that added them (its
configuration is upgraded to the current schema version), so an update never blocks traffic that worked before without
the administrator choosing it. The SSRF check looks at the request only: it does not resolve DNS names (a public name
that resolves to an internal address passes), so backends that fetch URLs should still restrict where they connect.

Fuzz tests added with it found three normalizer problems, fixed in the same step:

- **A lone surrogate made detection throw** (low). `?q=%uD800` decoded to a lone UTF-16 surrogate, which Unicode
  normalization refuses. The request was refused with 503 (fail-closed, never forwarded), but each such request also
  wrote an error with a stack trace to the application log, which is not throttled: the same flooding as SR-2. Lone
  surrogates now become U+FFFD before normalization (`InputNormalizer.ReplaceInvalidCodePoints`; since step 62 also U+FFFE, which UTF-16 read in the wrong byte order produces).
- **`%d` followed by a null character was decoded as `%0D`**, because `byte.TryParse` accepts trailing null characters.
  Hex digits are now checked first.
- **Comments written with backslashes** (`\* … *\`) were only removed by a second pass. Backslashes now become slashes
  before comments are removed, as documented.

The body fuzz test of step 62 (random, cut and corrupted bodies with every type and content encoding) found two more,
fixed in that step. Both had the same effect as the lone surrogate above: a 503 and an unthrottled error per request.

- **A corrupt Brotli body made detection throw** (low). `BrotliStream` reports invalid data with
  `InvalidOperationException`, not `InvalidDataException` as gzip and deflate do. A request with
  `Content-Encoding: br` and a corrupt body now has its bytes inspected as they are.
- **U+FFFE made Unicode normalization throw** (low). It appears when UTF-16 is read in the wrong byte order (a body
  declared `charset=utf-16` without a byte-order mark). It now becomes U+FFFD like a lone surrogate.

### Step 84: GoTestWAF gaps

GoTestWAF blocked 278 of 674 attacks before this step (0 of 235 Base64-encoded), now 674 of 674 with all 141 normal
requests passing; the CI scan is a ratchet on those numbers and the same cases run offline in the detection tests.

- **An unterminated `/*` hid the rest of a value** (medium, fixed). The normalizer removed an SQL block comment that
  was never closed up to the end of the value, so `?q=/*<script>…` and `/p/*)(uid=*…` were matched as `/` and `/p`.
  Only complete comments are removed now; a database refuses an unterminated one anyway.
- **Base64 decoding cost and limits.** Only values of 8 to 65,536 characters of the Base64 alphabet are tried; the
  checks before decoding allocate nothing and reject nearly every ordinary value (a space, a dot or a `=` in the middle);
  decoding uses stack buffers up to 1 KB. Decoded text is inspected once (no recursion) with the level-1 signatures only.
  Measured: about 8% of the detection time of a request. Cookies and `Authorization` are not decoded (session tokens,
  Basic credentials). Padding (`AAAA…`, zeros when decoded) is not treated as text: a test caught it being flagged as a
  null byte during development.
- **The end of large bodies.** The rest of a body up to 1 MB is read into the request's buffer (already used to rewind
  it for the proxy; above 64 KB it is a temporary file) to keep its last 8 KB; a chunked body that turns out larger
  stops at 1 MB without a tail. Memory per request: one 8 KB window and a 16 KB read buffer from the pool.
- **A quadratic path found by the benchmark** (fixed before release). The mail check asked for the JSON path of every
  body value, which re-reads the JSON up to the value: a 40 KB JSON body took 17 ms instead of 0.4 ms. The path is now
  worked out only for a finding. The detection benchmarks have a Base64-off variant to keep the cost in view.
- **Antivirus.** The signature source and the GoTestWAF corpus contain attack strings (PHP and ASP web-shell code among
  them); Windows Defender flags them on a development machine. Exclude the repository folder from real-time scanning
  there; the release packages contain the compiled patterns only.

### After step 84: corpus accuracy

The detection corpus went from 80% to 98% of attack values caught and from 54 to 14 false positives (of 2,006, now
2,109 normal values). Three changes inspect less than before, on purpose:

- **`sqli-comment-terminator` is confirmed in code.** A match counts when its quote closes a string the query opened
  (an odd number of that quote up to it), when an escaped quote makes the count unreliable, or when the comment runs to
  the end. Not counted: an even number with text after the comment (`"It's the best" -- a customer`), and a quote right
  after `=`, `:`, `(`, `,` or `[`, which would end the injected string with that character (`admin('#` looks for the
  user `admin(`). Quoted tautologies, `UNION SELECT`, stacked queries and the other SQL signatures are unchanged, so an
  attack that needs more than a comment is still caught by them.
- **Escaped `<` and `>` in HTML stay escaped.** In a value with real tags, `&lt;script&gt;` is text the browser shows;
  only a backend that HTML-decodes such content again before it renders it would turn it into a tag. Without real tags
  around them, escaped brackets are decoded as before.
- **The query string of a `Referer` is not checked for path traversal** (only its path is): it is the query of the page
  the visitor came from. Other categories still apply to the whole `Referer`.

Line breaks in bodies are now inspected when they were encoded once more than the body needs (`%250D%250A` in a form,
`%0D%0A` in JSON): header injection and a new `cmd-newline-command` check run on those, never on the plain line breaks
of a text area. Cost: about 7% more detection time on a clean request (11.8 µs instead of 11.0 µs measured side by
side), 5% on a 40 KB JSON body; allocations unchanged.

## Scanning (automated)

| What | Where | Fails on |
|---|---|---|
| .NET analyzers, every security rule (`AnalysisModeSecurity=All`) | every build (`Directory.Build.props`) | any finding |
| NuGet audit of direct and transitive packages | every restore | high and critical advisories |
| Vulnerable-package report (`dotnet list package --vulnerable --include-transitive`) | CI job *Security scan* | high and critical; lower severities are annotated |
| Deprecated packages | CI job *Security scan* | report only |
| ShellCheck (`deploy/linux/*.sh`) | CI job *Security scan* | errors; warnings are listed |
| PSScriptAnalyzer (`deploy/windows/*.ps1`) | CI job *Security scan* | errors; warnings are listed |
| Dependency updates | Dependabot (`.github/dependabot.yml`), weekly | pull requests, tested by CI |
| Detection corpus and fuzz tests (`tests/Waf.DetectionTests`) | every test run | detection worse than `baseline.json`; any exception or slow value |
| GoTestWAF scan of the `linux-x64` package | CI job *GoTestWAF scan* | attacks blocked below, or a normal request blocked above, `.github/gotestwaf-ratchet.json`; no report |

At the time of the review all of these passed locally: no package with a known vulnerability and no analyzer
findings. ShellCheck and PSScriptAnalyzer were added for CI and first ran there. GitHub's CodeQL and dependency review
need GitHub Advanced Security for a private repository. Add them when the repository becomes public or gets it.

Report vulnerabilities privately: see [SECURITY.md](../SECURITY.md).
