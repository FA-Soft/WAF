<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/waf-logo-dark-transparent.svg">
    <img src="docs/brand/waf-logo-light-transparent.svg" alt="WAF Gateway" width="340" height="160">
  </picture>
</p>

# WAF Gateway

A self-hosted **Web Application Firewall and reverse proxy** written in C#, managed through an easy-to-use web UI. It inspects incoming HTTP(S) traffic, blocks malicious requests, and forwards everything else to the backends you configure (any IP address and port).

Built for personal use (one administrator, a modest number of sites), but designed to production-grade standards: secure by default, fail-closed, observable and maintainable.

**Documentation:** this README (what it does, installation, every setting, building from source) · the [admin guide](docs/admin-guide.md) (running it day to day) · [screenshots](docs/images.md) · [security review](docs/security-review.md) · [performance](docs/performance.md) · [detection quality](docs/detection.md) · [SECURITY.md](SECURITY.md). Packages for Windows and Linux are on the [releases](https://github.com/FA-Soft/WAF/releases) page.

## Highlights

- **Reverse proxy** with routing by host, path and method, to any IP address and port (HTTP or HTTPS backends, WebSockets supported)
- **WAF engine** with IP allow/deny lists (CIDR, IPv4/IPv6), rate limiting, path/method/header rules, and detection of SQL injection, XSS, path traversal, command injection, Log4Shell/JNDI lookups, template injection, NoSQL injection, header (CRLF) injection, XML external entities, unsafe deserialization, server-side request forgery (SSRF), remote file inclusion and attack tools
- **API protection**: OpenAPI contracts, bearer tokens (JWT) from an identity provider, and GraphQL limits (depth, aliases, batches, introspection) with inspection of every GraphQL argument
- **API discovery**: an inventory of the endpoints that really exist behind a route, learned from its traffic (shadow and zombie APIs, endpoints without credentials or with personal data), and a draft OpenAPI contract made from it
- **Fail-closed**: if the engine or its configuration fails, traffic is blocked (HTTP 503), never passed through unchecked
- **Web UI** with plain-language forms, inline help, a sample/template library and one-click presets
- **AI configuration assistant** (optional): describe what you want in a sentence, review a generated diff, then approve it
- **Users and teams**: invite people by e-mail (one-time password, own password and two-factor sign-in required), give them the WAF Administrator role directly or through a team; the WAF always keeps an administrator
- **User-friendly logs**: filter and search what was blocked or routed, and turn any log entry into a route or rule with one click
- **TLS** with Let's Encrypt (automatic renewal) or your own certificates, selectable per hostname
- **Runs on Windows 11, Windows Server and Ubuntu on Raspberry Pi** as a Windows service or systemd service

## How it works

```
Internet ──► :80  ─► ACME challenge / redirect to HTTPS
         ──► :443 ─► TLS (SNI → certificate)
                       │
                       ├─ admin hostname (if registered) ─► Admin UI
                       └─ any other host ─► WAF rules ─► YARP ─► your backends

127.0.0.1:8900 ─► Admin UI (always available, localhost only)
```

Request pipeline for public traffic:

1. ACME challenge responder (only pending tokens; works even while the WAF is unavailable)
2. Client IP resolution (trusted proxies only)
3. Fail-closed guard: `503` with `Retry-After` while no WAF engine is active
4. WAF, judging each request with one consistent, hot-swappable engine snapshot:
   rules (a `Block` rule gives `403`; an explicit `Allow` rule skips the remaining checks), then rate limits (`429`), then attack detection (`403`). If evaluation fails for any reason, the request gets `503`: it is never forwarded unchecked.
5. HTTPS per route: plain HTTP gets a `308` redirect to HTTPS where the route asks for it, and HTTPS responses carry the HSTS header where enabled (see [Redirect to HTTPS and HSTS](#redirect-to-https-and-hsts))
6. [YARP](https://github.com/microsoft/reverse-proxy) reverse proxy with health checks and forwarded headers; when no backend answers, a clear error in the client's format (see [When no backend answers](#when-no-backend-answers))
7. Asynchronous event logging (every block, detection-only match and fail-closed refusal is reported as a security event)

Blocked requests get a generic message without rule names. The admin listener is handled before this pipeline: it is never subject to rules, rate limits, detection or the 503 state, and its `/healthz` reports `Degraded` (with the reason) while the WAF engine is unavailable. If the WAF engine cannot be built at startup, the gateway still starts: the admin UI stays reachable to fix the configuration, and public traffic is refused.

## Supported platforms

| Target | Architecture |
|---|---|
| Windows 10 and 11 | x64 (`win-x64`) |
| Windows Server 2016 or later (optionally with IIS on the same machine) | x64 (`win-x64`) |
| Ubuntu Server 22.04 or later on a Raspberry Pi (64-bit OS) | ARM64 (`linux-arm64`) |
| Ubuntu or another Linux with systemd | x64 (`linux-x64`) |
| Docker (any Linux host, NAS or home server) | amd64 and arm64 (`ghcr.io/fa-soft/wafgateway`) |

[Releases](https://github.com/FA-Soft/WAF/releases) are self-contained single-file builds, so no .NET runtime needs to be installed: `WafGateway-win-x64.zip`, `wafgateway-linux-arm64.tar.gz` (Raspberry Pi) and `wafgateway-linux-x64.tar.gz`, each with its installer, `LICENSE` and `THIRD-PARTY-NOTICES.md`, plus `SHA256SUMS.txt` to check the downloads. The container image `ghcr.io/fa-soft/wafgateway` (amd64 and arm64) holds the same build: see [Docker](#docker).

Built on **.NET 11**, ASP.NET Core 11, EF Core 11 (SQLite) and Blazor.

## Ports

| Port | Bind | Purpose |
|---|---|---|
| 80 | all interfaces | ACME challenge, HTTP→HTTPS redirect, plain HTTP routes |
| 443 | all interfaces | Public traffic, plus the admin UI on the registered admin hostname |
| 8900 (configurable) | `127.0.0.1` and `::1` only | Admin UI, always available |
| optional remote admin port | all interfaces | Only if the registered admin URL includes a port; firewall closed by default |
| 8080, 8443, … | `127.0.0.1` | Local backends, for example IIS |

The WAF owns ports 80 and 443. If IIS or another web server runs on the same machine, move its sites to other ports and add them as routes. Bind local backends to loopback so they are reachable only through the WAF.

> On Windows, IIS uses HTTP.sys, which can reserve ports on all addresses. If the WAF cannot start because 80 or 443 is taken, check the IIS site bindings.

## Admin UI access

![Admin UI dashboard showing the firewall state, the active configuration version, routes and rules](docs/images/admin-dashboard.png)

The [admin guide](docs/admin-guide.md) walks through the admin UI task by task. Its pages: a **dashboard** (live requests per second, firewall state, active configuration version, routes, rules, rate limits and attack detection in plain language), **Performance** (live requests per second, good, bad and failed traffic, bad traffic by kind and by source, and up to three years of history; see [Traffic counts](#traffic-counts)), the **Request log** (see [Logging](#logging)), **Routes** (list, add, edit, enable/disable and delete routes), **Targets** (name a machine and its ports once, so routes forward to "nas · web" instead of an address), **Rules** (rules with any number of conditions, priority, action, per-rule and global detection-only mode, and IP block/allow lists where you paste addresses and CIDR ranges one per line), **Rate limits** (limit, window, what is counted, routes and conditions), **Certificates** (upload your own PFX or PEM certificates, choose their host names, see expiry warnings), **Identity providers** (the OpenID Connect providers whose access tokens routes can require; see [Access tokens](#access-tokens-jwt-from-an-identity-provider)), **Templates and presets** (templates open the route, rule or rate-limit editor pre-filled for common cases such as a load-balanced site, an API key header or login attempts; one-click presets such as "Block common attacks", "Lock a path to your IP addresses" and "Protect a login page" first show a preview of exactly what will change, and applying one twice changes nothing), **Test a request** (describe a request and see whether the firewall would allow or block it, and why, without sending anything) the **configuration history** (open any version to see what it changed, compare it with the running configuration and restore it), the **Audit log**, **Backup and import** (export the configuration as JSON, import a file with a preview of the changes, download a full backup of every version and restore it), **Remote access**, the **AI assistant**, and **Your account** (password, two-factor sign-in, sessions, login history). Every change made in the UI is checked, stored as a new configuration version and applied immediately, without a restart; if someone else changed the configuration in the meantime, the change is refused instead of overwriting theirs. The forms work without JavaScript: buttons such as "Add another condition" re-show the form without saving. The UI is rendered on the server (Blazor, no WebSocket needed), works without JavaScript (only the live numbers and the charts need it), fits a phone screen (wide tables scroll sideways inside their own box), has inline help (`?`) next to settings, and is sent with a strict Content-Security-Policy.

**Color theme.** The theme menu at the top right (**Standard**, **System**, **Light**, **Dark**) sets the UI's colors. **Standard** (the default) uses the FA-Soft company colors: the navy and light blue of the FA-Soft logo, with amber as accent. **System** follows the device's light or dark setting. Another choice than Standard is stored with your account (in `identity.db`), so it applies again at your next sign-in and on every device you sign in from; a change also reaches your other open sessions at their next page. The sign-in page uses the Standard theme.

**Language.** The admin UI speaks English, Dutch (Nederlands), French (Français) and German (Deutsch): every page, form, help text and message. The translations have not been reviewed by native speakers yet; the terms used, how to add or change a text, and what stays English (names, data you entered, stored audit texts) are in [docs/translations.md](docs/translations.md). By default it follows the browser's language: the first of these in the browser's list of preferred languages (`nl-BE` gives Dutch, `de-AT` German), English when none of them is there. The sign-in, two-factor and first-run pages always follow the browser, since nobody is signed in yet. The language menu at the top right (next to the theme switch) sets a language for your account: it is stored in `identity.db` like the theme, applies on every device you sign in from and reaches your other open sessions at their next page; **Browser** removes the choice. Numbers on screen follow the language (1.234 or 1,234); timestamps in the request log and audit log stay ISO 8601 UTC, as in exports. Stored texts keep the language they were written in (audit summaries, descriptions, AI proposals), and the service log, `wafctl` and the installers stay English. The translations ship in the packages (satellite assemblies for `en`, `nl`, `fr` and `de`, inside the single file).

- **Localhost:** always available on `http://127.0.0.1:8900`. It cannot be disabled and needs no hostname or certificate. It answers only when addressed as `127.0.0.1`, `localhost` or `[::1]` (any port, so an SSH tunnel such as `ssh -L 8900:127.0.0.1:8900 pi@raspberrypi` works); any other host name gets 400, so a web page cannot reach it by pointing its own name at 127.0.0.1 (DNS rebinding).
- **Remote:** off by default. The admin turns it on under **Remote access** by registering an admin URL such as `https://admin.example.com`, or `https://admin.example.com:8443` for a port of its own (see [Remote access](#remote-access)).
- **Registration requirements:** 2FA enabled for your account, a valid certificate for that hostname, and a hostname not used by any route.
- **While remote access is on:** HTTPS only, mandatory 2FA, brute-force protection and lockout, an optional IP/CIDR allowlist, idle timeouts, login history, and a generic 404 before login.
- **First run:** the admin account can only be created from the local machine, or with a one-time token printed to the service log.

**Signing in.** Every page of the admin UI needs a signed-in admin account; only the sign-in pages, the first-run page, static files (stylesheet, logo, icon) and /healthz are open. On a fresh install, opening the admin UI leads to **Create the admin account**. On the gateway's own machine (a loopback connection, not passed on by a proxy) only a user name and password are asked. From anywhere else the page also asks for the **setup token**: at startup the gateway writes it to the service log (Windows Event Log or journalctl -u wafgateway), in a warning that starts with "No admin account exists yet". The token is random, works once and is replaced at every restart; as soon as the account exists, the first-run page is closed for good. Passwords need at least 12 characters (no other rules: a few unrelated words make a strong password). Change your password, turn on two-factor sign-in and see the login history under your user name at the top right.

![Sign-in page of the admin UI](docs/images/admin-login.png)

Accounts are stored in identity.db in the data folder, apart from the configuration, so they are not part of exports, backups or restores. The keys that protect the sign-in cookie are kept in the keys folder next to it (on Windows encrypted for the service account), so a restart does not sign you out. **Forgot the password?** Run `wafctl admin reset-password` on the gateway's machine (see [Recovery tool](#recovery-tool)): it sets a new password, unlocks the account and ends all sessions. Locked out after too many attempts? Wait 15 minutes, or reset the password.

**Two-factor sign-in (2FA).** Under **Your account → Two-factor sign-in**, scan the QR code with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password and the like; time-based 6-digit codes) or type the key shown under it, then enter the first code. You get 10 **recovery codes**, shown once: each one signs you in once if you lose your phone, and new ones can be made with your password. From then on, signing in asks for the code after the password. Turning 2FA off needs your password. On the local machine 2FA is optional, and the dashboard reminds you while it is off; remote access requires it.

![Setting up two-factor sign-in with a QR code](docs/images/admin-two-factor-setup.png)

**Brute-force protection and sessions.**

- **Account lockout:** after 5 wrong passwords or 2FA codes in a row, the account is locked for 15 minutes, even for the right password.
- **Per address:** after 10 failed attempts within 15 minutes from one address (for any user name, so guessing names doesn't help), sign-in from that address is refused for 15 minutes.
- **Sessions:** a session ends after 15 minutes without activity (the live view of the request log doesn't count as activity) and 8 hours after signing in. The sign-in cookie is HTTP-only and same-site.
- **Ending sessions:** changing the password, changing 2FA or **Sign out other sessions** ends every other session at its next request.
- **Login history:** every sign-in, failed attempt, lockout and sign-out, with time, address and browser (the last 1,000, at most 90 days). Your account page shows the previous sign-in and the failed attempts since then. For an unknown user name, the name typed is not stored, as it may be a password typed into the wrong field.

**Audit log.** The **Audit log** page shows who changed what, and when: user name, address and time for every configuration change, sign-in, sign-out, lockout, password change, change to two-factor sign-in, ended sessions, backup restore, configuration or backup download (noting whether secrets were included) and log cleanup. Filter it by kind, by user or by configuration version. Every configuration version links to its audit entry, which also lists the routes, rules, rate limits and settings the version changed; the configuration history links back from each version. Entries are stored in `config.db`, are never changed or removed, and survive a backup restore. A restore adds an entry for each restored version that differs from the one it replaces, so every version still has an entry that describes it. Versions stored before the audit log existed get an entry with their author and comment when the database is upgraded. Single failed sign-in attempts are kept only in the login history, so guessing passwords cannot flood the audit log.

![The audit log](docs/images/admin-audit.png)

### Monitoring

Prometheus, Grafana and OpenTelemetry tools can watch the gateway (step 75). `http://127.0.0.1:8900/metrics` on the
admin listener always serves the Prometheus metrics, for a Prometheus on the same machine: requests by outcome, kind and
route, blocks by kind and reason, backend response times (histogram), the fail-closed state, the configuration
version, backend health, certificate days left, ACME failures, queues and drops, sessions, bans, connections and the
pair's state, plus the ASP.NET Core, Kestrel and .NET runtime meters. Labels never carry a client address, a path or a
user name (signature ids only when switched on). `/metrics` is never served on the public ports or through remote admin
access. The **Monitoring** page adds an optional port for other machines (a bearer token, shown once and stored as a
hash, and an address allowlist) and an optional OTLP export (gRPC or HTTP, headers encrypted at rest); changes apply at
once and are audited. Counting a request allocates nothing. Four Grafana dashboards, Prometheus alert rules (tested
with `promtool`) and a Docker Compose stack or installer for Prometheus and Grafana are in
[deploy/monitoring](deploy/monitoring), explained in [docs/monitoring.md](docs/monitoring.md). The exporter is OpenTelemetry's (`OpenTelemetry.Exporter.Prometheus.AspNetCore`,
a prerelease package).

### Event export

The **Event export** page sends the gateway's events to syslog servers and SIEMs such as Graylog, Wazuh, Microsoft
Sentinel or rsyslog (step 76): up to five destinations, each over UDP, TCP or TLS (the server's certificate checked
against the system's CAs or one you enter, an optional client certificate stored encrypted), as JSON or CEF in RFC 5424
messages. Each destination chooses what it gets: security events only (the WAF going fail-closed and back, sign-ins,
lockouts and every other entry of the audit log), also blocked and detected requests, or every request. A message holds
the time, event, decision and status, client address and country, method, host and path, route, rule or signature,
attack category, score and configuration version: never the query string, a cookie or header value, a body or the
matching snippet. Sending never slows down requests: events wait in a queue per destination and are dropped and counted
(`waf_event_export_dropped_total`) when a server is unreachable or too slow. "Send a test event" says in plain words
whether it worked. Examples for rsyslog, Graylog, Wazuh and Sentinel are in the
[admin guide](docs/admin-guide.md#event-export).

On the same page, **webhooks for alerts** (step 76.2) post a message to Microsoft Teams (a Workflows webhook), Slack (an
incoming webhook) or any HTTPS address as signed JSON, when something needs attention: the WAF going fail-closed and
back, a certificate within 14 days of its end or not renewed by Let's Encrypt, unusual traffic starting and ending, an
admin sign-in from an address the account never used and a lockout, and the high-availability pair out of sync. Each
alert is sent once per change and tried again for half a minute; every message is signed with HMAC-SHA256 over a
timestamp and the body (`X-WAF-Signature`), with a secret shown once. The URL and the secret are stored encrypted. Only
the active gateway of a pair sends alerts.

### High availability

Two gateways can run as an **active-passive pair** (step 74; the full guide: [docs/high-availability.md](docs/high-availability.md)): the **primary**, where configuration
changes are made, and a **standby** that receives every configuration version within seconds and serves traffic with
the same engine. On the **High availability** page of the first gateway, **Show a pairing code** opens a pairing for 10
minutes; on the second, **Join as standby** with the first one's address and that code. Each gateway makes its own
certificate; the code proves the exchange of their fingerprints (an HMAC over the code and both fingerprints, in each
direction), so a man in the middle without the code cannot pair. From then on the two talk only over the replication
port, `Gateway:HighAvailability:Port` (default 8901, opened only while paired or while a pairing is open; `0` switches
high availability off), with mutual TLS that completes a handshake only with the paired certificate. Open that port
between the two machines only.

- **Replicated now:** the active configuration (activated on the standby as a new version, with the same checks; it
  says which version of the primary it is) and the audit log. The primary tells the standby at once after every
  configuration change; each side also asks the other for its state every 15 seconds (`CheckIntervalSeconds`).
- **Certificates, accounts and settings** (part 2): uploaded and Let's Encrypt certificates with their keys, the ACME
  account, the users, teams and roles of `identity.db` (password hashes, two-factor keys and recovery codes,
  invitations) and the remote access settings, and the e-mail, AI and location settings. The standby checks for a
  change at every check (by a hash) and then replaces its copies in one transaction per database; secrets cross the
  channel decrypted and are encrypted again with the standby's own Data Protection keys. Administrators sign in on the
  standby with their own password and two-factor code; a session opened on the standby before it was paired ends, as
  its users are replaced. The login history stays per gateway.
- **What a failover must not lose** (part 3): the sign-in sessions of protected routes (so visitors are not signed
  out), the bans (a new or lifted ban is passed on at once; sessions at the next check), the installed signature pack
  (installed on the standby after the same signature check) and the downloaded IP lists (so the standby needs no
  download after a failover). The standby's sets are made equal to the primary's: an access closed or a ban lifted on
  the primary ends there too.
- **Per gateway** (never copied): the request log (`events.db`), the traffic counts (`metrics.db`), the rate-limit
  counters, the location cache (`locations.db`) and the login history.
- **The standby** refuses configuration changes of its own (the admin UI shows a banner "This is the standby of …")
  and does not talk to Let's Encrypt. **Promote to primary** on its page, or `wafctl ha promote` on its machine, makes it
  the primary.
- **Split brain:** when both act as primary, the one with the older configuration refuses changes, with a message,
  until it is made the standby again (**Become the standby of …**).
- The dashboard shows the pair: role, in sync or how many versions behind, last contact. `ha.json` in the data folder
  holds the role, the peer and this gateway's certificate (encrypted with its Data Protection keys).
- **Failover** itself is the network's job. On Linux, keepalived with a shared address: the package contains an
  example configuration for each gateway and a health check on `/healthz` (`keepalived/`), and optionally a notify
  script that promotes the standby when it takes the address. On Windows: a load balancer, Windows NLB or DNS with a
  short TTL.
- **Alert:** when the pair has been out of sync or out of contact for more than 5 minutes, the dashboard shows a red
  alert and the service log one warning.

### Remote access

![Remote access page](docs/images/admin-remote-access.png)

The **Remote access** page makes the admin UI reachable from other machines on an address of its own. It refuses to register the address until two-factor sign-in is on for your account, the host name has a working certificate (uploaded or Let's Encrypt; see [HTTPS and certificates](#https-and-certificates)) and no route uses the host name. Once registered:

- **HTTPS only.** Requests arrive on port 443 (or the address's own port), and both the TLS server name (SNI) and the `Host` header must be the registered host name. Over plain HTTP the host name answers 404, except Let's Encrypt challenges, so its certificate can still be renewed.
- **Hidden before sign-in.** Until you sign in, every address except the sign-in pages answers with the same empty 404 as an unknown address, without redirects or telling headers. Sign in at `https://admin.example.com/account/login`.
- **Two-factor sign-in is mandatory** remotely: an account without it is refused (after the password is checked), and 2FA cannot be turned off over remote access.
- **Allowlist** (optional): addresses and CIDR ranges, one per line; other addresses get the 404. The client address is resolved like public traffic, so it works behind trusted proxies.
- **A port of its own** (`https://admin.example.com:8443`): the gateway opens an extra HTTPS listener on that port at the next start; it serves only the admin UI. Open it in the firewall only if you want it reachable.
- The usual protections apply: lockout, per-address throttling, session timeouts, the login history and the audit log (registering, changing the allowlist and turning it off are recorded).

Turn it off on the page, or on the gateway's machine with `wafctl admin unregister-url` (also when you are locked out); a running gateway applies it within seconds. The settings are stored on this machine only (`identity.db`), never in configuration exports or backups.

The admin UI is exempt from user-defined WAF rules and from the fail-closed 503 state, so a bad rule can never lock you out.

### E-mail

![E-mail settings](docs/images/admin-email.png)

The gateway sends e-mail (for now: the invitations of new users) through an SMTP server set on the **E-mail** page: server, port, security (**STARTTLS**, usually port 587; **TLS** from the start, usually port 465; or **none**, only allowed for a relay on this machine or the local network), the account, the sender, and the address of the admin UI used in links. Most providers need an app password or a relay.

- **Microsoft 365 with an app.** Microsoft 365 usually refuses SMTP sign-in with a password (its security defaults switch it off, and it does not work with two-factor sign-in). Choose **Microsoft 365 with an app (Microsoft Graph)** instead: register an app in Microsoft Entra ID, give it the application permission **Mail.Send** of Microsoft Graph with admin consent, and enter the directory (tenant) ID and the application (client) ID. The app signs in with a **certificate** (recommended: **Make a certificate** creates one here, RSA 3072, valid for two years, and its private key never leaves the machine; download the `.cer` and upload it to the app under *Certificates & secrets*; or upload a PFX file) or a **client secret**. The gateway gets a token from Entra ID with the client-credentials flow (with the certificate: a signed client assertion) and sends with `POST /v1.0/users/{sender}/sendMail` as the sender's mailbox (a user or shared mailbox). Limit the app to that mailbox in Exchange Online (RBAC for Applications). Entra ID's and Graph's refusals are shown in plain words (wrong tenant or app ID, expired or wrong secret, certificate not uploaded, no Mail.Send permission, unknown mailbox). `Gateway:Mail:LoginBaseUrl` and `Gateway:Mail:GraphBaseUrl` (host settings) point elsewhere only for tests or a national cloud.
- The password, the client secret and the certificate's key are stored encrypted (Data Protection, like the AI and ip2location.io keys) and never shown again; an empty field keeps them. The settings stay on this machine: not in configuration versions, exports, backups or the AI summary.
- **Send a test e-mail** shows the server's answer in plain words (refused password, no connection, certificate or security mismatch, time-out).
- One receiver per message, receivers and subjects on one line (no header injection), a 30-second time-out with one retry after a connection failure, and at most 30 e-mails per hour.
- Changing the settings and test e-mails are in the audit log; each e-mail is logged with receiver and subject, never its body.

### Users and teams

![Users](docs/images/admin-users.png)

More than one person can manage the gateway. The **Users** and **Teams** pages manage who can sign in; the built-in **WAF Administrator** role may use the whole admin UI, held by a user directly or through a team. The first account (the first-run setup) is the first administrator, and existing accounts become administrators when you upgrade.

- **Invitations.** A new user gets an e-mail with a random **one-time password** (20 characters, valid for 72 hours and for one sign-in; not even the administrator sees it). With it they sign in once, then must choose their own password and **set up two-factor sign-in** (with recovery codes); until both are done the account can do nothing. Two-factor sign-in cannot be turned off by users made this way. Sending the invitation again, or resetting the password of another user, works the same way and the old one-time password stops working. Inviting needs e-mail to be set up (see [E-mail](#e-mail)); until then the page says so.
- **There is always an administrator.** The change that would leave nobody who can administer the WAF is refused: deleting the last administrator (the first user too), taking the role from them, removing the last member of the only team that has the role, taking the role from that team, or deleting it. The check is made in the same database transaction as the change, so two changes at the same moment cannot together break it. A user who has not finished the invitation does not count.
- **Access is checked on every request** against the database: removing a role, a team membership or an account takes effect at the next request, not at the end of the session. Users without the role can only use their own account page (password, two-factor sign-in, login history).
- **Audited.** User, team, role and invitation changes are in the audit log; so are refusals. Passwords and one-time passwords never are.
- **Recovery.** `wafctl admin list` shows the users; `wafctl admin add --user <name>` makes an administrator on the gateway's machine even when nobody can sign in.
- The accounts are machine-local (`identity.db`): not part of configuration versions, exports or backups.

## Configuration concepts

- **Routes:** match by host, path and/or method, then forward to a destination IP/hostname and port, or to a target.
- **Targets:** a named machine (`nas`) with labelled ports (`web` → 5000, `admin` → 5001). Routes forward to "nas · web"; when the machine's address or a port changes, it is changed in one place (see [Targets](#targets)).
- **Rules:** each has a name, conditions, an action (Allow, Block or LogOnly), a priority and an enabled flag. Rules can run in detection-only mode, per rule or globally.
- **Certificates:** Let's Encrypt (HTTP-01, with a staging switch) or your own PFX/PEM, per hostname (see [HTTPS and certificates](#https-and-certificates)).
- **Versions and rollback:** every change is stored as a configuration version. An invalid change never replaces the last working configuration, and any version can be restored.
- **Import/export:** the configuration (or any earlier version) can be exported to JSON and imported again, with a preview of the changes; export followed by import yields the identical configuration.
- **Backup and restore:** a full backup (`.zip`) holds every configuration version and which one is active. Restoring it replaces the history after checking everything; the previous `config.db` is kept as `config.before-restore-<time>.db` in the data folder.
- **Secrets in exports:** values of header conditions (such as API keys) are replaced by `[secret not exported]` unless "Include secrets" is ticked. Importing or restoring such a file keeps the values the gateway already has for the same rule and condition; where it has none, the import is refused instead of activating a placeholder.

### Routes in `appsettings.json`

Routes are normally managed in the admin UI. On a fresh install they can be seeded from `Gateway:Routes` (see *Where the configuration lives* below); this is the format:

```json
"Gateway": {
  "Routes": [
    {
      "Name": "api",
      "Match": { "Hosts": ["api.example.com"], "PathPrefix": "/api", "Methods": ["GET", "POST"] },
      "Destinations": [ { "Scheme": "http", "Address": "10.0.0.5", "Port": 8080 } ],
      "PreserveHost": true,
      "AllowInvalidBackendCertificate": false,
      "HealthCheck": { "Path": "/health", "IntervalSeconds": 10, "TimeoutSeconds": 5 },
      "Https": { "RedirectHttp": true, "Hsts": true }
    }
  ]
}
```

- **Match:** all given conditions must match; leave one out to match anything. `Hosts` accepts `*.example.com`. `PathPrefix` matches whole path segments (`/api` matches `/api` and `/api/users`, not `/apix`); the most specific route wins, and the path is forwarded unchanged. Requests that match no route get 404.
- **Destinations:** IP address or host name, port, `http` or `https`, or a target and port label (see [Targets](#targets)). Several destinations share the load; WebSockets are supported.
- **PreserveHost** (default `true`): the backend receives the client's original `Host` header, as IIS host bindings need.
- **AllowInvalidBackendCertificate** (default `false`): accept a self-signed certificate from an HTTPS backend you control.
- **Inspection** (optional): body inspection for this route where it differs from `Settings.AttackDetection`: `InspectBody` (`true`/`false`), `MaxBodyBytes` and `WhenBodyTooLarge`. Every value left out follows the global setting, e.g. `"Inspection": { "MaxBodyBytes": 16384, "WhenBodyTooLarge": "Refuse" }` for an API that only takes small JSON, or `"Inspection": { "InspectBody": false }` for an upload-only route. `WhenBodyTooLarge` (also global, default `InspectFirstPart`) decides what happens to a body larger than the limit (after decompression): `InspectFirstPart` inspects that much and forwards the request; `Refuse` answers `413` with a short message in the visitor's language, so nothing uninspected reaches the backend; `LogOnly` inspects the first part, forwards and marks the request in the request log ("body partly inspected"). Refusals count as bad traffic on the Performance page.
- **Https** (both default `false`): `RedirectHttp` sends plain HTTP requests to HTTPS, `Hsts` adds the Strict-Transport-Security header; see [Redirect to HTTPS and HSTS](#redirect-to-https-and-hsts). With both off the route also works over plain HTTP.
- **HealthCheck:** with a `Path`, each destination is probed and taken out of rotation while it fails. Passive checks (failed requests) are always on.
- **ErrorMessage** (optional): one line of at most 300 characters for visitors when no backend answers, e.g. `"Planned maintenance until 14:00"`; see [When no backend answers](#when-no-backend-answers). **ErrorMessageTranslations** (optional) holds the same message in Dutch, French or German: `{ "nl": "Gepland onderhoud tot 14:00", "de": "Geplante Wartung bis 14:00" }`; visitors in other languages get `ErrorMessage`.
- **Failover:** a destination with `"Failover": 1` (2, 3, …) only gets traffic while no primary destination is healthy; see [Failover](#failover).
- **Forwarded headers:** `X-Forwarded-For`, `-Proto` and `-Host` are always set by the gateway; values sent by clients are overwritten and a client `Forwarded` header is removed. `X-Forwarded-For` carries the resolved client IP (see below).

#### Failover

A route can have **failover destinations**: a second network address of the same machine, or another machine that can take over. They get no traffic while a primary (a destination without `Failover`) is healthy.

```json
"Destinations": [
  { "Address": "10.0.0.5", "Port": 8080 },
  { "Address": "10.0.1.5", "Port": 8080, "Failover": 1 },
  { "Target": "nas", "TargetPort": "web", "Failover": 2 }
]
```

- **Which destination:** traffic goes to the healthy primaries, shared as usual. Only when none is healthy does it go to failover 1, then 2, and so on; failovers with the same number share the load. A failover can be an address, or a target and port label, including a target found by its MAC address. A route needs at least one primary.
- **Detection:** the route's health check (`HealthCheck.Path`) and failed requests. A primary that **refuses** the connection, or does not accept it within 5 seconds, is skipped at once: the same request goes to the next candidate, so visitors don't see the outage. A request whose sending has started is **never sent again** (that would not be safe for a POST): it gets the error. Set a health check path so a backend that stops answering is noticed within the check interval.
- **Back to the primary** once it has been healthy for 30 seconds (the hold time), so a primary that keeps going up and down does not bounce traffic back and forth. Without a health check, a primary that refused connections is tried again after 30 seconds.
- **Nothing healthy at all:** the route answers `503`.
- **Visible:** the Routes page shows "On failover 1 since 2026-11-24 10:42 UTC" and the dashboard warns. The request log names the destination that served each request, e.g. `http://10.0.1.5:8080/ · failover 1`. Switching to the failover and back is written to the service log (event IDs 900 and 901; 902 when nothing is healthy, 903 when a request was sent to the next destination).
- **In the route editor:** the backends go in **Backends**, the failovers in **Failover backends**, one per line, in the order they take over. **Add as failover** adds a target there.
- **Host settings** (`Gateway:Failover`, normally left out): `HoldTime` (default `00:00:30`), `ConnectTimeout` (`00:00:05`, for routes with failover destinations) and `RefusedPeriod` (`00:00:30`, how long a destination that refused a connection gets no traffic).

#### When no backend answers

When a route matches but no backend gives an answer, the client gets a short error with the right status, in the format it expects, instead of an empty response:

| Case | Status |
|---|---|
| No healthy backend (also after failover), or a target that is not found | `503`, with `Retry-After: 30` |
| The connection was refused or reset, or the backend's answer was invalid | `502` |
| The backend did not answer in time | `504` |

- **Format**, from the request:
  - a SOAP request gets a SOAP Fault: SOAP 1.2 (`env:Receiver`) for `application/soap+xml`, SOAP 1.1 (`soap:Server`) for `text/xml` with a `SOAPAction` header. As SOAP over HTTP requires, Faults come with HTTP **500**. The gateway's status (502, 503 or 504), its meaning, the request ID and the time are in the Fault's detail element (`gw:gatewayError`, namespace `urn:fa-soft:waf-gateway:error`);
  - otherwise the `Accept` header decides, then the request's `Content-Type`: JSON (`application/json`, `*/*+json`) gets `application/problem+json` and XML (`application/xml`, `text/xml`, `*/*+xml`) gets `application/problem+xml` (RFC 9457), with `type`, `title`, `status`, `detail`, `requestId` and `time`;
  - anything else, browsers included, gets a short HTML page: "This site is temporarily unavailable. Please try again in a few minutes.", with the logo, the status, the request ID and the time. It has no scripts and follows the visitor's light or dark setting.
- **The route's message** (`ErrorMessage`, "Message for visitors" in the route editor) is shown in every format: in the page, as `message` in JSON and XML, and in the Fault.
- **In the visitor's language:** English, Dutch, French or German, from the browser's `Accept-Language` (the first of these it prefers; English otherwise). That covers the page, the `title` and `detail` of the problem details, the Fault's reason, and the route's message when it has a translation (else its English text). The answer says its language (`Content-Language`, `<html lang>`, `xml:lang` of a SOAP 1.2 reason) and carries `Vary: Accept-Language`, so a cache never gives one visitor another's language. What programs read stays the same in every language: the status codes, the problem `type` (`about:blank`), the SOAP fault codes, and the gateway's status and English status phrase in the Fault detail (`gw:status`, `gw:title`).
- **Nothing internal:** no backend address, port, route or target name, or exception text. Those are in the request log ("No backend available", "Backend error: …", "Backend timeout", and the backend tried); search it for the request ID shown on the error. Responses have `Cache-Control: no-store`, and `HEAD` requests get the headers only.
- **The dashboard** counts these errors per route since the gateway started.
- A failure after the response has started (halfway through a download) just ends the connection. The gateway's own answers (403 blocked, 429 rate limited, 503 fail-closed) are short plain texts, in the visitor's language too, with the same `Content-Language` and `Vary` headers; 404 for a request that matches no route is the server's empty answer.

![The error page a browser gets when no backend answers](docs/images/error-page.png)

### Protecting a route with a sign-in

A route can require a sign-in of chosen **users and teams** (see [Users and teams](#users-and-teams)), for example an admin page or the settings of a web application. The settings of a route, in the route editor (section **Sign-in**), in the configuration JSON as `Access`, or with the preset **Protect a path with a sign-in**:

```json
"Access": { "Enabled": true, "Users": ["anna"], "Teams": ["Operations"], "IdleMinutes": 5, "MaxHours": 4 }
```

- **Users and teams** are named, not numbered: they live in `identity.db`, not in the configuration. A name that does not exist gives nobody access (fail closed), and the editor and the import preview warn about it. Renaming a user or team in the admin UI renames it on the routes too (one new configuration version); deleting one that a route names asks for a confirmation, and the name stays on the route.
- **How long the access lasts** is chosen by the visitor on the sign-in page, whichever comes first: minutes without requests through the route (1 to 60) and/or hours after signing in (1 to 12), at least one. The route's **`IdleMinutes`** (default 5) and **`MaxHours`** are the values the page starts with (0 = empty). `Enabled` needs at least one user or team.
- **Administrators get no automatic access**; they must be named like everyone else.
- **Only a part of a site:** make a separate route for the path (path prefix `/admin`) in front of the public one, with the same host names and backends. The preset does exactly that.
- Changes are normal configuration versions: audited, in the history, exported and imported with the rest.
- **What a visitor sees.** A browser without a valid session is sent (302) to the gateway's own sign-in page on the same host, `/.waf/access/sign-in`; an API client gets `401` with `WWW-Authenticate: Gateway` and a JSON body with the sign-in address. The page asks the user name and password and how long to stay signed in, and the authenticator code (or a recovery code) when the user has two-factor sign-in. Afterwards the visitor goes back to the page they asked for (only a path on the same site). `/.waf/access/sign-out?route=<name>` ends the session.
- **The path `/.waf/access` is reserved** on the hosts of protected routes: it is never forwarded.
- **Sessions** are checked in memory and identified by a random token in an `HttpOnly`, `SameSite=Lax` cookie (one per route, with the route's path prefix as cookie path, `Secure` over HTTPS). The backend never receives that cookie. Since step 73 a restart (an update, a reboot) keeps them: they are written in the background to `identity.db` (the SHA-256 of the token, never the token; the route, user, security stamp, the chosen limits and the last request, at most every 30 seconds) and restored at start, before the first request, within the limits the visitor chose. Closing an access deletes it there too. `Settings.KeepSignInsAcrossRestarts: false` (the **Open routes** page) keeps nothing, and a restart ends all sessions.
- **Checked on every request**, from an in-memory picture of the users and teams (no database on the request path): removing a user from a team, deleting a user or taking a name off a route ends the access at the next request; a new password or a two-factor change ends the user's sessions; a user who has not finished the invitation cannot sign in. If the picture cannot be made, protected routes answer 503 (fail closed); public routes are not affected.
- **The same protection as the admin UI:** wrong passwords lock the account after 5 attempts, 10 failures from one address block it for 15 minutes (429), the form has its own token against forged posts, and the page loads nothing from elsewhere (strict Content-Security-Policy). The same message for an unknown user, a wrong password and a wrong code.
- **Logged:** turned-away requests are in the request log as **needs sign-in** (counted as good traffic, not as attacks); sign-ins and refusals are in the login history, and successful sign-ins and refusals for want of access in the audit log, with the route.
- **Open routes.** Users sign in to the admin UI with the same account: someone who is not a WAF Administrator lands on **Your open routes** (`/account/routes`), the routes they opened with when they signed in, their last activity and when the access ends, and can close each one. A WAF Administrator sees everybody's under **Open routes** (`/open-routes`, filtered by route), and on a route's page under **Open now**, and can close one access or all of a route. Closing ends the session in memory, so the next request (in any browser) needs a new sign-in; every close is in the audit log (`route.closed`).
- The sign-in runs after the WAF checks, so rules, rate limits and attack detection also protect the sign-in page. Only the request that opens a WebSocket is checked; an open WebSocket is not closed when the session ends.

**Sign-in through an identity provider (step 80.2).** Instead of the gateway's users and teams, a route's visitors can
sign in at the company's OpenID Connect provider (Microsoft Entra ID, Auth0, Keycloak, Google, …), so old or internal
applications without a login of their own are behind single sign-on. Give the provider (page **Identity providers**) the
gateway's **client ID** and **client secret** (kept encrypted in `config.db`, never in the configuration or an export,
copied to a standby over the replication channel), and choose it in the route's **Sign-in** section (**Who signs in**),
in JSON:

```json
"Access": { "Enabled": true, "IdleMinutes": 30, "MaxHours": 8,
            "IdentityProvider": { "Provider": "entra", "Groups": ["6f1c…"], "Roles": [], "EmailDomains": ["contoso.com"], "SignOutAtProvider": true } }
```

- **Who may enter:** every user the provider signs in, or only members of one of the **groups** (the `groups` claim),
  holders of one of the **app roles** (`roles`), or users with an e-mail address in one of the **domains**. Anyone else
  gets a clear "no access" page with a link to sign in with another account.
- **The flow:** the authorization code flow with PKCE (S256), a random `state` bound to the browser by a short-lived
  cookie and used once, and a `nonce` checked in the ID token. The provider sends the visitor back to
  `https://<the route's host>/.waf/access/callback` (register that redirect URI at the provider for every host name of
  the route). The gateway redeems the code with the client secret, checks the ID token (signature with the provider's
  keys, issuer, the client ID as audience, expiry, nonce), and starts the same server-side session as the local
  sign-in, for the route's idle and maximum time: a random cookie; the provider's tokens are never kept and never sent
  to the browser.
- **Sessions** appear under **Open routes** with the user's name and e-mail address and can be closed there; changing
  who may enter ends the open sessions of the route, so everyone is checked again. **Sign-out** ends the session and,
  with `SignOutAtProvider`, sends the visitor to the provider's `end_session_endpoint`.
- **Logged:** sign-ins and refusals are in the login history and the audit log with the provider's subject and name
  (`Jane Doe <jane@contoso.com> (entra)`), never a token or code.
- **Secret expiry:** optionally enter the day the client secret expires at the provider. From 30 days before, the
  dashboard shows a notice; with e-mail set up, every WAF Administrator with an e-mail address gets a warning 30, 14, 7
  and 1 day before and on the day itself, each once (not from a standby). Without a date, nothing is warned about.

![The sign-in page](docs/images/public-sign-in.png)

![The sign-in of a route](docs/images/admin-route-sign-in.png)

### API contract (OpenAPI)

A route can enforce the contract of the API behind it (step 79): upload its **OpenAPI** description (3.0, 3.1 or 3.2,
JSON or YAML, at most 5 MB) on the route's **API contract** page (route editor → *API contract*), and every request is
checked against it before it reaches the API. This is a positive security model: instead of looking for known attacks,
the gateway only lets through what the API says it accepts. In this order, stopping at the first problem:

1. **The endpoint**: a method and path the contract does not have gets `404` (or `403`, a setting). Paths outside the
   contract can be let through (`/health`, `/.well-known`); a CORS preflight always passes; `HEAD` may use a `GET` operation.
2. **Parameters** (path, query, header, cookie): required ones present; type (`integer`, `number`, `boolean`, arrays),
   enum, length, range, pattern and format (`date-time`, `date`, `uuid`, `email`, `uri`, `ipv4`, `ipv6`, `hostname`,
   `byte`, `int32`, `int64`). Unknown query parameters: allowed, logged or refused (a setting).
3. **The body**: a content type the operation accepts (else `415`); JSON and form bodies (up to the inspection limit)
   against their schema: required properties, types, `additionalProperties: false`, enum and `const`, lengths, ranges,
   array sizes and unique items, `allOf`/`anyOf`/`oneOf`/`not`, nesting up to 64 levels.
4. **Credentials** of the operation's security schemes: the API key header, query parameter or cookie, or an
   `Authorization` header with the right scheme, must be there (validating a token is the route's **Token**, below).

A refused request gets `400` with a short text in the visitor's language; the request log shows the operation and the
exact reason ("Body: property `isAdmin` is not allowed", "Query `limit`: 5000 is above the maximum 100") and the
Performance page counts "Refused by the API contract". **Log only** (the mode after an upload) forwards everything and
logs "would be refused by the API contract"; **Enforce** refuses; **Off** keeps the document without checking.
Attack detection still inspects what the contract accepts. The contract is part of the configuration (the route's
`Api` section): versioned, audited, exported and restorable; a document that is not valid OpenAPI 3.x, or refers to
other files, is refused with the reader's message. It is compiled when the configuration is activated, never per
request: checking a 2 KB JSON body takes about 0.02 ms. Patterns run on the non-backtracking regex engine; a pattern it
cannot run (back-references, look-arounds), formats and keywords that are not checked, and object schemas that allow
extra properties are listed on the page as warnings. Reading the document uses OpenAPI.NET (Microsoft.OpenApi, MIT).

The contract page also lists the route's **violations** of the last 24 hours, 7 or 30 days, grouped by operation and
reason with their counts and links to the request log (which has an **API contract** view): what to complete in the
description before switching to Enforce. **Responses** are checked too, always log only (step 79.2): a status the
operation does not describe, a content type it does not list, or a JSON body against its response schema. In a
response, a property the schema does not describe is reported even without `additionalProperties: false` (a data leak
such as `passwordHash`), and so is a `writeOnly` property such as a password. The response goes to the client unchanged
and at once; a copy of its first part (up to the route's inspection limit, at most 64 KB) is checked when it is
complete, so a compressed or longer response is not checked.

### Access tokens (JWT) from an identity provider

A route in front of an API can require a valid **bearer token** (step 80), so the API only gets requests of someone
who is signed in, even when it does not check tokens itself. Add the company's OpenID Connect provider on the
**Identity providers** page (Microsoft Entra ID, Auth0, Keycloak, Google, …: a name and the issuer, e.g.
`https://login.microsoftonline.com/<tenant>/v2.0`; **Test** reads it without saving), then set the route's **Token**
page (route editor → *Token*): the provider, the accepted **audiences** (the API's application ID URI, e.g.
`api://shop`; at least one), and optionally the **scopes** and **roles** the token must have (every one), **required
claims** with their values (e.g. `tid` = the company's tenant), the clock skew (default 2 minutes), paths that need no
token (`/health`), and where the token is (`Authorization: Bearer`, another header or a cookie).

The gateway reads the provider's discovery document and public signing keys over HTTPS in the background, keeps them in
`config.db` (a restart works without internet), reads them again every 6 hours, and at once when a token is signed with
a key id it does not know (a key rotation; at most once a minute per provider). Nothing is fetched on the request path.
Every request is then checked with `Microsoft.IdentityModel.JsonWebTokens` (MIT): the signature with the provider's keys
(RS, PS and ES only; `none` and HMAC tokens are always refused), issuer, audience, expiry and not-before, then the
scopes, roles and claims. A missing or invalid token gets `401` with `WWW-Authenticate: Bearer error="invalid_token"`,
a valid token without what the route requires `403` (`insufficient_scope`), and `503` while the provider's keys were
never read; the client gets no details. The request log shows the reason (`expired`, `wrong audience`, `unknown key`,
`missing scope`, …) and the token's subject, never the token; it has a **Token** view, and the Performance page counts
"Refused: no valid token". **Log only** forwards and logs "would be refused"; **Enforce** refuses; **Off** keeps the
settings. The check runs after the rules (an Allow rule does not skip it: it is identity, not filtering) and before the
rate limits, which can count **per signed-in user** (the token's subject) instead of per address.

Optionally the gateway passes claims to the backend as headers (`X-User-Id = oid`, `X-User-Email = preferred_username`;
the same headers sent by the client are always removed first, so they cannot be forged) and removes the token before
forwarding. The route's Token page and **Test a request** take a pasted token and tell whether it would pass and why;
it is not stored or logged. Websites can let their visitors sign in through the same provider: see
[Protecting a route with a sign-in](#protecting-a-route-with-a-sign-in).

### GraphQL endpoints

A route in front of a GraphQL API can get **GraphQL limits** (step 81; route editor → *GraphQL*). GraphQL sends
everything to one endpoint and lets the client choose what to fetch, so one request can nest a query deeply, repeat a
field hundreds of times under aliases (`a1: login(…) a2: login(…)`), batch many operations or ask for the whole schema.
The gateway reads every request to the endpoint paths (default `/graphql`): `POST` with JSON (also a batch, a JSON
array) or `application/graphql`, and `GET` with `?query=`. It parses the document with
[GraphQL-Parser](https://github.com/graphql-dotnet/parser) (MIT) and refuses it when it goes over a limit:

| Limit | Default | Counted |
|---|---|---|
| `MaxDepth` | 10 | nesting of selections, fragments counted where they are spread |
| `MaxAliases` | 30 | per operation |
| `MaxFields` | 500 | per operation, fragments counted where they are spread |
| `MaxBatch` | 5 | operations per HTTP request (1 forbids batching) |
| `MaxFragments` | 100 | fragment definitions per document |
| `MaxDirectivesPerField` | 5 | directives on one field |
| `MaxTokens` | 10,000 | the size of the document, counted before it is parsed |

Fragments that spread each other in a cycle are always refused. **Introspection** (`__schema`, `__type`) is blocked by
default, or allowed for everybody or only from `IntrospectionNetworks` (addresses or CIDR ranges). A refused request
gets `400` with a GraphQL error (`{"errors":[{"message":"Query refused by the gateway"}]}`, in the visitor's language);
the request log shows the reason (`depth 14 > 10`, `120 aliases > 30`, `introspection blocked`, …) in the **GraphQL
limits** view, and the Performance page counts "Refused by GraphQL limits". `Mode` is `LogOnly` (the default: forwarded,
logged "would be refused"), `Enforce` or `Off`. The check runs after the rules and the token, before the rate limits.

Within the limits, **attack detection** inspects every argument and variable on its own, named as in the query
(`login.password`, `@include.if`, `$id`, `$input.email`), instead of the request body as a whole, so GraphQL syntax
itself (braces, `$`, `...`) no longer looks like an attack and a payload in a variable is still found. A **rate limit**
can count GraphQL operations instead of requests (`CountGraphQlOperations`: every operation of a batch and every
aliased root field counts, so 100 login mutations in one request count 100) and only one operation or root field
(`GraphQlOperation`, e.g. `login`). Checking a typical query takes about 0.015 ms; a dense 64 KB document is refused at
the token limit before it is parsed (parsing one with the limit raised takes about 5 ms).

Beyond the shape of a query (step 81.2):

- **Cost** (`MaxCost`): every field costs 1, and what is selected below a field with a `first`, `last`, `limit` or
  `pageSize` argument (a number or a variable) counts that many times, so `users(first: 100) { friends(first: 100)
  { name } }` costs 10,101 and is refused with a limit of 1,000. Fields that cost the API more get a cost in
  `FieldCosts` (`Query.search = 10`, or `search = 10` in every type) or in the schema (`@cost(weight: 10)`).
- **Schema allowlist** (`Schema`): with the API's schema (SDL) uploaded, a query for a type, field or argument it does
  not have is refused, with its name in the log (`unknown field 'User.pasword'`). A schema that does not parse
  refuses the configuration.
- **Persisted queries** (`PersistedQueriesOnly`, `PersistedQueries`): for apps with fixed queries, only queries whose
  SHA-256 is on the list pass: the hash of the query text, or of its normalized form (tokens separated by one space,
  without comments), so Apollo's persisted query hashes can be used as they are. A refused query shows its hash in the
  log. Requests with only a hash (Apollo automatic persisted queries) pass when the hash is on the list or the gateway
  checked that query before; otherwise the gateway answers `PersistedQueryNotFound` in Enforce, so the client sends
  the query along and it is checked (and remembered, up to 10,000 hashes).
- **Field suggestions** (`HideFieldSuggestions`): GraphQL servers answer a misspelled field with "Did you mean
  'password'?", which hands out the schema even with introspection off. With this option the gateway asks the backend
  for uncompressed responses on the endpoint and removes the suggestions from `errors[].message` of JSON responses up
  to the inspection limit (larger or other responses pass unchanged).

### API discovery

A route can learn its API from its own traffic (step 82; **API inventory** page, or `Discovery` on the route). For
every request the backend answered, the gateway notes the method and the path **template**, the query parameter
names with the types of their values, the request and response content types, the status code, whether an
`Authorization` header or a session cookie was sent, and the client's network (IPv4 /24, IPv6 /64). Paths become
templates in the background: numbers, UUIDs, hashes, dates, e-mail addresses and long random tokens are parameters
(`/orders/123` and `/orders/124` are `/orders/{id}`), and when one place has more than 25 different words they become
`{name}` too (`/users/anna`, `/users/bob`, … are `/users/{name}`); words every API uses (`api`, `v2`, `users`,
`search`, …) stay words. Answers 404 and 405 (the endpoint does not exist) and static files (`.js`, `.css`, images,
fonts) are not learned.

With `LearnShapes`, a few requests per second (`Gateway:Discovery:ShapeSamplesPerSecond`, default 10 per route) also
teach the shape of their JSON bodies: property names and JSON types, how often each property is there, and whether it
looks like personal data or a secret: by its name (`email`, `iban`, `card`, `password`, `token`, `ssn`, `phone`, …) or
its value (an e-mail address, a card number that passes the Luhn check, a valid IBAN). The values are looked at in
memory and never kept: only the verdict is. Response shapes are learned from successful (2xx) uncompressed JSON
responses up to 64 KB.

The **API inventory** page lists the endpoints of a route with their calls (last 30 days), server error rate,
credentials (always, never, mixed), first and last seen, and badges: **New** (first seen in the last 7 days),
**Without credentials**, **Sensitive data**, **Not in the contract** (the route has an [API contract](#api-contract-openapi)
and this endpoint is not in it: a shadow API) and **Zombie** (deprecated in the contract but still called, not called
for 30 days, or an older version `/v1/` while `/v2/` exists). An endpoint's page shows its parameters, request and
response shapes, status codes, busiest networks and calls per day, links to its requests in the request log, and has
**Block this endpoint** (the rule editor, filled in with the method and a path pattern) and **Mark as reviewed**.
**Download a draft OpenAPI document** gives a valid OpenAPI 3.1 document of the route's endpoints, and **Use it as the
route's API contract** sets it as the contract in Log only, to review: it is written loosely enough (optional query
parameters and bodies, objects that allow other properties) that the traffic it was learned from passes it.

With `Stable` (the API is complete), a new endpoint, and a call without credentials that an endpoint answered with 2xx
although its earlier calls (at least 20) all had credentials, are shown on the dashboard until reviewed and sent to
the alert webhooks (kind `api-discovery`).

Learning never slows a request: the request path only writes to a bounded queue (`MaxPending`; when it is full, the
request is not learned and that is counted). A background writer keeps the inventory in memory and writes what
changed to `discovery.db` in the data folder every few seconds. At most `MaxEndpointsPerRoute` endpoints (and four
times as many path nodes) are kept per route, so a scan of random paths cannot fill it; requests beyond it are
counted as "not learned". Endpoints not called for `RetentionDays` are removed. `discovery.db` is not part of the
configuration, its versions or backups, and is not replicated to a standby.

```json
"Gateway": {
  "Discovery": {
    "Enabled": true,               // false: no route learns its endpoints
    "DatabasePath": "",            // empty: discovery.db in the data folder; a relative path is relative to it
    "RetentionDays": 90,           // 1 to 3650: endpoints not called for this long are removed
    "MaxEndpointsPerRoute": 5000,  // 10 to 100,000
    "FlushIntervalSeconds": 10,    // 1 to 300: how often changes are written
    "MaxPending": 10000,           // requests that may wait to be learned (100 to 1,000,000)
    "ShapeSamplesPerSecond": 10    // body samples per route and second, for the shapes (0: none)
  }
}
```

**What is stored.** Per endpoint: the method and template, counts (calls, errors, with and without credentials, per
status code, per content type, per day), query parameter names and the types of their values, the template's
parameters and what kinds of values they had (number, UUID, date, …), the JSON property names and types, a verdict per
name ("looks like an e-mail address"), and the 10 busiest client networks (/24 or /64) with their calls. **Not
stored**: query values, path values that are parameters, bodies, headers, cookies, tokens, client addresses. A path
word stays in its template until 25 different words are seen at that place, so a few personal names in paths can be
in `discovery.db` until they are folded or removed by the retention.

### Targets

![Targets page with a machine and its labelled ports](docs/images/admin-targets.png)

A **target** names a machine behind the gateway and its ports, under **Targets** in the admin UI or in `Gateway:Targets`:

```json
"Gateway": {
  "Targets": [
    {
      "Name": "nas",
      "Description": "Synology in the cupboard",
      "Address": "192.168.1.20",
      "Ports": [
        { "Name": "web", "Port": 5000, "Scheme": "http" },
        { "Name": "admin", "Port": 5001, "Scheme": "https" }
      ]
    }
  ],
  "Routes": [
    { "Name": "files", "Match": { "Hosts": ["files.example.com"] }, "Destinations": [ { "Target": "nas", "TargetPort": "web" } ] }
  ]
}
```

- **Name and port labels:** letters, digits, `-`, `_` and `.`; target names are unique, port labels unique per target. `Address` is an IP address or host name; each port has a number and `http` or `https`.
- **In routes:** a destination names `Target` and `TargetPort` instead of `Address`, `Port` and `Scheme` (not both). In the route editor, write it as `nas/web` in the backends, or pick it under **Add a target**. Lists show it as "nas · web (http://192.168.1.20:5000)".
- **One place to change:** a new address or port number for the target is one configuration version, and every route that uses it forwards to the new address at once, without a restart. Renaming a target or a port label in the editor renames it in its routes too.
- **Checks:** a route that names an unknown target or port is refused with a message that names it, and a target that routes still use cannot be deleted (the page lists them).
- The request log shows the label with the address it stood for at the time, e.g. `nas · web (http://192.168.1.20:5000/)`. Targets are part of versions, exports, backups, the configuration diff and the audit log; the AI assistant sees them and may propose changes to them.

#### Devices with a changing address (MAC address)

A device that gets its IP address from DHCP can move to another address. Give its target a **MAC address** instead of (or as well as) an address, and the gateway finds its current IP address in the operating system's neighbour (ARP) table:

```json
{ "Name": "nas", "MacAddress": "aa:bb:cc:dd:ee:01", "Address": "192.168.1.20", "ResolveIntervalSeconds": 60, "Ports": [ { "Name": "web", "Port": 5000 } ] }
```

- **How:** every `ResolveIntervalSeconds` (10 to 3600, default 60) the gateway reads the table: `ip neigh` (or `/proc/net/arp`) on Linux, `GetIpNetTable2` on Windows. An entry the system confirmed recently is used as it is. A stale one is confirmed first by contacting it (one UDP datagram to the discard port; no privileges, no ping). When the MAC address is not in the table at all, the gateway contacts every address of its own local networks (at most a /22, at most every 5 minutes) and reads again. In the target editor, **Look up MAC address** fills in the MAC address of the IP address you entered.
- **Routes follow the device** at once: they are rebuilt with the new address, without a new configuration version (the address is runtime state, not configuration). Each move is written to the service log and the audit log ("Target 'nas' (aa:bb:cc:dd:ee:01) is at 192.168.1.37 (was 192.168.1.20)"). The Targets page shows the MAC address, the address in use and when it was last seen.
- **Until it is found**, the configured `Address` is used (optional with a MAC address). **When it is gone** for 10 minutes, the target is unavailable: its destinations are left out, so its routes answer 503 instead of sending traffic to an address that may now belong to another device. The dashboard warns, the audit log records it, and traffic resumes as soon as it is found again.
- **Limits:** only devices on the gateway's own network segment (layer 2) can be found; not behind a router or VPN, or on a guest network with client isolation. Devices that use a random ("private") Wi-Fi address need that turned off for this network. A MAC address is not a proof of identity: anyone on the LAN can claim one, so use HTTPS backends with a valid certificate where it matters. Often simpler: a DHCP reservation in the router, or the device's host name.
- **Host settings** (`Gateway:TargetResolver`, normally left out): `Enabled` (false: no look-ups, targets keep their configured address), `GracePeriod` (default `00:10:00`), `SweepInterval` (`00:05:00`), `CheckInterval` (`00:00:05`) and `ProbeWait` (`00:00:01.500`).

### HTTPS and certificates

![Certificates page with three host names and their uploaded certificates](docs/images/admin-certificates.png)

HTTPS on port 443 picks the certificate per connection by the host name the browser asks for (SNI). An exact host name wins over a wildcard (`*.example.com` covers `shop.example.com`, not `example.com` or `a.b.example.com`). A host name without a certificate gets no HTTPS connection at all: the gateway never serves a wrong or default certificate. Only TLS 1.2 and 1.3 are offered, with HTTP/2.

- **Upload your own** on the **Certificates** page: a PFX file (with its password) or PEM files (the certificate followed by its intermediate certificates, and the private key, optionally encrypted). The gateway checks that the key belongs to the certificate and that it has not expired, then stores it in `config.db` with the private key **encrypted** (ASP.NET Core Data Protection; the keys are in the data folder and protected with DPAPI on Windows). Then choose the host names it is used for; only names the certificate is valid for are offered. Intermediate certificates are sent with it.
- **Files on disk** (`Source: "File"` in the configuration): a PFX without password, or a PEM certificate and key; useful when another tool renews them. They are reloaded every 5 minutes.
- **Let's Encrypt** (`Source: "LetsEncrypt"`): see below.
- **Warnings:** a certificate that expires within 30 days, has expired, is missing or does not name its host is shown on the Certificates page and the dashboard, and written to the service log once a day.
- **Per host name** you choose: your own certificate (uploaded or a file) or Let's Encrypt. Switching is one configuration change and can be rolled back.
- **Backups:** which certificate a host name uses is part of the configuration (by SHA-256 thumbprint), so it is versioned and can be rolled back. The certificates themselves are not part of configuration versions or JSON exports; a full backup contains them, with their private keys, only with "Include secrets", and restoring it adds them to the certificate store. Uploads and deletions are recorded in the audit log.

#### Let's Encrypt

![Let's Encrypt settings on the Certificates page](docs/images/admin-letsencrypt.png)

On the **Certificates** page, enter a contact e-mail, accept the Let's Encrypt subscriber agreement and choose **Use Let's Encrypt** for a host name. The gateway then:

1. creates a Let's Encrypt account (its key is stored encrypted, like certificate keys);
2. orders a certificate for the host name and proves control with **HTTP-01**: Let's Encrypt fetches `http://<host>/.well-known/acme-challenge/<token>`, which the gateway answers on port 80 before anything else (even while the WAF is fail-closed). The host name must point to the gateway and port 80 must be reachable from the internet;
3. stores the certificate (private key encrypted) and serves it over HTTPS at once;
4. **renews** it automatically when a third of its lifetime is left, at most 30 days before it expires (checked every hour and after every configuration change). A failed attempt is retried after 10 minutes, 1 hour, 6 hours, then daily (Let's Encrypt limits failed validations); **Request certificates now** retries at once after you fixed the cause.

The **staging** switch (`Settings.Acme.UseStaging`) uses the Let's Encrypt staging environment: untrusted test certificates with much higher rate limits, for trying things out. Production and staging use separate accounts and certificates; switching gets a certificate from the other environment. Wildcard host names (`*.example.com`) need DNS validation, which Let's Encrypt does not offer over HTTP: use your own certificate for those. Pending, failed and expiring certificates show on the Certificates page and the dashboard; issuance and renewal are recorded in the audit log.

Host settings in `appsettings.json` (not part of the configuration; normally left out):

```json
"Gateway": {
  "Acme": {
    "DirectoryUrl": null,                // another ACME server instead of Let's Encrypt, e.g. a test server
    "TrustedRootCertificatePath": null,  // PEM root to trust for that server (a test server's own CA)
    "CheckIntervalMinutes": 60
  }
}
```

#### Redirect to HTTPS and HSTS

![HTTPS options in the route editor](docs/images/admin-route-https.png)

Per route, in the route editor (**HTTPS**):

- **Redirect http:// to https://** (`Https.RedirectHttp`): plain HTTP requests get a permanent redirect (`308`, which keeps the method and body) to the same address over HTTPS, on the gateway's HTTPS port. Every host name of the route needs a certificate first; the configuration is refused otherwise, because visitors would be sent to a failing connection. The redirect comes after the WAF (an attack over HTTP is blocked, not redirected) and never affects Let's Encrypt challenges, which are answered first. Redirects show as "Redirected to HTTPS" in the request log.
- **Tell browsers to use HTTPS only** (`Https.Hsts`): HTTPS responses carry `Strict-Transport-Security`, replacing one the backend may send. It is never sent over plain HTTP (browsers ignore it there, RFC 6797).
- **Plain HTTP routes** stay possible: a route with both options off answers on port 80 as before.

How long browsers remember HSTS is set once, on the **Certificates** page (`Settings.Hsts`): `MaxAgeSeconds` (default one year; up to two; 0 makes browsers forget it), `IncludeSubDomains` and `Preload` (for the browsers' built-in list at hstspreload.org; needs subdomains and at least a year, and is very hard to undo). Start with a short time and raise it once HTTPS works everywhere.

Behind a load balancer or proxy that terminates TLS and is on the trusted-proxy list, its `X-Forwarded-Proto: https` counts as HTTPS: no redirect loop, and HSTS is sent back; requests it received over plain HTTP are redirected to the standard HTTPS port.

### Client IP and trusted proxies

By default the client IP is the address of the TCP connection, and any `X-Forwarded-For` header is ignored. If the gateway sits behind another proxy or load balancer, list it under `Gateway:Settings:TrustedProxies` (IP addresses or CIDR ranges, IPv4 and IPv6):

```json
"Gateway": { "Settings": { "TrustedProxies": [ "10.0.0.1", "192.168.10.0/24" ] } }
```

For requests from a trusted proxy, `X-Forwarded-For` is read from right to left and the first address that is not a trusted proxy is the client IP. Entries further left were written by the client and are ignored, so they cannot be spoofed. An invalid entry (e.g. `unknown`) stops at the last valid address. The resolved client IP is what rules, rate limiting, logging and backends see.

On a first start, invalid routes in `appsettings.json` stop the gateway with a message that names the route and the problem. Later starts run the last-known-good configuration from `config.db` (see *Where the configuration lives*).

### Full configuration model and JSON schema

The complete configuration (`Settings`, `Routes`, `Rules`, `RateLimits`, `Certificates`) has one model, used by `appsettings.json` (under `Gateway`), export/import, the web UI and the AI assistant:

- [`schemas/gateway-config.schema.json`](schemas/gateway-config.schema.json): JSON schema, generated from the C# model. Add `"$schema": "./gateway-config.schema.json"` to a configuration file for completion and validation in your editor.
- [`schemas/gateway-config.example.json`](schemas/gateway-config.example.json): a complete, valid example with routes, rules (IP allowlist, required API key, detection-only rule) and certificates.

**Rules** have a name, priority (lowest first), action (`Allow`, `Block`, `LogOnly`, `Challenge`), an enabled flag, an optional list of route names they apply to, and conditions. All conditions must match; a condition matches when any of its values matches (or none, with `Negate`). Fields: `ClientIp` (operator `InCidr`), `Method` (`Equals`), and `Host`, `Path`, `QueryString`, `UserAgent`, `Header` (`Equals`, `StartsWith`, `EndsWith`, `Contains`, `Regex`). Regular expressions use the .NET non-backtracking engine, so they cannot be abused for ReDoS (no backreferences or lookarounds).

**Rules on the location.** With [client locations](#traffic-counts) (or the offline country file for the country) rules can also test where a client is: `Country` (ISO 3166-1 alpha-2 codes such as `BE`, `NL`; `Equals`), `Region` (as ip2location.io names it, e.g. `Flanders`; the text operators), `Asn` (network numbers such as `15169`; `Equals`) and `IsProxy` (`true` or `false`; `Equals`). For example `"Field": "Country", "Operator": "Equals", "Negate": true, "Values": ["BE", "NL"]` with action `Block`: only visitors from Belgium and the Netherlands. A new address is looked up in the background, so its first requests arrive before its location is known: such a condition does **not** match then, unless `"MatchUnknownLocation": true` (strict: an "only these countries" rule then also refuses unknown addresses). Local network addresses never match a location condition. Location data is only as good as its source: VPNs and proxies move a client elsewhere. Presets: **Allow only some countries** and **Block anonymous proxies**; on a request in the log, **Block this country**; the request log filters by country; **Test a request** can simulate a client's location.

**Detection-only:** set `DetectionOnly` on a rule, or `Settings.DetectionOnly` for all rules, to log Block decisions without enforcing them.

**Browser check** (step 71, action `Challenge`): instead of all or nothing, a rule can make the client prove it runs a real browser. A browser asking for a page is sent (302) to `/.waf/challenge` on the same site, whose one inline script (allowed by its hash in a strict Content-Security-Policy; nothing is loaded from anywhere, no CAPTCHA) solves a small SHA-256 proof-of-work (`Settings.Challenge.Difficulty`, default 18 bits, about a second on a phone) and posts it; the visitor then gets a `__waf_pass` cookie (`HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS, `Settings.Challenge.PassMinutes`, default 60) and is sent back to the page it wanted (a POST is not replayed: back to the form). The pass and the server-issued token are encrypted and signed with the gateway's Data Protection keys, expire, are bound to the client's network (IPv4 /24, IPv6 /64), a hash of its User-Agent and the host name, and a token gives one pass; checking a pass needs no database. A client with a valid pass continues with the next rules; a client that does not accept `text/html` (APIs, fetch calls) gets `403`, or `429` with `NonBrowserAnswer: TooManyRequests`, with a JSON body, never the backend. Rate limits can answer the same way (`WhenOverLimit: Challenge`): a client without a pass gets the check, one that already passed and is still over the limit gets `429`. The condition **Known search engine (verified)** (`VerifiedSearchEngine`, `true`/`false`) recognises Googlebot, Bingbot, Applebot, DuckDuckBot, YandexBot and others by a reverse DNS lookup under their documented domain that resolves back to the same address (in the background, cached in memory), so they can be left out of a challenge. Presets: **Challenge visitors from other countries** and **Challenge instead of refusing over the rate limit**; the request log and the Performance page count *browser check asked*, *passed* (good traffic) and *failed*.

**Evaluation:** enabled rules run by priority (lowest first, then name). The first matching `Allow`, `Block` or `Challenge` decides (a `Challenge` only for a client without a valid pass); `LogOnly` matches are recorded and evaluation continues; a `Block` in detection-only mode is recorded as "would block" and evaluation continues. If no rule decides, the request is allowed. A condition on a header that is absent never matches (so with `Negate` it always matches, e.g. "block when `X-Api-Key` is missing"). The rule set is compiled once and swapped atomically when the configuration changes.

Evaluation cost per request (`tests/Waf.Benchmarks`, run with `dotnet run -c Release --project tests/Waf.Benchmarks -- --filter *RuleEvaluation* --inProcess`), measured on a laptop: about 0.1 µs with 10 rules, 1.6 µs with 100 and 24 µs with 1000 when no rule matches (every rule evaluated), with no memory allocated for requests that match nothing.

**Rate limits** (`RateLimits`) allow at most `PermitLimit` requests per `WindowSeconds`, counted per `Key`: `ClientIp` (default), `ClientIpAndRoute`, `Route` (all clients together, to protect a backend), or `TokenSubject` (per signed-in user: the subject of the route's validated token, step 80; requests without one are counted per client IP). On a route with [GraphQL limits](#graphql-endpoints), `CountGraphQlOperations` counts every GraphQL operation and aliased root field instead of the request, and `GraphQlOperation` (e.g. `login`) counts only that operation or root field. Optional `Routes` and `Conditions` (same as rule conditions) select which requests count, e.g. only `POST /login`. Requests over the limit get `429 Too Many Requests` with `Retry-After`, the browser check with `WhenOverLimit: Challenge`, or are only logged with `DetectionOnly`. The window slides, and rejected requests count too, so a client that keeps hammering stays limited until it slows down. IPv6 clients are counted per /64 network. Counters are kept in a memory-bounded table (`Settings.RateLimitMaxTrackedClients`, default 100,000): when full, expired counters and then the ones with the fewest requests are dropped, so a flood from many new addresses cannot reset the counter of a client that is already limited.

**Flood protection** (step 72). *Connection limits* (`Settings.Connections`), checked by the gateway in Kestrel's connection pipeline before TLS, on the public ports only (the admin listener is never limited): at most `PerClientConnections` (100) open and `PerClientNewPerSecond` (50) new connections per client address (IPv6 per /64), `TrustedProxyConnections` (2,000, no limit per second) for a trusted proxy, `MaxConnections` (10,000) together and `MaxUpgradedConnections` (1,000) WebSockets; these apply at once. A refused connection is closed at once and counted, with one summary line a minute in the service log. Kestrel's per-connection limits come from the same section and take effect at the next start: `RequestHeadersTimeoutSeconds` (30, against slowloris), `KeepAliveTimeoutSeconds` (130), `MinRequestBodyBytesPerSecond` (240) and `Http2MaxStreams` (100); HTTP/2 rapid reset (CVE-2023-44487) is handled by Kestrel, which closes a connection that keeps resetting streams. *Automatic temporary bans* (`Settings.AutoBan`, on for a new installation, off for one from before step 72): `BlockedRequests` (20) blocked requests (rules, attack detection, rate limits, failed browser checks) within `WindowMinutes` (5) ban the address for `BanMinutes` (30), twice as long for every next ban up to `MaxBanHours` (24). A ban is a dictionary lookup: the address's connections are closed at once and, behind a trusted proxy, its requests get `403` before anything else looks at them (`Banned` in the request log and on the Performance page). The loopback address, trusted proxies, the networks of `Allow` rules and addresses an administrator signed in from (for a day) are never banned automatically. The **Banned addresses** page lists the bans with the time left and the reason and has **Unban** and **Ban now** (audited); `wafctl bans list` and `wafctl bans remove <address>` do the same from the command line. Bans are kept in `bans.db`, so they survive a restart. Load test results: [docs/performance.md](docs/performance.md#flood-protection).

**Attack detection** (`Settings.AttackDetection`) looks for SQL injection, cross-site scripting, path traversal, command injection, Log4Shell/JNDI lookups (also obfuscated, `${${lower:j}ndi:…}`), server-side template injection, NoSQL (MongoDB) operator injection, header (CRLF) injection (in the path, query, headers and cookies; in a body only a line break encoded once more than the body needs), XML external entities, unsafe deserialization (Java, .NET, PHP, YAML, Node), LDAP injection, mail (SMTP/IMAP) command injection, server-side includes (step 84), server-side request forgery (URLs to cloud metadata services, loopback, private and backend addresses, also written as `2130706433`, `0x7f000001`, `127.1` or `[::ffff:127.0.0.1]`, and `gopher:`, `file:` and other dangerous schemes; not in `Referer` or `Origin`), remote file inclusion (PHP stream wrappers such as `php://filter`, remote scripts in include-like parameters) and known attack/scanner tools (sqlmap, nikto, …) in the path, every query parameter name and value, every request header (name and value; the `Cookie` header cookie by cookie; attack tools only in `User-Agent`; not `Host`, the message-framing headers `Content-Length`, `Transfer-Encoding` and `Connection`, or the `X-Forwarded-*` and `Forwarded` headers, which the gateway checks, rewrites or removes; values up to 8 KB), and the body (`InspectBody`, on by default since step 63; a configuration stored before keeps its value, and the dashboard offers to switch it on; up to `MaxBodyBytes`, default 64 KB, after undoing gzip, deflate or Brotli compression and in its character set): form fields, JSON string values and multipart fields one by one, the file names of uploads (also a name a web server would run as code, such as `shell.php` or `image.php.jpg`) and the content of uploaded text files, other text as a whole. A body whose type does not say how to read it (`application/octet-stream`, `image/png`, none) is read by what it contains, so a wrong Content-Type does not hide JSON or a form; images, archives, PDFs and other binary data are skipped. Every value is normalized before matching: repeated URL decoding (also double encoding, `%uXXXX` and overlong UTF-8), HTML entities (also without `;` and the HTML5 names), full-width Unicode, invisible characters, SQL comments (`UNION/**/SELECT`; MySQL's `/*!UNION*/` is kept), the shell's `$IFS`, backslashes and case, so encoded payloads are caught. Since step 84 values that are Base64 of readable text are decoded and inspected too (`InspectBase64`, on by default, per route `Inspection.InspectBase64`; the precise level-1 signatures only), a query or form split at an unencoded `&` is also inspected as a whole, and of bodies up to 1 MB the last 8 KB are inspected besides the first `MaxBodyBytes`. Signatures look for attack structure rather than single words to keep false positives low, and run on the non-backtracking regex engine (no ReDoS). The first five categories are switched on or off (`SqlInjection`, `CrossSiteScripting`, `PathTraversal`, `CommandInjection`, `BadUserAgents`); the six added in step 64, the two of step 65 and the three of step 84 have a mode, `Block`, `LogOnly` or `Off` (`JndiInjection`, `TemplateInjection`, `NoSqlInjection`, `HeaderInjection`, `XmlExternalEntity`, `Deserialization`, `ServerSideRequestForgery`, `RemoteFileInclusion`, `LdapInjection`, `MailInjection`, `ServerSideInclude`). A new installation blocks; a configuration from before is upgraded to schema version 4 with the categories its version did not know in `LogOnly` (all eleven from version 1, SSRF, remote file inclusion and the step 84 ones from version 2, the step 84 ones from version 3), so they report "would block" in the request log until an administrator switches them to blocking (the dashboard says so; the **Block common attacks** preset does it). Since step 67 every finding counts in an **anomaly score** (critical 5, error 4, warning 3, notice 2): the request is blocked when it reaches `Threshold` (default 5, so one critical finding blocks, as before), and `SensitivityLevel` 1–4 (default 1, the precise set) adds broader signatures: level 1 catches 98% of the attack corpus with 14 false positives out of 2,109 normal values, level 2 99% for 26 more; levels 3 and 4 need exclusions. Both can be set per route (`Inspection.Threshold`, `Inspection.SensitivityLevel`). The request log keeps every finding and the score (filter "attack score at least"); a blocked request is inspected up to the value that reached the threshold, in detection-only mode completely. And `Exclusions` allow known false positives: for a path prefix, optionally per route and category, and since step 68 as narrow as one field and one signature: `Locations` (`Path`, `Query`, `Header`, `Cookie`, `Body`), `Names` (form fields, query parameters, JSON paths such as `items[*].html`, headers or cookies; `*` matches any text, case-insensitive), `SignatureIds` (e.g. `xss-script-tag`: the category's other signatures still apply) and `Methods`; every field that is set must match. "Allow this here" on a request-log entry fills one in for exactly that finding, and "Test a request" shows which exclusion skipped which finding. Since step 69 signatures can be added without a release: **custom signatures** (`CustomSignatures`: an id starting with `custom-`, a category or `Custom`, a pattern for the safe non-backtracking regex engine, where it applies, score, level, on/off; at most 200), **single signatures switched off** (`DisabledSignatures`, also the checks written in code), and **signed signature packs** from FA-Soft (`SignatureUpdates`: `Off` by default, `Check` or `Install`; checked daily, only the pack file is downloaded). A pack is verified with FA-Soft's public key (ECDSA P-256) built into the gateway, its version and every pattern are checked, and an engine is built with it before it replaces anything; new signatures only log for `NewSignatureTestDays` (default 7) unless the pack marks them urgent. Packs can also be imported on the **Signatures** page, and `wafctl signatures status` / `wafctl signatures rollback` work without the admin UI. **IP reputation lists** (step 70, `IpLists`): subscribe on the **Blocklists** page to Spamhaus DROP (IPv4 and IPv6), FireHOL level 1, Tor exit nodes, abuse.ch Feodo Tracker or your own https:// list (one address or CIDR per line, `#` and `;` comments), and use them in rules and rate limits with the condition "the client IP is on the IP list" (`IpList`); the preset **Block known bad networks** does both. Lists are refreshed in the background (every 6 hours by default, at least 1 hour, with ETag / If-Modified-Since, at most 10 MB and 500,000 entries), kept in `lists.db` so a restart needs no internet, and a failed or empty download never replaces the last good list (the dashboard warns when a list is older than three intervals). Local and private addresses are never on a list unless the subscription says so. Lookups are a binary search over merged ranges (about 50 ns for 500,000 entries); the request log names the list and the traffic counts show "Blocked: on an IP list". In the request log, the quoted fragment is left out for cookies, `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token` and every header used in a header condition (API keys). Measured cost: about 11 µs for a typical browser request with 20 headers, 0.55 ms for a 40 KB JSON body (8 µs and 0.4 ms before step 84; Base64 decoding is about 8% of it, the SSRF and remote file inclusion checks about 1 µs and 0.05 ms). GoTestWAF 0.5.8 blocks 674 of its 674 attacks and passes all 141 normal requests. How many attacks it catches and how many normal values it flags, per category and place in the request: [docs/detection.md](docs/detection.md).

Configuration is read strictly: misspelled setting names, invalid values (e.g. `"Action": "Deny"`) and `null` where a value is required are errors with their location, never silently ignored. After changing the model, regenerate the schema by running the tests with `WAF_UPDATE_SCHEMA=1`.

## AI configuration assistant

Optional and disabled unless you provide an API key (default provider: Anthropic Claude, behind a pluggable interface).

![AI assistant page](docs/images/admin-ai.png)

**Turning it on.** Create an API key in the [Anthropic Console](https://console.anthropic.com) and paste it under **AI assistant → Settings and what is sent** (`/ai/settings`); usage is billed by Anthropic to that account. The key is encrypted at rest (ASP.NET Core Data Protection, as for certificate keys) in `config.db`, is never shown again (only its last four characters), and is never part of configuration versions, exports or backups, not even a backup with secrets: it belongs to this machine and survives a backup restore. **Check the key** asks Anthropic whether the key works without running the model (free). **Remove the key** turns every AI feature off again. Saving and removing the key are recorded in the audit log. Without a key, nothing AI-related runs and the gateway sends nothing anywhere.

The assistant uses Claude Opus 5.5 (`claude-opus-5-5`) with high effort, through the official Anthropic SDK for .NET. If the model declines a request, Anthropic can answer it with a fallback model (server-side fallback); a refusal that remains is reported as such.

1. **Ask.** On the **AI assistant** page, describe one change in your own words, for example: *"Only the office network 203.0.113.0/24 may open /admin."* Your request and the configuration summary are sent to Anthropic (recorded in the audit log), one request at a time.
2. **Strict checks.** The model answers in a fixed format (structured output): a short summary and only the sections it changes. Every proposal is stored, and checked before you see an Approve button:
   - it may only change targets, routes, rules, rate limits and the settings for detection mode, trusted proxies, attack detection, log retention and HSTS; certificates, Let's Encrypt and other settings are refused;
   - each section it contains replaces that section; the result is read as strictly as an imported file, against the same JSON schema (unknown properties, wrong value types, unknown enumeration values and `null`s are errors, with their location) and the full configuration validation;
   - secret values the model saw as a placeholder are filled in from the running configuration, and only when they stay in the same rule or rate limit, at the same condition and header;
   - a proposal that changes nothing is refused too.

   A proposal that fails is shown as **Rejected by the checks**, with the reasons and the answer as it came back, and can never be applied. If the request is unclear, the model proposes no change and says why.
3. **Review.** The proposal page lists the differences in plain language (added, changed and removed routes, rules, rate limits and settings, each with its configuration on request), with the model's summary. Nothing is applied until you click **Apply these changes**; a proposal is applied at most once, and only while the configuration it was made for is still running (otherwise ask again).
4. **Approve.** Applying creates a new configuration version, with the comment "AI proposal N: …", the source "AI assistant" and your user name in the configuration history and the audit log. It takes effect immediately, without a restart.
5. **Undo.** **Undo** on the proposal page rolls back to the version the proposal was made for (stored as a new version), as long as nothing else changed since; otherwise restore that version on the history page.

![Reviewing an AI proposal](docs/images/admin-ai-proposal.png)

Proposals (request, answer, status, versions and token use) are kept in `config.db` on this machine, like the key: they are not part of exports or backups.

**Another API address.** To send the requests through an API gateway of your own instead of directly to Anthropic, set `Gateway:Ai:AnthropicBaseUrl` (for example `https://llm-gateway.example.com/anthropic`) in `appsettings.json`. The address is taken only from this setting, never from the Anthropic SDK's environment variables.

Only your prompt and a sanitized summary of the current configuration are sent. Request bodies, cookies, secrets and log content are never sent. The summary is built from an allowlist: routes, rules, rate limits, and the settings for detection mode, trusted proxies, attack detection, log retention and HSTS, with secret values (such as API keys in header conditions) replaced by a placeholder; certificates appear only as host name and source, and the Let's Encrypt e-mail, certificate files, the request log, accounts and remote access settings are left out. The page shows exactly what would be sent. Tests check the HTTP request the SDK builds: only these fields, and none of the secrets.

## Logging

Every public request is recorded in `events.db` (in the data folder) with timestamp, client IP, host, method, path, route, matched rule, action (forwarded, blocked, rate limited, fail-closed, no route), destination, status code and latency. Query strings, headers, cookie values and bodies are not stored, so tokens in URLs, authorization headers and form posts stay out of the log. For a detected attack only the matching fragment (at most 100 characters) is kept as evidence; for an attack found in a cookie only the cookie's name is recorded.

Logging never slows requests down: each entry goes into a bounded in-memory queue, and a background writer stores the queue in batches. When the disk cannot keep up (or `events.db` is locked or damaged), new entries are **dropped and counted** instead of making requests wait; the dashboard shows how many, and a warning is logged at most once a minute. Logging is best effort by design: the firewall's protection never depends on it. The queue is drained on shutdown. Host settings (in `appsettings.json`, not part of the configuration versions):

```json
"Gateway": {
  "EventLog": {
    "Enabled": true,               // false: no request log at all
    "QueueCapacity": 10000,        // entries that may wait to be written (100 to 1,000,000)
    "BatchSize": 500,              // entries per transaction
    "FlushIntervalSeconds": 0,     // 0 to 300: collect entries this long before writing (fewer, larger writes)
    "LogForwardedRequests": true   // false: only blocked, rate-limited, fail-closed, unrouted and flagged requests
  }
}
```

Blocked and flagged requests (WAF events) are also written to the application log (the service log: journald, or the Windows Event Log for the service), but at most 60 a minute; the rest are counted and summarized in one line ("N more WAF events since …"). So an attack flood can neither flood that log nor slow the gateway down with it. The request log keeps every request.

`FlushIntervalSeconds` turns many small writes into one per interval, which matters on an SD card (see [Raspberry Pi tuning](#raspberry-pi-tuning)). A full batch is still written at once, so a burst never waits for the interval, and what is collecting is written on shutdown. With `LogForwardedRequests` off, a request that was simply forwarded is not recorded; one that matched a rule in detection mode (or any other WAF event) still is.

The **request log** page shows it, newest first: filter by time range, what happened (blocked, would be blocked, forwarded, no route, server errors), client IP, host, route, rule or status, search free text, and page through older entries. Filters are part of the address, so a view can be bookmarked. "Live" adds new requests as they arrive (polling every 2 seconds; also with `?live=1` in the address). Paging works by entry id instead of offset and reads stop as soon as a page is full, so the viewer stays fast at any size: about 1 ms per page with a million entries, and about half a second for the worst case (a search without matches through all of them). From any entry you can turn what you see into configuration: **block its source** (added to your IP block list, or a new one), **allow a false positive** (an exclusion for the attack check that fired, limited to that path and route, or an Allow rule that runs just before the rule that blocked it), **create a route** for a host that had none, or **create a rule** for its path. Each action opens the normal editor pre-filled; nothing changes until you check it and save. Detection exclusions are listed on the Rules page, where they can be removed again. **Retention** keeps the log bounded by age and by size, set on the **Log retention** page (part of the configuration, so versioned and exported with it; defaults: 30 days, 1024 MB). A background job checks every minute: entries older than the age limit are removed, and when the log reaches 90% of its size limit the oldest entries are removed until it is at 80%. Space of removed entries is reused, so the file stops growing; when it is larger than the limit (for example after lowering it) the space is given back to the disk. Deletes run in small chunks, so request logging never waits long. The size limit holds as long as less than about a fifth of it is written per minute (for 1 GB: roughly a million requests a minute); an entry takes about 200–300 bytes.

```json
"Settings": {
  "LogRetention": { "MaxAgeDays": 30, "MaxDatabaseSizeMb": 1024 }  // MaxAgeDays 0: no age limit
}
```

### Traffic counts

Besides the request log, every public request is **counted per second** for the performance dashboard (milestone M13), in a separate database `metrics.db` in the data folder. The counts do not depend on the request log: they are kept also when request logging is off or skips forwarded requests. Each request is counted as one of three groups, with its kind:

| Group | Kinds |
|---|---|
| **Good** | forwarded to a backend; redirected to HTTPS; answered by the gateway (Let's Encrypt challenge); *would be blocked*: forwarded, but a rule, attack check or rate limit in detection-only mode matched (counted separately, so trying out rules is visible) |
| **Bad** | blocked by a rule (per rule); blocked by attack detection (per category); rate limited (per limit); refused because the firewall was unavailable (fail-closed); no route (404) |
| **Failed** | not the visitor's fault: no backend (503), backend error (502), backend timeout (504), gateway error (500) |

Per second, the counts are kept per kind, rule/category/limit and route. For bad requests the **source** (client IP, as resolved with the trusted proxies) and the **requested destination** (host name and path, without the query string, e.g. `www.example.com/wp-login.php`) are kept per minute, each as the 100 with the most bad requests in that minute plus "other", so an attack from many addresses or a scan of many paths cannot blow up the database (client IPs and the paths of bad requests are the only personal data that can be in `metrics.db`; no query strings or headers are stored). Each request is counted in the second it arrived (like the request log's timestamp), so the counts per second match the request log. Bad requests are also counted per minute by the **network** of their source (IPv4 /24, IPv6 /48), so an attack from many addresses in one network is one row even when its addresses do not make the top 100, and, with a country file, by **country**. **Client IPs are kept no longer than the request log keeps its entries** (its age limit on the Log retention page); after that only networks, countries and the rest remain.

Counting never slows requests down: a request only increments a counter in memory (lock-free). A background writer stores the completed seconds every few seconds in one transaction (SQLite, write-ahead logging), so an SD card is not written for every request. When too many counts are waiting or storing fails, counts are **dropped and counted**; the dashboard's **Traffic counts** card shows how many, and a warning is logged at most once a minute. On shutdown everything counted is written; after a crash or power failure, at most the last flush interval is lost. `metrics.db` is runtime data, like `events.db`: it is not part of configuration versions, exports or backups. Host settings (in `appsettings.json`, not part of the configuration versions):

```json
"Gateway": {
  "Metrics": {
    "Enabled": true,               // false: no traffic counts at all
    "DatabasePath": "",            // empty: metrics.db in the data folder; a relative path is relative to it
    "FlushIntervalSeconds": 5,     // 1 to 60: how often counts are written
    "MaxPendingCounts": 100000,    // counts that may wait in memory (1000 to 10,000,000)
    "GeoIpFile": ""                // optional: an IP range file with countries (see below); relative to the data folder
  }
}
```

**Countries.** Set `Gateway:Metrics:GeoIpFile` to an IP range file with countries that you download yourself: a CSV with one range per line (start, end, two-letter country code), as [DB-IP "IP to Country Lite"](https://db-ip.com/db/download/ip-to-country-lite) (CC BY 4.0, which asks for a link to DB-IP) and IP2Location LITE DB1 (CSV) publish them; IPv4 and IPv6 are read, addresses as text or as numbers. The file is read in the background at start (a restart reads a new one); the lookup happens on this machine only, so no address is sent anywhere. Without a file, the page does not offer countries.

**Client locations (ip2location.io).** Optionally the gateway looks up where each client address is: country, region, city, network (ASN and name) and whether it is a known proxy. Switch it on in the admin UI (**Client locations** in the menu, page `/locations`); it is **off until you switch it on**, because then the IP address of every new client is sent to [ip2location.io](https://www.ip2location.io), a third party: check that your privacy statement covers this. How it works:

- A request is never held up: the address is queued, and a background job asks `https://api.ip2location.io/?ip=<address>` (a few lookups per second at most).
- The answer is stored in `locations.db` in the data folder and kept in memory; an address is looked up again only when its answer is **more than a month old** (a failed lookup after an hour). The locations of addresses that sent nothing for longer than the request log keeps entries (its age limit) are deleted.
- Local and special addresses are **never sent** and show as "Local network": private (10/8, 172.16/12, 192.168/16), loopback, link-local (169.254/16, fe80::/10), unique local (fc00::/7), carrier-grade NAT (100.64/10), multicast, documentation and other reserved ranges.
- **Limits:** without an API key ip2location.io allows 1,000 lookups a day; its free plan with a key 50,000 a month. The page sets a daily budget (default 1,000); when it is used, or the service reports its limit, lookups pause until 00:00 UTC. The API key is optional, stored encrypted on the machine and never shown again, exported or included in backups (like the AI key); saving a new key switches the lookups on. Changes are in the audit log.
- **Requests from before the lookup:** a new address's first requests are logged before its location is known. Two minutes after the lookup (when the request log and the traffic counts have stored everything from before it), those requests get the country in `events.db`, and `metrics.db` moves them from "unknown" to that country (per minute, and the coarser tiers are rolled up again). Every 15 minutes the request log is searched for public addresses without a location: a known location is filled in at once; the others wait in a **backlog** that is looked up only while no new address waits, at most `BacklogLookupsPerSecond` a second, and only while today's lookups are below `BacklogBudgetPercent` of the daily budget, so new clients always come first.
- Where it shows: the request log (country code next to the client IP, the full location on a request's page, the country filter), the **Performance** page (**Where the traffic comes from**: all, good and blocked requests by country, as pie charts, and **Requests by country (CSV)**) and rules on the location (see **Rules on the location** under [Full configuration model and JSON schema](#full-configuration-model-and-json-schema)). Without a looked-up location the country comes from the `GeoIpFile` above, when you set one. Every request is counted by country in `metrics.db` (table `CountryTraffic`, per minute and rolled up like the other counts; "unknown" and "local" for clients without a country).

Host settings (rarely needed):

```json
"Gateway": {
  "Locations": {
    "LookupsPerSecond": 5,         // 1 to 100
    "RefreshAfterDays": 30,        // an answer older than this is looked up again
    "RetryFailedAfterMinutes": 60, // a failed lookup is tried again after this
    "MaxCached": 100000,           // addresses kept in memory (the most recently seen)
    "QueueLength": 10000,          // addresses waiting for a lookup (new ones, and the backlog each)
    "BacklogLookupsPerSecond": 1,  // 1 to 100: addresses from the request log's past, only while no new one waits
    "BacklogBudgetPercent": 80,    // 0 to 100: the backlog stops at this share of the daily budget (0: never)
    "BacklogScanMinutes": 15       // how often the request log is searched for addresses without a location
  }
}
```

**Live numbers.** While a dashboard is open, the gateway pushes the numbers of the last second to it every second over SignalR (`/hubs/traffic` on the admin listener only): requests in total, good, bad and failed, per kind, and the addresses with the most bad requests in the last minute. A view can be narrowed to one route. The hub uses WebSockets, falling back to Server-Sent Events and long polling. It is only for signed-in admins (also through remote access) and refuses requests from other sites. A connection is closed as soon as its session ends: idle timeout, the 8-hour maximum, or "sign out other sessions" or a password change. The browser client (`@microsoft/signalr`) is served by the gateway itself, so the Content-Security-Policy stays `script-src 'self'; connect-src 'self'`. The page reconnects by itself after a network break or a restart. With no dashboard open, nothing is counted for it and no snapshots are built. With dashboards open, one snapshot a second is built per view, not per viewer. The Performance page's Live view also gets the breakdowns of the last five minutes with every snapshot (all, good and blocked requests by country, bad requests by kind, address, network, source country and destination, the top 20 of each), so all its pie charts are updated every second; those breakdowns are kept in memory always (a few counts per request, per second, trimmed every second), so the page shows the last five minutes as soon as it opens.

**Performance page.** The **Performance** page shows the counts: live (the last five minutes, updated every second) or for a period (the last hour up to the last 3 years, or a custom range), as a stacked chart of good, bad and failed requests per second, with the peak and, if you like, the previous period as a dashed line. The resolution follows the period and the tiers below; dragging across the chart zooms in and loads the finer data. Bad traffic is broken down by kind (rule, attack category, rate limit, fail-closed, no route), by source (client IP) and by requested destination (host and path), each as a pie chart that switches to a table; filters for kinds, sources, destinations and route are in the address, so a view can be bookmarked. Every number links to the same requests in the request log, as long as the log still has them (the request log can now also show a fixed period: `logs?from=…&to=…`, Unix seconds). **Response times** (median, 95th and 99th percentile, and what the gateway itself adds apart from the backend's time) are kept as a histogram per minute and coarser (bins 25 % apart, so accurate to about 12 %), per route; **backends** per route show their status classes (2xx to 5xx) and the 502/503/504 the gateway answered for them; the periods in which a route ran on its failover are kept (as long as the month tier) and shaded on the charts. The series can be downloaded as CSV, the chart has a table view, and times are shown in the browser's time zone. The charts are drawn with [uPlot](https://github.com/leeoniya/uPlot) (MIT), served by the gateway itself, so the Content-Security-Policy stays strict. Three years load in milliseconds: a long period reads the coarse tiers only (at most 3,600 points).

**Notices of unusual traffic.** Every 15 seconds the gateway compares the last minute of total, bad and failed requests with the usual level for that hour of the week: the median of the same hour on the same weekday over the last four weeks (or of the same hour on other days while there is less history; nothing is judged before a day of history). When one is the set number of times higher (default 5) and above a minimum volume (default 60 requests a minute), a notice shows on the dashboard and the Performance page, for example "Bad traffic is 20× higher than usual since 10:42 UTC. Mostly Blocked by attack detection: SQL injection, from 203.0.113.0/24.", with links to the filtered Performance view and the request log, and goes to the service log. Bad or failed traffic gets the notice before total traffic, so one attack is one notice. A notice ends after two calm checks; past notices are listed on the Performance page (kept as long as the month tier). The traffic chart shows the usual level as a dashed line, and the band up to where a notice starts. The settings are part of the configuration (Performance → Notice settings): 

```json
"Settings": {
  "TrafficAlerts": { "Enabled": true, "Sensitivity": 5, "MinimumPerMinute": 60 }  // Sensitivity: times the usual level (2 to 100)
}
```

Sending notices by e-mail or webhook is not part of it (yet).

**History up to three years.** The older the counts, the coarser they are kept, so three years fit in little space:

| Age | Stored per |
|---|---|
| last 3 days | second |
| last week | minute (with the sources and destinations of bad traffic) |
| last 4 weeks | hour |
| last 3 months | day |
| last year | week (Monday to Sunday) |
| up to 3 years | month |

All buckets are in UTC. Every minute a background job adds up completed periods into the next coarser tier (hours from minutes, days from hours, weeks and months from days) and removes what is older than its tier keeps; a tier is removed only after the coarser one holds it, so totals stay equal across tiers (a day's total is the sum of its hours). The job remembers how far it got, so after the gateway was off it catches up on the next run. A request that takes long (a large download) is counted in the second it arrived; when that period was added up already, it is added up again. Each coarser bucket also keeps its **peak**: the highest requests per second inside it (in total and per group), so a spike of a few seconds stays visible in the monthly view. Sources and destinations stay limited to the top 100 plus "other" in every coarser bucket.

**Size.** A stored row takes about 36 bytes. A busy site (5 routes, about 15 counts per second, and more than 100 attacking addresses and probed paths every minute, all the time) needs about 140 MB for the seconds, 160 MB for the minutes (sources and destinations) and a few MB for everything coarser: about 300 MB for three years. A quiet site needs a few tens of MB. The **Log retention** page shows the size of `metrics.db`, how long each tier is kept and the oldest and newest data in each. To keep less (on a small SD card), shorten the tiers in the host settings; a tier is kept at least as long as the finer one:

```json
"Gateway": {
  "Metrics": {
    "Retention": {                 // how long each tier is kept (days.hours:minutes:seconds; 1 hour to 10 years)
      "Second": "3.00:00:00",
      "Minute": "7.00:00:00",
      "Hour": "28.00:00:00",
      "Day": "92.00:00:00",
      "Week": "366.00:00:00",
      "Month": "1096.00:00:00"     // nothing is kept longer
    }
  }
}
```

## Installation

### Windows

Windows 10/11 and Windows Server 2016 or later, x64. Download `WafGateway-win-x64.zip` from the [releases](https://github.com/FA-Soft/WAF/releases) (or build the package yourself), extract it, and run the installer in Windows PowerShell **as Administrator**:

```powershell
# In the extracted folder (or build the package yourself: .\deploy\windows\Build-Package.ps1 in the repository)
.\Install.ps1                      # install the service, data folder ACLs, firewall rules for 80/443, start it
.\Install.ps1 -OpenAdminPort       # also open the remote admin port in Windows Firewall
.\Install.ps1 -MoveIisBindings     # explicitly rebind IIS sites away from 80/443 (backs up applicationHost.config first)
.\Install.ps1 -MemoryMax 512M      # keep the gateway's heap below 384 MB (75%); -MemoryMax none removes the limit
.\Install.ps1 -WhatIf              # show what would change, change nothing
.\Install.ps1 -Uninstall           # remove the service, firewall rules and program files; keep the data folder
```

What `Install.ps1` does:

- **Program files** go to `%ProgramFiles%\WafGateway` (`-InstallPath`), which is added to the `PATH` for `wafctl`. The package is self-contained: no .NET runtime needs to be installed.
- **Service.** `WafGateway` starts automatically and runs as its own virtual account, `NT SERVICE\WafGateway`, not as LocalSystem. It is restarted after a failure (after 5 s, 10 s, then every minute).
- **Data folder** `%ProgramData%\WafGateway` (`-DataPath`) is accessible only to that account, SYSTEM and Administrators: no inherited permissions, so other users cannot read the configuration, accounts, keys or request log. Existing files get the same permissions.
- **Firewall.** Inbound TCP 80 and 443 (or the `HttpPort`/`HttpsPort` from `appsettings.json`) is allowed for `WafGateway.exe` only, in the rule group "WAF Gateway". The local admin port (8900) is never opened: it only listens on `127.0.0.1` and `::1`. `-OpenAdminPort` also opens the port of the registered remote admin URL (read with `wafctl status`; see [Remote access](#remote-access)), or `-RemoteAdminPort <port>` before the URL is registered. When Windows Firewall is not running (another firewall is in use), no rules are made and the installer tells you which ports to open.
- **Start.** The installer starts the service and waits until the admin UI answers; then open `http://localhost:8900` on that machine to create the admin account. `-NoStart` installs without starting.
- **Upgrades.** Run the new package's `Install.ps1` again. The new version is copied next to the running one (`WafGateway.new`) and everything is prepared while the gateway keeps running; then the service stops (requests in progress are finished first, for at most 15 seconds), the program folders are swapped and the new version starts. Only that restart is a gap, typically a few seconds; the installer shows how long it took. The data folder is kept, and so is an `appsettings.json` you put there (it overrides the built-in settings).

**IIS and other web servers.** Before starting, the installer lists IIS sites bound to ports 80 and 443 and any other program listening on them (HTTP.sys, used by IIS, shows up as `System`). Then:

- **Without `-MoveIisBindings` IIS is never changed.** The service is installed, but not started while the ports are in use; the installer tells you what holds them.
- **With `-MoveIisBindings`** the installer first backs up the IIS configuration to `%ProgramData%\WafGateway\backups\iis-<time>`: a verified copy of `applicationHost.config` (IIS is not touched if the copy does not match) and the HTTP.sys certificate bindings, plus, where IIS can make one, an IIS configuration backup named `WafGateway-<time>`. The folder's `README.txt` says how to undo the move. It then moves the sites' bindings on 80 and 443 to `127.0.0.1:8080` (http) and `127.0.0.1:8443` (https), keeping host names, certificates and SNI (other ports with `-IisHttpPort` and `-IisHttpsPort`). It refuses when a target binding is taken already. Add the sites as routes afterwards (the installer prints them, e.g. `www.example.com -> http://127.0.0.1:8080`). The installer waits up to 30 seconds for IIS to release the ports before it starts the gateway. To undo the move: `%windir%\System32\inetsrv\appcmd.exe restore backup "WafGateway-<time>"`, or copy the saved `applicationHost.config` back.

**Uninstalling** (`-Uninstall`) removes the service, the firewall rules, the program folder and the `PATH` entry, and keeps the data folder; `-RemoveData` deletes it too. It never changes IIS.

The installer is tested on every CI run on Windows Server (the `windows-latest` runner, with IIS installed): IIS is reported and left alone, then moved with `-MoveIisBindings`; install, `-OpenAdminPort`, upgrade and uninstall are checked (`deploy/windows/Test-Install.ps1`, which changes the machine it runs on: use it on test machines only). The same test also runs in a Windows Server 2025 container with IIS (no Windows Firewall there, so those checks are skipped):

```powershell
docker run --rm --isolation=hyperv -v "$PWD\artifacts\windows\WafGateway-win-x64:C:\pkg:ro" -v "$PWD\deploy\windows:C:\scripts:ro" `
  --entrypoint powershell mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2025 `
  -Command "Start-Service W3SVC; C:\scripts\Test-Install.ps1 -Package C:\pkg -WithIis; exit `$LASTEXITCODE"
```

### Ubuntu / Raspberry Pi

Ubuntu Server 22.04 or later (any distribution with systemd works the same way) on a Raspberry Pi with a 64-bit OS (`linux-arm64`) or on x64 (`linux-x64`). Download `wafgateway-linux-arm64.tar.gz` from the [releases](https://github.com/FA-Soft/WAF/releases), or build the package on any machine with the .NET SDK (it cross-compiles; on Windows use Git Bash) and copy it over. Then run the installer as root:

```bash
curl -fLO https://github.com/FA-Soft/WAF/releases/latest/download/wafgateway-linux-arm64.tar.gz   # on the Pi
# or: deploy/linux/build-package.sh linux-arm64 && scp artifacts/linux/wafgateway-linux-arm64.tar.gz pi@raspberrypi:

tar -xzf wafgateway-linux-arm64.tar.gz && cd wafgateway-linux-arm64
sudo bash install.sh               # install the service under a dedicated non-root user, and start it
sudo bash install.sh --ufw         # also allow 80/tcp and 443/tcp in UFW
sudo bash install.sh --no-start    # install or upgrade without starting
sudo bash install.sh --memory-max 512M   # limit the service's memory (see Raspberry Pi tuning); none removes it
sudo bash install.sh --uninstall   # remove the service and program; keep data and settings (--purge deletes them)
```

What `install.sh` does:

- **A dedicated user.** The system user `wafgateway` (no login shell, no home folder of its own) runs the service; nothing runs as root.
- **Program files** go to `/opt/wafgateway`, owned by root and read-only for the service. The package is self-contained: no .NET runtime needs to be installed. The installer refuses a package for the wrong processor (an x64 package on a Pi).
- **Folders.** Data in `/var/lib/wafgateway` (mode `0750`, owned by `wafgateway`: `config.db`, `identity.db`, `events.db`, `metrics.db`, the data protection keys); optional settings in `/etc/wafgateway/appsettings.json` (owned by root, readable by the service, not writable by it).
- **The systemd unit** `wafgateway.service` (from `deploy/linux/wafgateway.service`) starts at boot, restarts after a failure, and tells systemd when the listeners are up (`Type=notify`). Logs go to the journal: `journalctl -u wafgateway`.
- **`wafctl`** is on the `PATH` (`/usr/local/bin/wafctl`). Run it with `sudo`: it switches to the `wafgateway` user, so files it writes stay the service's (`sudo wafctl status`).
- **Start.** The installer starts the service and waits until the admin UI answers. If another program (nginx, Apache) holds port 80 or 443, the service is installed but not started, and the installer shows which program it is. Add that web server as a route on another port, then `sudo systemctl start wafgateway.socket wafgateway`.
- **Upgrades without interruption.** systemd holds the public ports (`wafgateway.socket`, socket activation) and hands them to the gateway, so they stay open while the service restarts. Run the new package's `install.sh` again: the new version is copied next to the running one, the folders are swapped, and the service restarts. The old version finishes the requests in progress (at most 15 seconds); new connections wait in the queue meanwhile and are answered by the new version. Visitors see a short delay, not an error; only connections that stay open (WebSockets, long downloads) are closed. The first upgrade from a version without `wafgateway.socket`, or a change of the public ports, has one short interruption. An installed version that does not start (it crashes and systemd keeps restarting it) is stopped before the files are swapped, so the new version starts cleanly. Data and settings are kept, and so are your own unit changes in a drop-in (`sudo systemctl edit wafgateway`).
- **Stopping and starting.** `sudo systemctl restart wafgateway` restarts without refusing connections. To stop the gateway completely, stop the socket unit too: `sudo systemctl stop wafgateway.socket wafgateway` (with only the service stopped, the next connection starts it again); start it with `sudo systemctl start wafgateway.socket wafgateway`.

**Hardening.** The unit gives the gateway exactly one capability, `CAP_NET_BIND_SERVICE` (to bind ports 80 and 443 without root), and takes away the rest:

| Setting | Effect |
|---|---|
| `User=wafgateway`, `NoNewPrivileges=true`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` | No root, no way to gain privileges, no other capability |
| `ProtectSystem=strict`, `StateDirectory=wafgateway` | The whole file system is read-only except `/var/lib/wafgateway` |
| `ProtectHome`, `PrivateTmp`, `PrivateDevices` | No home folders, a private `/tmp`, no device access |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible` | No changes to the kernel or system; other processes are invisible |
| `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `SystemCallFilter=@system-service`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` | Only the system calls and socket types a network service needs |

`MemoryDenyWriteExecute` is not set: the .NET JIT compiler needs it off. Check the result with `systemd-analyze security wafgateway`. On Linux the data protection keys are not encrypted (there is no DPAPI); the folder permissions protect them.

**UFW.** The installer never changes the firewall unless you pass `--ufw` (then it allows `80/tcp` and `443/tcp`, labelled "WAF Gateway"; `--uninstall --ufw` removes them). With UFW active and no `--ufw`, it prints the commands:

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8443/tcp            # only for a remote admin URL with a port of its own (see Remote access)
```

Never open the local admin port 8900: it listens on `127.0.0.1` and `::1` only. To reach the admin UI of a Pi from your PC before remote access is set up, use an SSH tunnel: `ssh -L 8900:localhost:8900 pi@raspberrypi`, then open `http://localhost:8900`. If you enable UFW on a machine you reach over SSH, allow SSH first (`sudo ufw allow OpenSSH`).

**Tests.** Every CI run builds the packages and runs `deploy/linux/test-install.sh` on Ubuntu with systemd: install, the service user, capabilities, hardening (`systemd-analyze security`), folders and permissions, `wafctl`, upgrade with a memory limit, uninstall and purge. `linux-x64` runs natively; the Raspberry Pi build (`linux-arm64`) runs the same test under QEMU emulation, because no arm64 runner is available to this repository. On a real Pi, copy `deploy/linux/test-install.sh` next to the extracted package and run it there (on a test Pi only: it installs and removes everything, data included):

```bash
scp deploy/linux/test-install.sh pi@raspberrypi:
sudo bash test-install.sh wafgateway-linux-arm64
```

### Docker

The image **`ghcr.io/fa-soft/wafgateway`** (`linux/amd64` and `linux/arm64`, so also a Raspberry Pi with a 64-bit OS)
holds the same self-contained build as the packages, on Microsoft's chiseled Ubuntu image for .NET: no shell, no
package manager, only the libraries .NET needs. It runs as a non-root user (UID 1654), listens on 8080 (HTTP), 8443
(HTTPS) and 8900 (admin UI) inside the container, and keeps everything in the volume `/var/lib/wafgateway`
(configuration, accounts, request log, traffic counts, keys, certificates). Release images are signed and scanned (see
below). With [`deploy/docker/compose.yaml`](deploy/docker/compose.yaml):

```bash
curl -fsSLO https://raw.githubusercontent.com/FA-Soft/WAF/main/deploy/docker/compose.yaml
docker compose up -d
docker compose logs wafgateway | grep "setup token"     # the one-time token for the first admin
```

Or with `docker run`:

```bash
docker run -d --name wafgateway --restart unless-stopped \
  -p 80:8080 -p 443:8443 -p 127.0.0.1:8900:8900 \
  -v wafgateway-data:/var/lib/wafgateway ghcr.io/fa-soft/wafgateway:latest
```

Then open **`http://127.0.0.1:8900`** on the Docker host (from another PC: `ssh -L 8900:127.0.0.1:8900 you@dockerhost`)
and create the first admin with the token from `docker logs wafgateway`: the browser's connection comes through Docker,
not from the container itself, so the setup page asks for it.

- **The admin UI in a container.** The gateway's admin listener normally only listens on its own machine's loopback
  address, which the host cannot reach inside a container. The image therefore sets `Gateway__Admin__ContainerMode=true`:
  the admin listener listens on the container's interfaces, still only for host names such as `127.0.0.1` and
  `localhost` (others get 400), and first-run setup asks for the token. **Publish port 8900 only on `127.0.0.1`** of the
  host, as above, never as `-p 8900:8900`; for access from elsewhere use [remote admin access](#admin-ui-access). The
  setting is only accepted as an environment variable: in `appsettings.json` or on the command line the gateway refuses
  to start. An empty value (`Gateway__Admin__ContainerMode=`) switches it off.
- **Settings** are environment variables named like the keys of `appsettings.json`, with `__` between the parts:
  `Gateway__Settings__TrustedProxies__0=192.168.10.0/24`. An `appsettings.json` in the volume (`/var/lib/wafgateway`)
  works as well.
- **Ports 80 and 443 inside the container**: the gateway does not run as root, so it cannot open ports below 1024
  (`cap_add: NET_BIND_SERVICE` does not help a non-root process). Keep 8080 and 8443 and publish them as 80 and 443, or
  allow low ports for every user with `sysctls: net.ipv4.ip_unprivileged_port_start: 80` (or on the host, with host
  networking).
- **Client addresses.** With published ports, Docker normally passes the client's IPv4 address on, but not always
  (IPv6, Docker Desktop, some firewall setups): the request log then shows Docker's own address, and rate limits, bans and
  countries work on that address. On Linux, `network_mode: host` avoids it (the example at the end of `compose.yaml`;
  the admin UI then listens on the host's `127.0.0.1:8900` with container mode off). With a proxy or load balancer in
  front, list it in `TrustedProxies` as usual.
- **Update:** `docker compose pull && docker compose up -d` (or pull and run again with the same volume). The data
  stay in the volume and the database is upgraded at start.
- **Backup:** the volume. Stop the container and copy it, for example
  `docker run --rm -v wafgateway-data:/data:ro -v "$PWD":/backup busybox tar -czf /backup/wafgateway.tgz -C /data .`;
  or use the **Backup** page of the admin UI.
- **Logs:** `docker logs wafgateway` (the request log stays in the admin UI). **wafctl:** `docker exec wafgateway
  /app/wafctl status`, `docker exec -it wafgateway /app/wafctl admin reset-password --user admin`, and the other
  commands of the [recovery tool](#recovery-tool).
- **Health:** the image's `HEALTHCHECK` runs `wafctl health`, which asks `/healthz` on the admin port; `docker ps` shows
  `healthy`.
- **Memory** (Raspberry Pi): give the container a limit (`mem_limit: 512m` in compose); .NET keeps its heap below 75% of
  it. `DOTNET_gcServer=0` in the example's environment selects the collector that uses less memory.
- **Hardening** in the compose example: `read_only: true` (the gateway only writes to the volume and `/tmp`),
  `cap_drop: [ALL]` and `no-new-privileges`.
- **Check the signature** of a release image (cosign, keyless; signed by the release workflow of this repository):

  ```bash
  cosign verify ghcr.io/fa-soft/wafgateway:1.2.0 \
    --certificate-identity-regexp '^https://github.com/FA-Soft/WAF/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

  Every release image also has an SBOM and a provenance attestation (`docker buildx imagetools inspect
  ghcr.io/fa-soft/wafgateway:1.2.0 --format '{{ json .SBOM }}'`), and is scanned with Trivy: a high or critical finding
  stops the release.
- **Build it yourself:** `deploy/docker/build-image.sh` (builds the package and the image `wafgateway:dev`);
  `deploy/docker/smoke-test.sh wafgateway:dev` checks it as CI does.

### Raspberry Pi tuning

A Raspberry Pi has little memory and usually an SD card, which wears out from many small writes. The `linux-arm64` build and the installer are set up for that; the rest is a few settings.

**Memory.** The `linux-arm64` build uses .NET's workstation garbage collector without a background collection thread (set in its publish profile; the x64 builds keep the server collector, which trades memory for throughput). To cap its memory, give the service a memory limit: .NET reads the limit and keeps its heap below 75% of it, collecting more often instead of growing.

```bash
sudo bash install.sh --memory-max 512M     # writes /etc/systemd/system/wafgateway.service.d/memory.conf (MemoryMax=512M)
sudo bash install.sh --memory-max none     # removes the limit
```

Choose the limit from what the gateway really uses on your site: `systemctl status wafgateway` shows the current and peak memory (`Memory: ... (peak: ...)`). Leave room above the peak, because a limit that is too tight makes the kernel stop the service (systemd then restarts it). Upgrades keep the limit. To go back to the server collector (many cores, heavy traffic), add `Environment=DOTNET_gcServer=1` in `sudo systemctl edit wafgateway`.

**Memory settings.** The gateway logs its garbage collector at startup (`Garbage collector: server, background
collections, DATAS on, 20 heaps at most, …`). The .NET run-time switches, as environment variables of the service:

| Variable | What it does | Default |
|---|---|---|
| `DOTNET_gcServer` | `1`: the server collector (a heap per core, more throughput); `0`: the workstation collector (one heap) | `1` on x64, `0` on `linux-arm64` |
| `DOTNET_GCDynamicAdaptationMode` | `1`: DATAS, which lets the server collector grow and shrink its heaps with the load; `0`: off | `1` (since .NET 9) |
| `DOTNET_gcConcurrent` | `0`: no background collections (less memory, longer pauses) | `1` on x64, `0` on `linux-arm64` |
| `DOTNET_GCConserveMemory` | `1` to `9`: compact the heap sooner, for less memory at the cost of CPU | `0` |
| `DOTNET_GCHeapHardLimit` | the largest heap, in bytes (hex, for example `0x18000000` for 384 MB): set by the memory limits below | none |

[docs/performance.md](docs/performance.md#memory-step-78) shows what they do: DATAS halves the peak on a machine with
many cores, and on 4 cores the default server collector peaked lower than the workstation collector. Set them on Linux
with `sudo systemctl edit wafgateway` (`[Service]` and `Environment=DOTNET_GCConserveMemory=5`), on Windows in the
service's environment (`HKLM\SYSTEM\CurrentControlSet\Services\WafGateway`, the multi-string value `Environment`), and
in Docker as `environment:` of the container. A **memory limit** is simpler: `install.sh --memory-max 512M` on Linux,
`Install.ps1 -MemoryMax 512M` on Windows, `mem_limit: 512m` in Docker; .NET then keeps its heap below 75% of the limit.


**Fewer writes: the request log.** Every request is one row in `events.db`. On a quiet site that means a small transaction per request; on a busy one, batches of up to 500. Two host settings in `/etc/wafgateway/appsettings.json` reduce the writes (see [Logging](#logging)):

```json
{
  "Gateway": {
    "EventLog": {
      "FlushIntervalSeconds": 10,       // collect entries and write them together, at most every 10 seconds
      "LogForwardedRequests": false     // record only blocked, rate-limited, unrouted and flagged requests
    }
  },
  "Logging": { "LogLevel": { "Default": "Warning" } }   // less in the journal
}
```

Restart the service after changing it (`sudo systemctl restart wafgateway`). With `FlushIntervalSeconds`, a power failure loses at most that many seconds of the request log; the configuration database is not affected. Lower the **Log retention** size (for example 200 MB) so the log stays small.

**Fewer writes: the traffic counts.** `metrics.db` gets at most one small transaction every 5 seconds, however busy the site is, plus the history job once a minute (see [Traffic counts](#traffic-counts)). To keep it smaller, shorten `Gateway:Metrics:Retention:Second` (for example `"1.00:00:00"`): the seconds are most of the file. For even fewer writes, set `"Metrics": { "FlushIntervalSeconds": 30 }` under `Gateway`; a power failure then loses at most the last 30 seconds of counts.

**The journal.** The gateway's own messages go to the systemd journal, which Ubuntu keeps on disk. To keep it in memory only (lost at reboot), set `Storage=volatile` and, for example, `RuntimeMaxUse=50M` in `/etc/systemd/journald.conf`, then `sudo systemctl restart systemd-journald`.

**An SSD for the data folder.** An SSD on USB 3 (or NVMe on a Pi 5) lasts far longer than an SD card and is faster. Best: boot the whole system from the SSD (Raspberry Pi Imager writes the image to it; Pi 4 and 5 boot from USB). Otherwise, mount an SSD partition on the data folder, so nothing else changes:

```bash
sudo systemctl stop wafgateway.socket wafgateway
sudo mkfs.ext4 -L wafdata /dev/sda1                         # the SSD partition: this erases it
sudo mkdir -p /mnt/wafdata && sudo mount /dev/sda1 /mnt/wafdata
sudo cp -a /var/lib/wafgateway/. /mnt/wafdata/ && sudo umount /mnt/wafdata
echo 'LABEL=wafdata /var/lib/wafgateway ext4 defaults,noatime 0 2' | sudo tee -a /etc/fstab
sudo mount /var/lib/wafgateway && sudo systemctl start wafgateway.socket wafgateway
```

Keep the mount point `/var/lib/wafgateway`: the service may only write there (`ProtectSystem=strict`), and systemd sets its owner and mode at every start.

**Data locations**

| | Windows | Linux | Docker |
|---|---|---|---|
| Data | `%ProgramData%\WafGateway` | `/var/lib/wafgateway` | `/var/lib/wafgateway` (the volume) |
| Configuration | in the data folder | `/etc/wafgateway` | in the data folder |

**Where the configuration lives:** the data folder holds `config.db` (SQLite), which is the source of truth for the gateway configuration (routes, rules, rate limits, settings, certificates) and keeps every version. On a fresh install, the `Gateway` section of `appsettings.json` seeds the first version; after that, changes are made in the admin UI. Later edits to the `Gateway` section of appsettings are **not** applied automatically, so they can never silently overwrite changes made in the UI: the dashboard shows that appsettings was changed, and you can **import** it (with all the usual checks, as a new version) or **dismiss** it. Listener ports (`Gateway:Endpoints`) and storage locations (`Gateway:Storage`) are always read from appsettings, at startup.

A configuration only becomes active after it passed every check (validation, building the WAF engine, YARP's route validation); on any failure the running configuration stays as it was. The last successfully activated version is the **last-known-good**, and it is what runs after a restart. Any earlier version can be restored; a rollback is stored as a new version, so the history only grows.

**Changes without a restart:** every accepted change is applied immediately. Swaps are atomic per request: every request is judged by the rules of the same configuration whose routes routed it, and requests in flight finish on the configuration they started with. A change identical to the running configuration is ignored. Rate-limit counters are kept across a configuration change and a restart (step 73) for every limit whose definition did not change (its name, limit, window, what is counted, routes and conditions); a changed limit starts with empty counters. They are written to `ratelimits.bin` in the data folder every minute and at shutdown, readable only by the service account, and taken over at start: a client that was limited before the restart stays limited for the rest of its window, which moves on by the time the gateway was down. A damaged file is ignored with a warning, and the gateway starts with empty counters, as before. On a fresh install the folder (mode `0750` on Linux) and the database are created and migrated automatically; if that fails, the gateway stops with a message naming the folder. An optional `appsettings.json` in the configuration folder overrides the built-in settings (environment variables and command-line arguments still take precedence), so your settings survive upgrades. Both folders can be changed with `Gateway:Storage:DataDirectory` and `Gateway:Storage:ConfigDirectory`; in Development the data folder is `src/Waf.Host/.data` (git-ignored).

On a Raspberry Pi, store the data folder on an SSD where possible to reduce SD-card wear (see [Raspberry Pi tuning](#raspberry-pi-tuning)).

## Recovery tool

`wafctl` repairs the gateway locally on Windows and Linux, even when the service is down or you are locked out of the admin UI:

```text
wafctl rules disable-all                     # disable all rules
wafctl mode detection-only                   # log instead of block (rules, rate limits and attack detection)
wafctl mode enforce                          # block again
wafctl config restore-last-good              # activate the configuration that was active before the current one
wafctl config restore-last-good --version 7  # activate version 7 again
wafctl config history                        # list the newest configuration versions
wafctl admin list                            # the users: administrators, teams, invitations
wafctl admin add --user <name>               # make a WAF Administrator (the way back in when nobody can sign in)
wafctl admin reset-password                  # new password; also unlocks the account and ends all sessions
wafctl admin reset-2fa                       # turn two-factor sign-in off
wafctl admin allow-ip <address-or-cidr>      # add an address range to the remote admin allowlist
wafctl admin unregister-url                  # turn remote admin access off
wafctl status                                # data folder, active configuration, admin accounts, remote access
wafctl ha status                             # this gateway's role in its high-availability pair
wafctl ha promote                            # make this standby the primary
```

- **Local privileges only.** `wafctl` needs no network and no sign-in: it works directly on the data folder (`config.db`, `identity.db`). Run it as Administrator on Windows. On Linux, run it with `sudo` (`sudo wafctl status`): the installed `wafctl` switches to the service account, so files it writes stay the service's. It finds the data folder the same way the service does (the same appsettings and environment variables); `--data-dir <path>` points it elsewhere.
- **Configuration changes are normal versions.** `rules disable-all`, `mode …` and `config restore-last-good` check the result like the admin UI does, store it as a new configuration version and make it the active one. A running gateway applies it within about two seconds; a stopped one uses it at the next start. Nothing is changed when there is nothing to do.
- **Accounts.** `admin reset-password` asks for the new password twice without showing it (or reads one line with `--password-stdin` for scripts); the same rules as in the admin UI apply. With several accounts, choose one with `--user <name>`. `admin add` creates a WAF Administrator.
- **Remote admin access** settings (registered URL and allowlist) are stored on this machine only, next to the admin account, and are never part of configuration exports or backups.
- **Audited.** Every change is recorded in the audit log, with the operating-system user and source `wafctl`.
- Exit codes: 0 done (or nothing to do), 1 failed, 2 wrong usage.

## Repository layout

```
src/Waf.Core      Domain models, interfaces, configuration schema
src/Waf.Engine    Rule evaluation, attack detectors, rate limiter
src/Waf.Proxy     YARP integration, middleware, certificates, ACME
src/Waf.Data      EF Core (config.db, events.db, identity.db), migrations; metrics.db
src/Waf.Ai        AI provider interface and proposal schema
src/Waf.Web       Blazor UI, identity, log viewer, sample library
src/Waf.Host      Startup, Kestrel, service hosting
src/Waf.Cli       wafctl
tests/            Unit, integration and benchmark projects; Waf.LoadTests (waf-loadtest, load tests of a package);
                  Waf.DetectionTests (attack corpus, detection-quality report and baseline)
docs/             Admin guide, security review, performance and detection results, screenshots; docs/brand: logo, mark, icons
schemas/          JSON schema of the configuration, with a complete example
SECURITY.md       How to report a vulnerability
LICENSE           Proprietary license (FA-Soft)
THIRD-PARTY-NOTICES.md  Licenses of the components the release packages include
deploy/windows    Install.ps1 (service, firewall, IIS), Build-Package.ps1, Test-Install.ps1, Smoke-Test.ps1
deploy/linux      install.sh, wafgateway.service (systemd), build-package.sh, test-install.sh, smoke-test.sh
Publish.props     Release build settings for the publish profiles
```

## Building from source

Requires the [.NET 11 SDK](https://dotnet.microsoft.com/download) (pinned in `global.json`).

```bash
dotnet build WafGateway.sln
dotnet test --solution WafGateway.sln
```

Run it locally with `dotnet run --project src/Waf.Host`. In the Development environment the public listeners use `127.0.0.1:5080` (HTTP) and `127.0.0.1:5443` (HTTPS) so they don't need ports 80/443; the admin UI is at `http://127.0.0.1:8900`. Listener settings are under `Gateway:Endpoints` in `appsettings.json` (`HttpPort`, `HttpsPort`, `AdminPort`, `PublicBindAddress`). The admin listener always binds to `127.0.0.1` and `::1` only.

Shared build settings live in `Directory.Build.props` (nullable, analyzers, warnings as errors) and NuGet versions in `Directory.Packages.props` (central package management). Tests use xUnit v3 on Microsoft.Testing.Platform.

**Layout test.** `LayoutTests` opens every admin page in Chromium (Playwright) at phone width (390 px) and desktop width (1280 px), in English and German, with the example configuration, and fails when a page is wider than the screen (tables may scroll inside their own box). It uses Playwright's own Chromium when installed (`pwsh tests/Waf.IntegrationTests/bin/Debug/net11.0/playwright.ps1 install chromium` after a build), otherwise an installed Google Chrome or Microsoft Edge, as on GitHub's runners; with no browser at all the test is skipped.

**Let's Encrypt tests.** The regular tests run the whole ACME flow (account, HTTP-01 through the gateway's port 80 listener, issuance, renewal) against a small in-process ACME server. One more test runs it against [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's own test CA, in Docker (Linux or Windows containers); it is skipped unless `WAF_PEBBLE=1` is set:

```bash
WAF_PEBBLE=1 dotnet test --project tests/Waf.IntegrationTests --filter-class "*PebbleTests"
```

Pebble validates HTTP-01 by connecting from the container to the gateway's HTTP port on this machine. On Windows the firewall blocks that by default; allow inbound TCP from the Docker NAT network, for example (elevated): `New-NetFirewallRule -DisplayName "WAF Gateway tests - inbound from Docker NAT" -Direction Inbound -Action Allow -Protocol TCP -InterfaceAlias "vEthernet (nat)" -RemoteAddress LocalSubnet`.

Database migrations use the repository-local `dotnet-ef` tool (`dotnet tool restore`, then e.g. `dotnet dotnet-ef migrations add <Name> --project src/Waf.Data --startup-project src/Waf.Data`). A unit test fails when the EF model changes without a migration.

**Publish profiles.** Release builds use the publish profiles in `src/Waf.Host/Properties/PublishProfiles` and `src/Waf.Cli/Properties/PublishProfiles` (`win-x64`, `linux-arm64`, `linux-x64`), with the shared settings in [`Publish.props`](Publish.props): self-contained, single file, English resources only, no debug symbols, and for `linux-arm64` the low-memory garbage collector. ReadyToRun (precompiled code) is off: it would start the gateway faster, but makes the `linux-arm64` file 2.5 times as large (136 MB to 350 MB). The package scripts use the profiles; to publish one program by hand:

```bash
dotnet publish src/Waf.Host -c Release -p:PublishProfile=linux-arm64   # artifacts/publish/linux-arm64
```

**Releases.** Pushing a version tag runs [`.github/workflows/release.yml`](.github/workflows/release.yml): it builds the three packages with that version, starts each one once on a machine without .NET (`deploy/windows/Smoke-Test.ps1` with the runner's .NET hidden; `deploy/linux/smoke-test.sh` in a plain Ubuntu 24.04 container, `linux-arm64` under QEMU), and attaches the packages and `SHA256SUMS.txt` to a GitHub release with generated notes. A tag with a hyphen becomes a pre-release. Running the workflow by hand builds and tests without releasing. On Windows, `WafGateway.exe`, `wafctl.exe` and `Install.ps1` are code-signed (Authenticode, timestamped) with Azure Artifact Signing once its repository variables are set; until then the package is unsigned and the run shows a warning. Setup and how to check a signature: [docs/code-signing.md](docs/code-signing.md).

```bash
git tag v1.0.0 && git push origin v1.0.0
```

**Load tests.** `tests/Waf.LoadTests` (`waf-loadtest`) measures a published package: it starts a backend and the gateway and sends clean, POST and attack requests, directly and through the gateway. Results and how to run it, also against a Raspberry Pi: [docs/performance.md](docs/performance.md).

```bash
dotnet build tests/Waf.LoadTests -c Release
tests/Waf.LoadTests/bin/Release/net11.0/waf-loadtest suite --gateway "$PWD/artifacts/linux/wafgateway-linux-x64/WafGateway"
```

**Detection quality.** `tests/Waf.DetectionTests` runs an attack corpus (PayloadsAllTheThings lists plus our own) and a corpus of normal traffic through the attack detector, in every place of a request, writes a report of detection rates and false positives, and fails when the numbers get worse than the committed `baseline.json`. After an improvement or a corpus change, update the baseline with `WAF_DETECTION_BASELINE=update dotnet test --project tests/Waf.DetectionTests`. Details, current numbers and the GoTestWAF scan: [docs/detection.md](docs/detection.md).

**Security checks.** Every build runs all security rules of the .NET analyzers (as errors) and a NuGet audit of direct and transitive packages (high and critical advisories fail the build). See [docs/security-review.md](docs/security-review.md).

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) builds and tests every push to `main` and every pull request on Windows and Ubuntu, then publishes self-contained single-file builds for `win-x64` and `linux-arm64` with the publish profiles as a smoke check. A *Security scan* job reports vulnerable and deprecated packages and checks the installer scripts with ShellCheck and PSScriptAnalyzer; a *Load test* job runs `waf-loadtest` against the `linux-x64` package and puts the report on the run's summary page; a *GoTestWAF scan* job runs GoTestWAF against the same package and reports its score (not a gate). The Linux test job also puts the detection-quality report on its summary page. Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml)) proposes package and action updates weekly. Each run's summary page shows a test report per OS (passed/failed/skipped per test assembly, failure details and code coverage), and failed tests appear as annotations. Test results (TRX, Cobertura coverage) and the builds are also uploaded as workflow artifacts.

## Security notes

- Fail-closed by design; there is no fail-open mode.
- Secrets, authorization headers and full request bodies are not logged by default.
- Private keys of uploaded certificates are stored encrypted at rest (ASP.NET Core Data Protection, keys protected with DPAPI on Windows) and are only included in a full backup when "Include secrets" is chosen; the AI API key is encrypted the same way, but never leaves the machine, not even in a backup with secrets. Values of header conditions (such as API keys) are left out of exports and backups unless "Include secrets" is chosen.
- Forwarded client-IP headers are trusted only from addresses on the trusted-proxy list.
- The admin UI listens on loopback only and answers only to `localhost`, `127.0.0.1` and `[::1]` (against DNS rebinding); remote admin access is opt-in, HTTPS only (with HSTS) and needs two-factor sign-in.
- The [security review](docs/security-review.md) lists what was checked (headers, secrets, fail-closed behavior, admin exposure), the findings and what is accepted. Every build runs the .NET security analyzers and a NuGet vulnerability audit; CI also scans the installer scripts and reports vulnerable packages, and Dependabot proposes updates.
- Performance: see [docs/performance.md](docs/performance.md) for load-test results and how to measure your own machine or Raspberry Pi.
- Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Contributing

WAF Gateway is proprietary software of FA-Soft. Contributions are accepted only by arrangement with FA-Soft; report problems and ideas as issues, and vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Conventions for the code:

**Namespaces start with `FASoft.`** Every class, record, struct, interface, enum and Razor component lives in a namespace that starts with `FASoft.`, e.g. `FASoft.Waf.Data` for `src/Waf.Data`. Project and assembly names stay `Waf.*`. `Directory.Build.props` sets the root namespace to `FASoft.<project name>`, so new files and Razor components get the right namespace by default. `NamespaceConventionTests` fails the build for any namespace, or file without a namespace, that does not follow the rule.

## License

Proprietary: Copyright © 2026 FA-Soft, all rights reserved. Using, copying or distributing WAF Gateway needs the written permission of FA-Soft; see [LICENSE](LICENSE).

The release packages include third-party components (the .NET runtime, ASP.NET Core, Entity Framework Core, YARP, SQLite, the Anthropic SDK and others) under their own licenses (MIT, Apache-2.0, public domain), listed with their license texts in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), which every package contains. `LicenseTests` fails the build when a shipped package is missing from that list.
