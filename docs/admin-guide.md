# WAF Gateway admin guide

How to run WAF Gateway day to day: from the first sign-in to putting a site behind it, protecting it, watching what
happens, undoing mistakes and recovering when something goes wrong. Installation and the reference details (every
setting, the file locations, the build) are in the [README](../README.md); screenshots of every page are in
[images.md](images.md).

**Contents**

1. [Before you start](#1-before-you-start)
2. [First sign-in](#2-first-sign-in)
3. [The dashboard](#3-the-dashboard)
4. [Put a site behind the gateway](#4-put-a-site-behind-the-gateway)
5. [Protect it](#5-protect-it)
6. [Watch the traffic](#6-watch-the-traffic)
7. [Changes, history and backups](#7-changes-history-and-backups)
8. [Remote access](#8-remote-access)
9. [The AI assistant](#9-the-ai-assistant)
10. [Client locations](#10-client-locations)
11. [Users and teams](#11-users-and-teams)
12. [When something goes wrong](#12-when-something-goes-wrong)
13. [Maintenance](#13-maintenance)

## 1. Before you start

- **The machine:** Windows 10/11 or Windows Server (x64), or Ubuntu (or another systemd Linux) on a Raspberry Pi
  (64-bit) or x64. No .NET needs to be installed.
- **Ports 80 and 443** must be free for the gateway: it receives all web traffic and passes it on. A web server that
  uses them now (IIS, nginx, Apache) moves to another port and becomes a backend. The Windows installer can move IIS
  for you (`-MoveIisBindings`).
- **DNS:** the host names of your sites must point to the gateway's public address, and port 80 must be reachable from
  the internet if you want Let's Encrypt certificates.
- **Install** with the package for your platform: [Windows](../README.md#windows) or
  [Ubuntu / Raspberry Pi](../README.md#ubuntu--raspberry-pi). The installer starts the service and waits until the
  admin UI answers. Or run the [Docker image](../README.md#docker) (`deploy/docker/compose.yaml`): the admin UI is then
  at `http://127.0.0.1:8900` on the Docker host, and the setup token for the first admin is in `docker logs wafgateway`.

The admin UI is at **`http://127.0.0.1:8900`** on the gateway's own machine. It is never reachable from the network
unless you set up [remote access](#8-remote-access). From your PC, reach a Raspberry Pi's admin UI with an SSH
tunnel:

```bash
ssh -L 8900:127.0.0.1:8900 pi@raspberrypi     # then open http://localhost:8900 on your PC
```

## 2. First sign-in

1. **Create the admin account.** Open the admin UI. On a fresh install it shows **Create the admin account**: choose a
   user name and a password of at least 12 characters (a few unrelated words are strong and easy to type).
   - On the gateway's own machine or through an SSH tunnel, that is all.
   - From anywhere else the page also asks for the **setup token**. Find it in the service log: the Windows Event Log,
     or `journalctl -u wafgateway` on Linux, in a warning that starts with "No admin account exists yet". The token
     works once and changes at every restart.

   ![Create the admin account](images/admin-setup.png)

2. **Turn on two-factor sign-in.** Click your user name at the top right, then **Two-factor sign-in**.
   1. Scan the QR code with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password and the
      like), or type the key shown under it.
   2. Enter the first code.
   3. Store the 10 **recovery codes** somewhere safe. They are shown only once, and each signs you in once if you lose
      your phone.

   It is optional on the local machine (the dashboard reminds you while it is off), but required for remote access.

   ![Two-factor setup](images/admin-two-factor-setup.png)

3. **Choose the theme** if you like, in the theme menu at the top right: **Standard** (the FA-Soft company colors, the default),
   **System** (the device's light or dark setting), **Light** or **Dark**. Your choice is stored with your account and
   applies on every device you sign in from.
4. **Choose the language** if you like. The admin UI follows your browser's language (English, Dutch, French or
   German; English for any other language). The language menu at the top right sets one for your account, on every
   device; **Browser** goes back to following the browser.

**Sign-in rules worth knowing:**

- **Lockout:** after 5 wrong passwords or codes in a row the account is locked for 15 minutes. After 10 failed
  attempts from one address, that address is refused for 15 minutes.
- **Sessions:** a session ends after 15 minutes without activity, and 8 hours after signing in.
- **Signing out elsewhere:** changing your password or two-factor sign-in, or **Sign out other sessions** on Your
  account, signs out every other session.
- **Login history:** Your account → **Login history** shows every sign-in, failed attempt and lockout, with address
  and browser.

## 3. The dashboard

The badge at the top right always shows what the firewall is doing:

| Badge | Meaning |
|---|---|
| **Protecting** | Rules, rate limits and attack detection are enforced. |
| **Detection only** | Everything is checked and logged, but nothing is blocked: requests that would be blocked are marked "would be blocked" in the request log. |
| **Unavailable: public traffic is refused** | The firewall cannot run (hover over the badge for the reason). Every public request gets `503`: nothing passes unchecked. The admin UI keeps working so you can fix it; see [When something goes wrong](#12-when-something-goes-wrong). |

![Dashboard](images/admin-dashboard.png)

The **Requests per second** card is live: while the dashboard is open, the gateway pushes the numbers of the last
second (good, bad, failed) and the addresses with the most bad requests in the last minute, every second, without
reloading the page. It reconnects by itself after a network break or a restart of the gateway ("Reconnecting…"). It
needs JavaScript; the rest of the dashboard does not.

The dashboard also shows the active configuration version and who made it, your routes, rules, rate limits and attack
detection in plain language, the counters of the request log and of the traffic counts (requests counted per second
for the performance dashboard), and warnings: certificates that expire within 30 days,
dropped log entries or counts, two-factor sign-in still off, a route running on its failover backend, a target that is not
found, or an `appsettings.json` that was edited after the first start. After an update that changes what the
firewall blocks, a notice says so once (for example "Attack detection now inspects every request header"), with links
to the request log, until you dismiss it; a new installation does not get it.

## 4. Put a site behind the gateway

### Name your machines (targets)

Optional, but handy as soon as a machine serves more than one site, or its address might change. On **Targets →
Add a target**:

1. Give the machine a name, for example `nas`, and its address, for example `192.168.1.20`.
2. Give each port a label: `web` for port 5000, `admin` for port 5001. Tick **HTTPS** when the machine answers with
   TLS on that port.

![Targets](images/admin-targets.png)

Routes can then forward to "nas · web" instead of an address: pick it under **Add a target** in the route editor, or
type `nas/web` in the backends. When the machine gets another address, change it once on the Targets page, and every
route that uses it follows at once. A target that routes still use cannot be deleted; the page tells you which routes.

**A device whose address changes (DHCP).** Enter its MAC address under **Changing address (DHCP)**. Don't know it?
Type the device's current IP address, click **Look up MAC address**, and the gateway fills it in. From then on the
gateway looks up the device's current address every minute, and its routes follow it. The Targets page shows the
address in use and when it was last seen. If the device is gone for 10 minutes, its routes stop sending traffic
(visitors get 503) until it is back, and the dashboard tells you. This works only for devices on the gateway's own
network. Phones and laptops with a "private Wi-Fi address" need that switched off for this network. A fixed address
in your router (DHCP reservation) is often simpler.

### Add a route

A route says which requests go to which backend. **Routes → Add a route**:

- **Match:** host names (`www.example.com`, or `*.example.com` for all subdomains), optionally a path prefix (`/api`
  matches `/api` and `/api/users`) and methods. Leave a field empty to match anything. The most specific route wins.
- **Destinations:** the backend's address and port, for example `127.0.0.1:8080` for IIS on the same machine or
  `10.0.0.5:80` for another server. Several destinations share the load. Tick **Accept a self-signed certificate from
  https:// backends** only for a backend of your own on a trusted network.
- **Health check** (optional): a path such as `/health`, probed regularly; a destination that fails is skipped until
  it recovers.
- **Failover backends** (optional): backends that only get traffic while none of the backends above works, for
  example a second network address of the same machine, or a spare machine. One per line: the first line takes over
  first. When the primary is back and has stayed healthy for 30 seconds, traffic returns to it. Set a health check
  path as well, so a backend that stops answering is noticed quickly.
- **Message for visitors** (optional): a line such as "Planned maintenance until 14:00", shown when no backend
  answers. Visitors then get a short error page ("This site is temporarily unavailable"); programs get the same error
  as JSON, XML or a SOAP fault. It never shows your internal addresses; the request log has the details. The fields
  **Nederlands**, **Français** and **Deutsch** hold the message for visitors whose browser prefers that language;
  others get the message above. The error page itself is always in the visitor's language.
- **Send the original host name to the backend** (on by default): the backend sees the visitor's `Host` header, as IIS
  host bindings expect.

![Route editor](images/admin-route-edit.png)

Save, and the route works immediately. Requests that match no route get `404`.

In the lists of routes, rules, rate limits and targets, the pencil opens the editor and the bin deletes. The switch
in the Status column turns a route, rule or rate limit on or off at once; that change is saved as a new configuration
version, like an edit.

A button you press shows it at once: it sinks a little, and while the gateway works on it, it shows a spinner. Clicking
again in the meantime does nothing, so a change is never sent twice.

### HTTPS certificates

Each host name needs a certificate for HTTPS. On **Certificates**:

- **Let's Encrypt:** enter a contact e-mail, accept the subscriber agreement, and choose **Use Let's Encrypt** for the
  host name. The gateway requests the certificate right away, shows its progress on the page, and renews it
  automatically. The host name must
  point to the gateway, and port 80 must be reachable from the internet. Wildcard names (`*.example.com`) need your own
  certificate.
- **Your own certificate:** **Upload a certificate** (a PFX with its password, or PEM certificate and key), then
  choose the host names it is for.

![Certificates](images/admin-certificates.png)

A host name without a certificate gets no HTTPS connection at all (never a wrong certificate). Problems and
certificates that expire within 30 days show on the Certificates page and the dashboard. If Let's Encrypt failed,
fix the cause (usually DNS or port 80), then click **Request certificates now**.

### Redirect to HTTPS

Once the certificate works, edit the route and switch on, under **HTTPS**:

- **Redirect http:// to https://**: visitors on plain HTTP are sent to HTTPS.
- **Tell browsers to use HTTPS only (HSTS)**: browsers stop trying plain HTTP for that site. Start with a short
  duration (set on the Certificates page) and raise it once everything works.

![HTTPS options](images/admin-route-https.png)

### Protect a path with a sign-in

To let only chosen people open a path, for example `/admin` of a web application, use the preset **Protect a path with a
sign-in** (Templates and presets), or the **Sign-in** section of a route:

1. Choose the route whose host names and backends the path should use, and the path (`/admin`).
2. Enter the users and teams that may open it (see [Users and teams](#11-users-and-teams)).
3. Set the default of how long the access lasts, whichever comes first: **idle time** (1 to 60 minutes without
   requests, default 5) and/or **maximum open time** (1 to 12 hours after signing in). Set at least one. These are the
   values the sign-in page starts with: the visitor chooses there, within the same limits.

The preset adds a route for the path in front of the existing one; the rest of the site stays as it is.

![The preset](images/admin-preset-protect-path.png)
![The sign-in of a route](images/admin-route-sign-in.png)

Administrators get no automatic access: they must be named too. Names that do not exist (yet) give nobody access, and
the editor warns about them. Renaming a user or team renames it on the routes; deleting one that a route names asks for
a confirmation.

What visitors see: the gateway's own sign-in page, in their browser's language. They sign in with the user name and
password of their account (and the code of their authenticator app, if they set up two-factor sign-in), choose how long
to stay signed in (minutes without activity and/or at most a number of hours, starting from the route's settings), and
go on to the page they asked for. When that time is over, they sign in again.

![The sign-in page](images/public-sign-in.png)

- Removing someone from a team, deleting a user or taking a name off the route ends their access at their next click.
- A new password ends their open sessions too.
- A restart of the gateway (an update, a reboot) does not end them: visitors go on without signing in again, within the
  limits they chose. Untick **Keep sign-ins across restarts** on the Open routes page to end every access at a
  restart instead (nothing is then kept on disk).
- Users who have not finished their invitation (own password and two-factor sign-in) cannot sign in yet.
- Turned-away requests show in the request log as **needs sign-in**; the sign-ins are in the login history and the
  audit log.

**Open routes: who is signed in, and closing it.** A route someone signed in on stays open for them until the idle
time or the maximum open time is over, they sign out, or it is closed:

- **Users** sign in to the admin UI with the same account. Someone who is not a WAF Administrator sees only **Your
  open routes**: the routes they opened, when they signed in, their last activity and when the access ends, with a
  **Close** button for each. Administrators find the same page under **Your account**.
- **Administrators** see everybody's under **Open routes** in the menu, can narrow it to one route, close one
  access, or **close all** of a route. A route's page shows the same under **Open now**.
- Closing takes effect at the next request, in every browser: it needs a new sign-in. Every close is in the audit log.

**Sign in with the company account (identity provider).** Instead of the gateway's own users, visitors of a route can
sign in with their company account. Example with **Microsoft Entra ID**:

1. In the Entra admin center, **App registrations → New registration**: a name (`WAF Gateway`), *Accounts in this
   organizational directory only*, and as **Redirect URI** the platform *Web* with
   `https://intranet.contoso.com/.waf/access/callback` (one for every host name of the route). Note the **Application
   (client) ID** and the **Directory (tenant) ID**.
2. **Certificates & secrets → New client secret**: copy the *Value* (it is shown once).
3. To admit only a group: **Token configuration → Add groups claim** (security groups), and note the group's **Object
   ID**. Or define **App roles** and assign them to users or groups (Enterprise applications → Users and groups).
4. On **Identity providers**, add (or edit) the provider: the issuer `https://login.microsoftonline.com/<tenant ID>/v2.0`,
   and under *Sign-in of websites* the client ID and the client secret. **Test** shows the sign-in page it found.
5. In the route editor, **Sign-in**: tick *Require a sign-in*, choose **Who signs in** → *Users of identity provider
   entra*, and enter the group object IDs, app roles or e-mail domains that may enter (all empty: every user of the
   tenant). Set the idle time and/or the maximum open time: that is how long the access lasts.

Visitors are sent to the Microsoft sign-in page and back; someone outside the group sees "No access" with a link to
sign in with another account. Their sessions are under **Open routes** by name, sign-ins and refusals in the login
history and the audit log. *Signing out also signs out at the provider* ends their Microsoft session too. The client
secret is stored encrypted on the gateway (and its standby), never in the configuration or an export: after restoring
a backup on another machine, enter it again. Enter its **expiry date** too (Entra ID shows it under *Certificates &
secrets*): the dashboard then warns from 30 days before, and the administrators with an e-mail address get an e-mail
30, 14, 7 and 1 day before and on the day (when e-mail is set up). Renew the secret before then, enter the new one with
its new date, and delete the old one at the provider. A user in more than 200 groups gets no groups claim from Entra ID; use app
roles for those.

### Check it

**Test a request** describes a request (method, host, path, client address, headers) and shows what the gateway would
do with it and why: which route, which rule, allowed or blocked. Nothing is sent. Then open the site in a browser and
look at the [request log](#6-watch-the-traffic).

## 5. Protect it

The quickest start is **Templates and presets**:

| Preset | What it does |
|---|---|
| **Block common attacks** | Switches on every attack detector (SQL injection, cross-site scripting, path traversal, command injection, attack tools), sets the newer checks (Log4Shell/JNDI, template injection, NoSQL injection, header injection, XML external entities, unsafe deserialization, server-side request forgery, remote file inclusion) to blocking, and blocks probes for hidden files and unusual methods. |
| **Lock a path to your IP addresses** | Only your addresses may open a path such as `/admin`; everyone else gets `403`. |
| **Allow only some countries** | Only visitors from the countries you choose (for example BE, NL) may open a path or the whole site; needs [client locations](#10-client-locations). |
| **Block anonymous proxies** | Refuses addresses known as proxies, VPNs or anonymizers; needs client locations. |
| **Challenge visitors from other countries** | Visitors from other countries must pass a short [browser check](#browser-check) before a path such as `/login`; verified search engines are left out; needs client locations. |
| **Protect a login page** | Limits login attempts (POST to the login path) per client address. |
| **Limit requests per client** | A fair number of requests per minute per client address, against aggressive bots. |
| **Challenge instead of refusing over the rate limit** | The same limit, but a browser over it gets the [browser check](#browser-check) instead of `429` at once. |
| **Inspect request bodies** | Switches on body inspection: forms, JSON, multipart forms and uploads are checked for attacks too. |
| **Refuse bodies that cannot be inspected** | For APIs that only take small JSON: a body larger than the inspection limit gets `413` instead of being partly inspected; on the routes you tick, or everywhere. |

A preset first shows a preview of exactly what it will change; applying it twice changes nothing. Templates open the
route, rule or rate-limit editor pre-filled for common cases.

![Templates and presets](images/admin-library.png)

**Rules** decide per request, in order of priority (lowest number first):

- An **Allow** rule lets the request through and skips everything after it, including rate limits and attack
  detection. Use it sparingly, for trusted sources.
- A **Block** rule answers `403`.
- A **Log only** rule just records the match.
- A **Challenge** rule sends a browser to the [browser check](#browser-check) first; once it has passed, the next rules
  are checked. Clients that are not a browser get `403` or `429`.

Conditions look at the client address (with ranges such as `203.0.113.0/24`), method, host, path, query string, user
agent or any header, and, with [client locations](#10-client-locations), at the client's **country**, **region**,
**network (ASN)** or whether it **is a proxy**. All conditions of a rule must match. **IP block lists and allow lists** are rules too: paste
addresses and ranges, one per line.

**Rate limits** allow a number of requests per time window, counted per client address, per client and route, or for a
whole route. Clients over the limit get `429` until they slow down, or, with **When over the limit: Challenge**, the
[browser check](#browser-check) first. The counts are kept when you change the configuration or the gateway restarts,
so a client at its limit stays limited for the rest of its window; only a limit you changed (its number, window, what
is counted, routes or conditions) starts again from zero.

**Attack score and sensitivity.** Attack detection adds up a score for everything it finds in a request: 5 for a
critical finding, 4 for an error, 3 for a warning, 2 for a notice. The request is blocked when the score reaches the
threshold, 5 by default, so one critical finding blocks, as before. The **sensitivity level** (1 to 4) chooses how
broad the signatures are: level 1 (default) is precise; level 2 catches about five percent more attacks with hardly
more false alarms; levels 3 and 4 also flag ordinary text and HTML and need exclusions. Both are set globally
(`Settings.AttackDetection.Threshold` and `SensitivityLevel`) and per route, in the **Inspection** section of the route
editor. To tune: switch on detection-only mode (or try it on one route), raise the level, and use the request log's
**Attack score at least** filter to see what normal traffic triggers; every entry lists all findings with their score.
Add exclusions for those, then switch blocking on. **Test a request** shows every finding, its score, the total, the
threshold and the decision. A request whose findings stay below the threshold is forwarded and logged as "Below the
threshold".

**Attack detection** can be switched off per category. The checks added in steps 64 and 65 (Log4Shell/JNDI, template injection, NoSQL injection, header injection, XML external entities, unsafe deserialization, server-side request forgery and remote file inclusion) can also be set to **log only**. On an installation from before the update that added them they start in log only: they show up in the request log as "would block", the dashboard says "New attack checks are in test mode", and the **Block common attacks** preset switches them to blocking once the log shows no unwanted matches. It also checks request bodies (forms, JSON, multipart forms and
uploads, up to 64 KB): on by default for new installations. An installation from before step 63 keeps its setting; while
bodies are not inspected there, the dashboard says so and links to the **Inspect request bodies** preset. Each route has
its own **Inspection** section in the route editor: body inspection as the global setting, on or off (off for a route
that only takes uploads or streams), its own largest size, and what happens to a larger body: inspect the first part
and forward it (the default), **refuse it** with `413` (for an API that only takes small JSON), or inspect the first
part, forward and **log** it. Refusals show in the request log as blocked (413) and on the Performance page as "Refused:
body too large to inspect"; logged ones as "body partly inspected".

**API contract.** For a route in front of an API, upload the API's **OpenAPI** description (route editor → *API
contract* → **Add an API contract**): a JSON or YAML file of at most 5 MB, with everything it refers to in the one
file, or pasted text. The admin UI does not fetch other sites, so download the file from the API's documentation page
first (most frameworks publish it, for example at `/swagger/v1/swagger.json` or `/openapi.json`). The page then shows
the operations it found, the base path, and what it does not (fully) check. Then:

- The contract starts in **Log only**: every request is forwarded, and the request log shows "Would be refused by the
  API contract" with the operation and the reason. Watch it for a few days of normal use: every such entry from a real
  client means the description is incomplete or wrong (an endpoint, a field, a type it does not list).
- Fix the description in the API (or its OpenAPI annotations), upload it again, and switch to **Enforce** when the log
  stays quiet. A refused request gets `400` (`415` for a content type the API does not accept, `404` or `403` for an
  endpoint that is not in the contract) and shows "Refused by the API contract".
- **Base path**: where the description's paths are on this route; by default the path of its first server (`/v1` for
  `https://api.example.com/v1`). **Paths outside the contract**: `/health`, `/.well-known` and the like, let through
  unchecked. **Unknown query parameters**: allowed (the default; many clients add their own), logged, or refused.
- A description with `additionalProperties: false` on its objects is the strongest: then a field that is not in the
  description (`isAdmin`, `role`) is refused. The page warns about objects that allow extra fields.
- Bodies larger than the route's inspection limit, and compressed bodies, are only checked for their content type.
- **Violations** on the contract page lists what broke the contract in the last 24 hours, 7 or 30 days, grouped by
  operation and reason, with the number of requests and a link to them in the request log (view **API contract**).
  An "unknown endpoint" row with a real client's path usually means the description lacks that endpoint.
- **Responses** are checked as well, but never refused: "Response breaks the API contract" in the request log means
  the API answered with a status or content type the description does not list, or a field its response schema does
  not describe, such as a password hash or an internal id. Check whether the API leaks it, or whether the description
  is incomplete. Compressed responses (gzip) and the part beyond the inspection limit are not checked.

**Access tokens.** For a route in front of an API that your company's identity provider protects, the gateway can
check the access token of every request before the API sees it. Example with **Microsoft Entra ID**:

1. In the Entra admin center, the API's **app registration** → *Expose an API*: note the **Application ID URI**
   (`api://shop`) and the scopes (`orders.read`), and on *Overview* the **Directory (tenant) ID**. Clients request a
   token for that API as usual; set *Manifest* → `accessTokenAcceptedVersion` (or `requestedAccessTokenVersion`) to `2`
   so the tokens have the v2.0 issuer.
2. On **Identity providers**, add a provider: a name (`entra`) and the issuer
   `https://login.microsoftonline.com/<tenant ID>/v2.0`. Click **Test**: it shows the signing keys it found, or what is
   wrong in plain words (most often: the issuer is not exactly what the provider names; Auth0's ends with a `/`).
   **Save** reads the keys at once; the list shows how many and when they were last read.
3. Route editor → *Token* → **Require an access token**: the provider, the audience `api://shop` (Entra v1 tokens
   carry it as is, v2 tokens may carry the client ID: enter both when unsure), the scopes every request needs, and as
   a required claim `tid = <tenant ID>`, so tokens of other organizations never pass. Paths such as `/health` can be
   left open.
4. It starts in **Log only**: the request log (view **Token**) shows what would be refused and why (`no token`,
   `expired`, `wrong audience`, `missing scope`, with the user's subject). Paste a real token in **Test a token** on
   the same page to see what it holds and whether it passes. Switch to **Enforce** when the log is quiet.

- Clients get `401` without a valid token and `403` without a required scope; they get no details.
- **Claims for the backend**: lines such as `X-User-Id = oid` and `X-User-Email = preferred_username`. The gateway
  removes these headers from what clients send and sets them from the checked token, so an application without its own
  login can trust them. Tick **Remove the token** when the backend should not see it.
- A rate limit can count **per signed-in user** (the token's subject) instead of per address (Rate limits → *Counted*).
- A new signing key of the provider is picked up by itself: the first token with it is refused once while the keys are
  read again (at most once a minute), the next one passes. **Read keys now** on the Identity providers page does it by hand.
- The token is identity, not filtering: an Allow rule does not skip it.

**GraphQL.** For a route in front of a GraphQL API: route editor → *GraphQL* → **Protect a GraphQL endpoint**.

1. Check the **endpoint paths** (`/graphql` by default; one per line).
2. Leave the limits at their defaults to begin with: depth 10, 30 aliases, 500 fields, 5 operations per request,
   100 fragments, 5 directives per field and 10,000 tokens. **Introspection** (the whole schema) is blocked; allow it
   for the developers' networks only (`10.0.0.0/8`) if they use a tool such as GraphiQL through the gateway.
3. It starts in **Log only**: the request log (view **GraphQL limits**) shows "Would be refused by GraphQL limits" with
   the reason, e.g. `depth 14 > 10` or `120 aliases > 30`. A real client of the API that shows up there needs a higher
   limit; an unknown address with a deep query is usually someone probing. Switch to **Enforce** when the log is quiet.

- Clients get `400` with a GraphQL error message, without the reason.
- Attack detection inspects each argument and variable on its own (`login.password`, `$id`), so the GraphQL syntax
  causes no false positives, and a field exclusion can name an argument the same way.
- Against password guessing through aliases or batches: add a rate limit on the route, tick **Count GraphQL
  operations instead of requests** and enter **Only this GraphQL operation** `login`, e.g. 10 per minute per address.
  100 `login` mutations in one request then count 100.

On the same page (step 81.2):

- **Schema**: export the API's schema as SDL (most servers can print it: Apollo Server, Hot Chocolate and
  graphql-dotnet all have a way to write `schema.graphql`), then **Check and save the schema**. Queries for a type,
  field or argument it does not have are then refused, and the request log names it (`unknown field 'User.pasword'`).
  Upload it again after every release of the API that adds fields, or new fields are refused (in Log only: logged).
- **Choosing a cost limit**: in Log only, set the highest cost per operation low, e.g. 100. After a few days of
  normal use, the request log (view **GraphQL limits**) shows `cost 2,340 > 100` for every query over it: take the
  highest cost of a real client, add a margin (double it), and switch to Enforce. Give expensive fields (a search, a
  report) a higher cost under **Field costs**, e.g. `Query.search = 10`.
- **Persisted queries**: for an API that only your own apps call. Paste each query of the app under **Add a query**
  (or the hashes of its Apollo persisted query manifest under **SHA-256 hashes**) and tick **Only allow the queries on
  the list**. In Log only first: a query that is missing shows "not a persisted query" with its hash, which you can
  copy onto the list.
- **Error messages**: tick **Remove field suggestions** so "Did you mean 'password'?" does not hand out field names.

**API inventory.** Which endpoints does the API behind a route really have? Open **API inventory**, choose the route
and tick **Learn the endpoints of this route from its traffic** (and **Also learn the JSON shapes** to see which
endpoints take or return personal data). After a few days of normal use:

- Look at **Not in the contract** (shadow APIs: endpoints the contract does not describe) and **Zombie** (old versions
  and deprecated endpoints still called). Block what should not be reachable with **Block this endpoint** on the
  endpoint's page: the rule editor opens with the method and the path pattern filled in.
- **Without credentials** lists endpoints that answered calls without an `Authorization` header or a session cookie:
  fine for a public endpoint, a finding for an admin endpoint.
- **Sensitive data** lists endpoints whose requests or responses have properties that look like e-mail addresses,
  card numbers, IBANs, passwords or tokens.
- No contract yet? **Use it as the route's API contract** turns the inventory into an OpenAPI document and sets it as
  the route's contract in Log only. Review it on the API contract page (download it, add what the traffic did not
  show, mark required fields), upload it again, and switch to Enforce when the log is quiet.
- Once the inventory is complete, tick **The API of this route is stable**: a new endpoint, or a call without
  credentials that an endpoint answered although it normally gets them, then shows on the dashboard and goes to the
  webhooks that receive "New API endpoints". **Mark as reviewed** on the endpoint's page clears the notice.

Only names and types are kept, never values; see [API discovery](../README.md#api-discovery) for what is stored.

**Try before you enforce.** Mark a new rule or rate limit **Detection only**, or switch the whole firewall to detection
only, and watch the request log for "would be blocked" entries for a while. Then switch enforcement on.

## 6. Watch the traffic

### Performance

The **Performance** page shows how much traffic the gateway handles, and how much of it is good, bad or failed:

- **Live** (the default): requests per second for the last five minutes, updated every second, with the current
  figures (requests per second, the busiest second, % bad, % failed). Every pie chart on the page (where the traffic
  comes from, bad traffic by kind, sources, destinations) also shows the last five minutes and is updated every
  second. Choose a route to watch only that route.
- **History**: the last hour, 24 hours, 7 days, 30 days, 3 months, year or 3 years, or a custom period. The chart says
  which resolution it shows ("average per minute"): the longer the period, the coarser, as the traffic history keeps
  older data (per second for 3 days, up to per month for 3 years). **Drag across the chart** to zoom in on a range;
  it then loads the finest data still kept for it. **Compare with the previous period** adds the period before as a
  dashed line, for example this week against last week.
- **Bad traffic by kind** (per rule, attack category, rate limit, fail-closed, no route), **sources of bad
  traffic** (by address, by network, or with a country file by country) and the **requested destinations** (host and path, for example a scanner probing
  `www.example.com/wp-login.php`), with their share. **Only this** narrows the page to one kind, source or
  destination. Each is shown as a pie chart (the 7 largest parts and "other", each named with its count and
  share); **Chart / Table** switches all three to the table and back, and the page remembers your choice in this
  browser. You can also
  pick several kinds, type client IPs, or choose a route. The filters are in the address, so a view can be
  bookmarked or shared.
- **Every number links to the request log**, showing the same requests (same period, route and kind), as long as
  the request log still has them (see Log retention).
- **Act on a source**: next to an address or a network, **Block** opens your IP block list (or a new one) with it
  added, and **Rate limit** opens a new rate limit for it. Nothing changes until you save, and saving creates a
  configuration version you can roll back, like every change. Addresses are kept as long as the request log keeps
  its entries; networks and countries longer.
- **Notices of unusual traffic**: when total, bad or failed traffic is far above the usual level for that hour of
  the week (learned from the last four weeks; after the first day), a notice shows on the dashboard and here, with
  what most of it is and where it comes from, and links to the filtered view and the request log. Past notices are
  listed under the charts; the chart shows the usual level as a dashed line. **Notice settings** sets how many times
  the usual level counts (default 5), the minimum volume (default 60 requests a minute), or switches notices off.
- **Where the traffic comes from**: three pie charts of all requests by the country of their client: **all
  traffic**, **good traffic** and **blocked traffic**. "Unknown" are clients whose location was not known yet,
  "Local network" those from local addresses. Requests logged before their client's location was known get their
  country afterwards, a few minutes after the lookup, in the history and in the request log. The count links to the
  request log of that country. **Requests by country (CSV)** downloads the numbers. Needs
  [client locations](#10-client-locations) or a country file; without them the section says so.

  ![Where the traffic comes from](images/admin-performance-origins.png)
- **Response times**: the median, the 95th and the 99th percentile over the period and over time, and what the
  gateway itself adds (WAF, routing, logging) apart from the backend's time. Kept per minute and coarser, accurate to
  about 12 %. Choose a route to see only its response times.
- **Backends**: per route and backend, the requests and the backend's answers (2xx to 5xx), and the 502, 503 and 504
  the gateway answered because the backend did not (a row with errors is marked). **Failovers in this period** lists
  when a route ran on its failover, and the charts shade those periods: a backend that went down shows as rising
  failed requests with a shaded band on its route.
- **Download as CSV** saves the shown series. **Show as table** lists the numbers of the chart (also for screen
  readers).

Times are shown in your browser's time zone, which the chart names. The bad part of the chart is hatched and the
failed part dotted, so they can be told apart without colour. The page works on a phone; without JavaScript it shows
the tables instead of the chart.

![Performance, live](images/admin-performance-live.png)

![Performance, the last hour](images/admin-performance-history.png)

#### Dashboards

The tabs at the top of the Performance page switch between **Traffic** (everything above) and four dashboards. They
show the same as the [Grafana dashboards](monitoring.md#the-dashboards), straight from the gateway, so you don't
need Prometheus or Grafana for them:

| Dashboard | What it shows |
|---|---|
| **Overview** | The WAF engine (running or fail-closed), requests per second and the share refused and of server errors over the last 5 minutes, the configuration version, certificate days left; requests per second by outcome, refused requests by kind, attack blocks by category, the top routes, days left per route certificate, and days left of the e-mail app's certificate and client secret and of the identity providers' client secrets |
| **Attacks** | Attack blocks per category; blocks per rule, limit and list; blocked next to *would block* (detection only); would block per reason; bodies too large; refused requests per country; bans and refused connections |
| **Backends** | Backend response times p50, p95 and p99 per route (the 8 busiest); forwarded per route; 502, 503 and 504 per route; clusters without a healthy backend and on failover; backend health over time; unhealthy destinations per cluster |
| **Gateway health** | Version, uptime, memory against the limit, the WAF engine, the pair, open connections; CPU, memory, garbage collections, GC pause time and the thread pool; connections, the request log and traffic count queues with drops, rate limiter clients, bans, route sessions, event export and alerts, failed configuration changes and Let's Encrypt failures |

Choose a period (the last hour up to 3 years, or a custom one); Overview and Backends can also show one route. A point
is a minute for a period up to a day, and coarser for longer ones. **The dashboards update every 15 seconds** while
the page is open; a custom period is fixed and is not updated. Hover over a chart for the values at that moment.

The gateway samples its own metrics (CPU, memory, queues, backend health) every 15 seconds and keeps them per minute
in the traffic history (`metrics.db`, written once a minute), with the same retention as the traffic counts. The
figures at the top show the newest sample. Top signatures, which Grafana can show, need labels that are only in
Prometheus.

![Gateway health dashboard](images/admin-dashboard-health.png)

### Request log

The **Request log** shows every request, newest first. You can:

- filter by time, by what happened (blocked, would be blocked, forwarded, no route, server errors), by client, host,
  route, rule, country or status; the country code next to a client (with client locations) filters on it;
- search, and bookmark a view: the filters are in the address;
- tick **Live** to see new requests as they arrive.

Query strings, headers, cookies and bodies are not stored.

![Request log](images/admin-logs.png)

Open an entry to see the details, and turn what you see into configuration with one click. Each action opens the
normal editor, pre-filled; nothing changes until you save.

- **Block** *address*: adds the client to your IP block list, or starts one.
- **Allow this here**: a legitimate request was blocked by attack detection. Skips only the check that flagged it,
  only in that field, on that path and route (see *Handling a false positive* below). Every finding in the entry's
  list has its own **Allow this here** link.
- **Allow this (false positive)**: a legitimate request was blocked by a rule (an Allow rule that runs before it), or
  by attack detection logged before field-level exclusions existed (the whole kind of attack on that path).
- **Create a route for** *host*: a host with no route yet.
- **Create a rule for this path.**
- **Block this country**: a new rule that blocks every request from the client's country (with client locations).

The entry also shows where the client is: country, region, city, network and whether it is a known proxy.

#### Flood protection and banned addresses

The gateway protects itself against floods, on the public ports only: the admin UI on this machine is never limited.

- **Connection limits** (Banned addresses → Flood protection settings): at most 100 open and 50 new connections a second
  per client address (an IPv6 address counts with its /64 network), 2,000 for a trusted proxy (all its visitors share
  it), 10,000 connections and 1,000 WebSockets in total. A connection over a limit is closed at once; the page counts
  them, and the service log gets one line a minute while it happens. These apply at once.
- **Slow and greedy clients**: the time for the request headers (30 seconds; a slowloris client is disconnected), how
  long an idle connection stays open, the slowest request body and the HTTP/2 requests at once per connection. These
  take effect at the next start of the gateway; the page says so when they differ from the running values. A client
  that keeps opening and cancelling HTTP/2 requests (rapid reset) is disconnected by the web server itself.
- **Ban addresses that keep attacking** (on for a new installation; an installation from before is not changed, switch
  it on here): 20 blocked requests within 5 minutes ban the address for 30 minutes, every next ban twice as long, up to
  24 hours. Blocked means refused by a rule, attack detection, a rate limit or a failed browser check. A banned address
  gets `403` without inspection, and its new connections are closed.
- **Never banned automatically:** this machine's own address, trusted proxies, the networks of your Allow rules (for
  example the office), and an address an administrator signed in from (for a day). "Ban now" refuses them too.
- The **Banned addresses** page (menu, after Blocklists) lists every ban: the address, since when, the time left, the
  reason and how many times it was banned. **Unban** lifts a ban; **Ban now** bans an address for the minutes you
  choose. Both are in the audit log. The request that started a ban says so in the request log; requests refused
  while banned show as *Refused: banned* there and on the Performance page.
- From the command line: `wafctl bans list` and `wafctl bans remove <address>` (a running gateway lifts it within
  seconds).
- Bans are kept in `bans.db` in the data folder, so a restart keeps them. The file is not in backups.

#### Browser check

A **Challenge** rule or rate limit tells browsers from bots without blocking real visitors. A browser asking for a page
is sent to `/.waf/challenge` on the same site; its browser solves a small puzzle (a proof-of-work) without any action
from the visitor, usually in about a second, and is sent back to the page it wanted. It then has a **pass** for an hour
and is not asked again on the same network and browser.

- **Settings** (Rules → Browser check settings): the **difficulty** (8 to 24 bits; each step doubles the work; 18 is
  about a second on a phone) and how long a **pass** is valid (5 to 1440 minutes, default 60).
- **Clients that are not a browser** (they do not ask for `text/html`: API clients, scripts, `fetch` calls) cannot run
  the check. They get `403`, or `429` if the rule says so, with a short JSON body
  (`{"error":"browser check required", …}`), and never reach the backend. Do not challenge an API path that real
  programs call; exclude it with a condition or limit the rule to the website's routes.
- **A form that was posted** is not sent again after the check: the visitor goes back to the page that showed the
  form and sends it again.
- **Rate limits** with *When over the limit: Challenge* send a browser without a pass to the check; a visitor who
  already passed and is still over the limit gets `429`, so a bot that solves one check cannot flood.
- **Search engines.** The condition **is a known search engine (verified)** is true for Googlebot, Bingbot, Applebot,
  DuckDuckBot, YandexBot, Baiduspider and a few others, but only after the gateway checked that the address's reverse
  DNS name is under the search engine's own domain and resolves back to the same address (a User-Agent alone proves
  nothing). The check runs in the background after the first request; until it is done, the crawler counts as not
  verified. Add *is a known search engine (verified) is false* to a Challenge rule to leave them out (the preset does).
- **Test a request** says *Challenged* for a request that would get the check, and can simulate a visitor with a pass or
  a verified search engine.
- The **request log** shows *Browser check asked*, *passed* and *failed* (filter **Browser check**); the Performance
  page counts a pass as good traffic and a failed check as bad.
- **Privacy:** the page loads nothing from another site and uses no CAPTCHA service. The pass cookie holds only an
  encrypted expiry time, the client's network (/24 or /64), a hash of its User-Agent and the host name; it is never sent
  to the backend. The search engine check asks your DNS resolver for the names of addresses that claim to be a crawler.

#### Blocklists (IP reputation lists)

The **Blocklists** page (menu, after Signatures) subscribes to lists of networks known for attacks, spam or botnets;
rules and rate limits then use them with the condition **the client IP is on the IP list**. The preset **Block known
bad networks** subscribes to Spamhaus DROP (IPv4 and IPv6) and FireHOL level 1 and adds a rule that blocks them.

| List | Address | Contents | Terms (check them for your use) |
|---|---|---|---|
| Spamhaus DROP (IPv4) | `https://www.spamhaus.org/drop/drop.txt` | Hijacked and criminal networks; since 2024 it also holds the former EDROP list | Free to use under the Spamhaus DROP terms; do not redistribute the data |
| Spamhaus DROP (IPv6) | `https://www.spamhaus.org/drop/dropv6.txt` | The same for IPv6 | As above |
| FireHOL level 1 | `https://iplists.firehol.org/files/firehol_level1.netset` | A combination with very few false positives (Spamhaus DROP, DShield, Feodo, abuse lists, unroutable "bogon" ranges) | Free; each source keeps its own licence |
| Tor exit nodes | `https://check.torproject.org/torbulkexitlist` | Tor exit relays: anonymous, not necessarily malicious traffic | Public data of the Tor Project |
| abuse.ch Feodo Tracker | `https://feodotracker.abuse.ch/downloads/ipblocklist.txt` | Botnet command-and-control servers | CC0 |

You can also subscribe to your own list: an https:// address of a plain-text file with one IP address or range (CIDR)
per line; `#` and `;` start a comment.

- Each list is downloaded when it is due (every 6 hours by default; at least every hour, at most weekly), with
  If-None-Match / If-Modified-Since, so an unchanged list is not downloaded again. At most 10 MB and 500,000 entries.
- A download that fails, or that has no addresses at all (an error page), **keeps the last good list**. The page shows
  the last error; the dashboard warns when a list is older than three refresh intervals.
- The downloaded lists are kept in `lists.db` in the data folder, so the gateway starts with them without internet
  access. The file is a cache: it is not in backups (the lists are downloaded again).
- **Local and private addresses** (10.0.0.0/8, 192.168.0.0/16, loopback, …) are never on a list, even when it contains
  them, as FireHOL level 1 does; tick "Also match local and private addresses" only for a list of your own network.
- **Refresh now** downloads a list at once (audited as `blocklist.refreshed`); subscribing and unsubscribing are
  configuration versions like every other change. A list that a rule or rate limit uses cannot be removed until they
  no longer use it.
- In the request log a block shows the rule and "Client address on IP list '…'"; the Performance page counts these as
  **Blocked: on an IP list**, per list.
- **Privacy:** only the list files above (and your own addresses) are downloaded, with a generic User-Agent; nothing
  about your visitors or the gateway is sent.

#### Signatures

The **Signatures** page (menu, after Rules) lists every signature attack detection uses.

- **Switch off one signature** that flags your normal traffic everywhere, instead of a whole kind of attack. (For a
  false positive in one field or on one path, an exclusion is narrower, see below.)
- **Add a custom signature** for a new attack before a release or a signature pack has it: an id starting with
  `custom-`, a regular expression in lower case (it is matched after decoding: URL and HTML encoding undone, lower
  case), where it applies (parts of the request, header names), its score and level. Patterns that the safe regex
  engine cannot run in linear time (backreferences, lookarounds) are refused with an explanation. **Try the pattern**
  on a sample value before saving; after saving it is used within seconds, and **Test a request** shows it.
- **Try a value**: shows every signature that matches a value.
- **Signature packs**: FA-Soft publishes signed packs with new signatures. Choose **Check daily and tell me** or
  **Check daily and install** (off by default; only the pack file is downloaded, nothing is sent). New signatures of a
  pack only log ("would block") for the **test period** (7 days by default), unless the pack marks them as urgent; the
  dashboard shows how many are in test mode, so you can check the request log first. Without internet access, **import
  a pack file**. **Return to the previous pack** undoes an installation. Every installation, refusal and rollback is in
  the audit log (`signatures.updated`, `signatures.refused`).
- Without the admin UI: `wafctl signatures status` and `wafctl signatures rollback` (a running gateway applies the
  rollback within seconds).

#### Handling a false positive

A content editor that saves HTML, or a search field that takes SQL-like text, can be flagged as an attack. Allow it as
narrowly as possible, so the rest of the page stays protected:

1. In the **request log**, open the blocked request (filter **Blocked**, or search for the path).
2. Under **Attack findings**, find the finding for the field that holds the normal text, for example
   `CrossSiteScripting · xss-script-tag · Body 'content'`.
3. Choose **Allow this here** on that row (or the button of the same name for the finding that decided). The form is
   filled in with the path, the route, where in the request (**Body**), the field name (`content`) and the signature
   (`xss-script-tag`).
4. Check it: widen the field name only when needed, with `*` (`items[*].html` for every item of a JSON list,
   `X-Custom-*` for a group of headers). Leave **Kinds of attack** unticked: the signature is narrower. Add a reason.
5. Save. The exclusion is a new configuration version, audited and reversible like every change.
6. Check it in **Test a request**: send the same request; the result lists "Skipped by exclusion 1 …" for the field you
   allowed, while the same text in another field is still blocked.

The **Rules** page lists every exclusion with a one-line summary of what it skips, and removes it again.

![A request with its actions](images/admin-log-entry.png)

**Log retention** keeps the log bounded: by default 30 days and 1024 MB, whichever comes first. The same page shows the
**traffic history** (`metrics.db`): its size, and how long the counts are kept per second, minute, hour, day, week
and month (up to three years; host settings). On a Raspberry Pi
with an SD card, a smaller log size (for example 200 MB) is sensible.

## 7. Changes, history and backups

Every change is checked before it takes effect and is stored as a new **configuration version**. An invalid change is
refused with the reason, and the running configuration stays as it was. Changes apply immediately, without a
restart.

- **Configuration history:** every version, who made it and what it changed. Open a version to compare it with the
  running one, and **Restore** it to undo later changes. A restore is itself a new version, so nothing is lost.

  ![Configuration history](images/admin-history.png)

- **Audit log:** who did what and when. It covers configuration changes, sign-ins, password and two-factor changes,
  remote access, certificate uploads, downloads of configurations and backups, and restores.
- **Backup and import:**
  - **Download configuration (JSON)**: the running configuration, to keep or edit.
  - **Import**: a JSON file, with a preview of every change before it is applied.
  - **Download backup (.zip)**: every version. With **Include secrets** it also contains certificates with their
    private keys and the values of API-key conditions; keep such a file safe.
  - **Restore backup**: replaces the configuration history after checking everything. The previous database is kept
    in the data folder.

  Accounts, remote access settings and the AI key are not part of backups: they belong to the machine.

**Make a backup** before larger changes and before upgrades, and store it off the machine.

## 8. Remote access

To manage the gateway from elsewhere without an SSH tunnel, register an admin address on **Remote access**, for
example `https://admin.example.com`. Requirements:

- two-factor sign-in is on for your account;
- the host name has a working certificate (Let's Encrypt or your own);
- no route uses that host name.

![Remote access](images/admin-remote-access.png)

Once registered, the admin UI answers on that address over HTTPS only, and only after a sign-in with two-factor
authentication. To anyone not signed in it looks like an unknown address. Optionally restrict it to your own addresses
with the **allowlist**.

An address with a port of its own (`https://admin.example.com:8443`) takes effect at the next restart of the service.
Open that port in the firewall yourself: `.\Install.ps1 -OpenAdminPort` on Windows, `sudo ufw allow 8443/tcp` on
Linux.

To switch it off, use the page, or on the gateway's machine run `wafctl admin unregister-url`.

### Two gateways: primary and standby

With two gateways you can keep your sites up when one machine fails or is updated (**High availability**, in the
menu after Remote access):

1. On the gateway that keeps its configuration (the primary), choose **Show a pairing code**.
2. On the other one, choose **Join as standby** and enter the first one's address (and port, when it is not 8901)
   and the code, within 10 minutes. Its configuration is replaced by the primary's.
3. From then on, make every change on the primary: the standby has it within seconds. Its pages show a banner and
   refuse changes.

Open port 8901 between the two machines only; the two accept no other client. Moving traffic to the standby when the
primary fails is done by the network: keepalived with a shared address on Linux (an example comes with the package),
a load balancer or DNS on Windows. [High availability](high-availability.md) explains the setup, failover, updates one
gateway at a time, and what to do when something is wrong. When the pair has been out of sync or out of contact for
more than 5 minutes, the dashboard shows a red alert. When the primary fails, promote the
standby (**Promote to primary**, or `wafctl ha promote` on its machine). When the old primary comes back, both act as
primary: the one with the older configuration refuses changes until you choose **Become the standby of …** on it.
Certificates, users, teams, two-factor sign-in, the e-mail, AI and location settings, the signature pack, the IP lists,
the bans and the sign-ins of protected routes are copied too, within the check interval (15 seconds; bans at once), so
after a failover visitors stay signed in and banned addresses stay banned. The request log, the traffic counts and the
rate-limit counters stay on each gateway. The standby's own users are replaced by the primary's: sign in there with your account
of the primary.

## 9. The AI assistant

Optional; off until you add an Anthropic API key under **AI assistant → Settings and what is sent**. The page shows
exactly what would be sent. Only your request and a summary of routes, rules and settings go to Anthropic: never
secrets, certificates, the request log or accounts. Usage is billed to your Anthropic account.

1. Describe one change in your own words, for example *"Only the office network 203.0.113.0/24 may open /admin."*
2. The answer is checked like an imported file. A proposal that fails the checks can never be applied.
3. Review the differences in plain language, then **Apply these changes**. The change becomes a normal configuration
   version, and **Undo** rolls it back.

![Reviewing an AI proposal](images/admin-ai-proposal.png)

## 10. Client locations

**Client locations** (in the menu) lets the gateway find out where requests come from: the country, region, city and
network of each client address, and whether it is a known proxy, VPN or anonymizer. The gateway asks
[ip2location.io](https://www.ip2location.io) once per new address, in the background (visitors never wait for it),
stores the answer on the machine and asks again only after a month.

It is **off until you switch it on**, because then the IP address of every new client is sent to ip2location.io, a
third party: check that your privacy statement covers this. Addresses of your own network (192.168.x.x, 10.x.x.x,
fe80::… and the like) are never sent; they show as "Local network".

- **Look up the location of new client addresses**: on or off.
- **Lookups per day**: without an API key ip2location.io allows 1,000 a day; its free plan with a key 50,000 a
  month (about 1,600 a day). When the number is used, lookups pause until midnight (UTC); requests are never held up.
- **API key** (optional): stored encrypted on the machine, never shown again, never exported or put in a backup.
  Saving a new key switches the lookups on.
- **Status**: how many lookups are used today, how many addresses are known and waiting, how many older addresses
  wait, how many requests got their country afterwards, and the last problem.

**Requests from before the lookup.** The first requests of a new address are logged before its location is known.
A few minutes after the lookup, they get the country too: in the request log and in the traffic history (the
Performance page moves them from "Unknown" to the country). Addresses in the request log that were never looked up,
for example from before you switched this on, are looked up as well, but only when there is time: only while no new
address waits, at most one a second, and only up to 80 % of the lookups per day, so the rest stays free for new
visitors. The request log is searched for them every 15 minutes.

![Client locations](images/admin-client-locations.png)

What it is used for:

- the **request log** (the country next to each client, the full location on a request, **Block this country**);
- the **Performance** page (where the traffic comes from);
- **rules** on the country, region, network or proxy, and the presets **Allow only some countries** and **Block
  anonymous proxies**.

A new address is looked up in the background, so its first requests arrive before its location is known. A rule on
the location then does not match, so nothing is blocked by mistake. Tick **Location: also match while it is not known
yet** (in the preset: **Also refuse unknown locations**) for a strict rule that also refuses those first requests.
Location data is only as good as its source: a VPN or proxy places a visitor elsewhere.

![A rule on the country](images/admin-rule-edit-country.png)

**Test a request** can simulate a client's location (country, region, network, proxy) to try such rules.

## 11. Users and teams

More than one person can manage the gateway. **Users** lists everyone who can sign in; **Teams** groups them. The
first account (made at the first sign-in) is the first **WAF Administrator**.

- **WAF Administrator** is the role that may use the whole admin UI. A user has it directly, or through a team that
  has it. Other users can sign in, but see only their own open routes and their own account page.
- **E-mail** first: on the **E-mail** page enter your mail server (for example `smtp.example.com`, port 587 with
  STARTTLS), the account and an app password, and the sender address, then **Send a test e-mail**. The password is
  stored encrypted and never shown again.

  ![E-mail settings](images/admin-email.png)

  **Microsoft 365:** SMTP with a password usually does not work there (it is switched off by default and does not
  work with two-factor sign-in). Choose **Microsoft 365 with an app (Microsoft Graph)** instead. The page lists the
  steps to register the app in Microsoft Entra ID:
  1. Make a new app registration. Under **API permissions**, add Microsoft Graph, application permission
     **Mail.Send**, and grant admin consent.
  2. Enter the directory (tenant) ID, the application (client) ID and the sender's mailbox, and save.
  3. Click **Make a certificate**, download the `.cer` file and upload it to the app under **Certificates & secrets**.
     The private key stays on the gateway. You can also upload a PFX file, or use a client secret instead. With a
     client secret, also enter its **Expires** date as Entra ID shows it: the **Overview** dashboard of the
     Performance page then counts down the days left, next to those of the certificate.
  4. **Send a test e-mail.** If Microsoft refuses, the page says why: for example a wrong ID, a missing permission or a
     certificate that is not uploaded.

  ![E-mail through Microsoft 365 with an app](images/admin-email-microsoft365.png)

- **Invite a user** (needs e-mail to be set up): enter a user name and an e-mail address, choose the language of the
  e-mail, and tick **WAF Administrator** if the user should have the role. The user gets an e-mail with a **one-time
  password** that nobody else sees, not even you.
  1. With the user name and the one-time password they sign in once.
  2. They must **choose their own password**, then **set up two-factor sign-in** with an authenticator app and save
     the recovery codes. Nothing else works until both are done.
  3. The one-time password works once and for 72 hours. **Send the invitation again** (or **Reset the password**, the
     same thing for a user who is already active) makes a new one and the old one stops working.

  Two-factor sign-in is required for every user made this way and cannot be turned off.

  ![Users](images/admin-users.png)
  ![Invite a user](images/admin-user-invite.png)
  ![A user](images/admin-user-edit.png)

- **Teams** have a name, a description, members and (optionally) the WAF Administrator role. Add and remove members on
  the team's page.

  ![Teams](images/admin-teams.png)
  ![A team](images/admin-team-edit.png)

- **There is always an administrator.** A change that would leave nobody who can administer the WAF is refused, with
  the reason: deleting the last administrator (the first user too), taking the role from them, removing the last
  member of the only team that has the role, taking the role from that team, or deleting it. Make another user, or a
  team with at least one member, a WAF Administrator first. A user who has not finished the invitation does not count.
  The Users and Teams pages show who the administrators are, the buttons that would be refused are disabled with the
  reason, and the first user is marked **First user**: it has no extra rights, it is simply the first administrator,
  and is removed like any other once another administrator remains. Two changes at the same moment cannot together
  break the rule.
- Access is checked on every request: when you remove someone's role or team membership, they lose access at their
  next click.
- Every change is in the **Audit log**, refused ones too. Locked out completely? On the gateway's machine,
  `wafctl admin add --user <name>` makes a new administrator and `wafctl admin list` shows the users.

## 12. When something goes wrong

`wafctl` works on the gateway's machine even when the service is down or you are locked out. Run it as Administrator
on Windows and with `sudo` on Linux. Every change it makes is a normal configuration version, recorded in the audit
log, and a running gateway applies it within seconds.

| Problem | What to do |
|---|---|
| **A rule blocks you or your visitors** | Fix or disable the rule in the admin UI (the admin UI itself is never subject to rules). Or restore the previous version under Configuration history. From the command line: `wafctl rules disable-all`, or `wafctl mode detection-only` to stop all blocking while you investigate (`wafctl mode enforce` switches it back). |
| **A change broke the site** | Configuration history → open the last good version → **Restore**. Or `wafctl config restore-last-good`, or `wafctl config restore-last-good --version 7`. |
| **Badge "Unavailable: public traffic is refused"** | Hover over the badge for the reason. Restore a working version, as above. Public traffic stays refused (`503`) until the firewall works again. That is deliberate: nothing passes unchecked. |
| **Forgot the password, or locked out** | `wafctl admin reset-password`. It sets a new password, unlocks the account and ends all sessions. A lockout also ends by itself after 15 minutes. |
| **Lost the phone with the authenticator app** | Sign in with a recovery code: after the password, choose **Use a recovery code** instead of entering a code. Or run `wafctl admin reset-2fa` on the machine. |
| **Remote access locks you out** | `wafctl admin unregister-url` turns it off; `wafctl admin allow-ip <address>` adds your address to the allowlist. |
| **The service does not start** | Look at the service log: the Windows Event Log, or `journalctl -u wafgateway -n 50`. The most common cause is another program on port 80 or 443; the installer names it. |
| **Let's Encrypt fails** | Check that the host name points to the gateway and that port 80 is reachable from the internet. The reason is on the Certificates page. Then **Request certificates now**. |
| **Visitors see "This site is temporarily unavailable"** | No backend of the route answered. The dashboard counts these errors per route; in the request log (**Server errors (5xx)**) each request shows the reason ("No backend available", "Backend error", "Backend timeout") and the backend that was tried; search for the request ID from the error page to find one. Check that the backend machine and its service run. |
| **A route is "On failover"** | None of its primary backends is healthy, so a failover backend answers. Check the primary machine and its service; the request log shows which backend served each request. Traffic returns by itself 30 seconds after the primary is healthy again. |
| **A legitimate request is blocked** | Open it in the request log and choose **Allow this here** (attack detection) or **Allow this (false positive)** (a rule); see *Handling a false positive*. |

`wafctl status` shows the data folder, the active configuration, the admin accounts and remote access. `wafctl config
history` lists the versions. The [README](../README.md#recovery-tool) has every command.

### Monitoring

The **Monitoring** page (menu, after High availability) connects the gateway to Prometheus, Grafana or an
OpenTelemetry service:

- A Prometheus on the gateway's own machine reads `http://127.0.0.1:8900/metrics`; the page shows the scrape
  configuration to copy.
- For a Prometheus on another machine, choose a **port**, then **Make a new token**: copy it at once, it is not shown
  again. Add the addresses of your Prometheus servers to keep everyone else out. The port uses plain HTTP: keep it on
  a private network.
- For an OpenTelemetry service, enter its **endpoint** (for example `https://otlp.example.com:4318`), the protocol and,
  when it needs one, a header such as `api-key=…`.
- **Grafana**: enter the address of your Grafana to get links to the dashboards here and on the Performance page.
  **Download dashboards and alert rules (zip)** gives the four Grafana dashboards, the Prometheus alert rules and a
  Docker Compose stack with Prometheus and Grafana, with this gateway's address (and the token, when you paste it)
  filled in. [Monitoring with Prometheus and Grafana](monitoring.md) explains the setup and every alert.

The numbers never contain visitors' addresses, paths or user names.

### Event export

The **Event export** page (menu, after Monitoring) sends the gateway's events to a syslog server or SIEM, so a security
team can collect them with those of other systems. Add up to five destinations:

| Field | What to enter |
|---|---|
| **Host name or address**, **Port** | The syslog server, e.g. `siem.example.com` and 6514 (TLS) or 514 (UDP, TCP). |
| **Transport** | **TLS** (encrypted; recommended), **TCP** or **UDP**. TCP and UDP are not encrypted and UDP does not confirm delivery: use them on a private network only. |
| **Framing** | TCP and TLS: **octet counting** (RFC 6587; rsyslog, syslog-ng, Graylog) or **one message per line** (Wazuh). |
| **Format** | **JSON** (one object per message) or **CEF** (ArcSight, QRadar, Microsoft Sentinel). |
| **Send** | **Security events** only; **blocked and detected** requests too; or **all requests** too (a busy gateway sends a lot). |
| **CA certificate** | TLS: the server's certificate must be valid for the host name and signed by a CA this machine trusts. For a private CA or a self-signed server certificate, paste that certificate (PEM). There is no way to switch the check off. |
| **Client certificate** | TLS, optional: a PFX file for a server that asks the gateway who it is. Stored encrypted, never shown again. |

**Send a test event** connects and sends one event at once, and says what went wrong in plain words (name not found,
connection refused, certificate not trusted, …). The table shows per destination what was sent, what waits, what was
dropped and the last problem. Changes apply at once and are in the audit log; a high-availability standby gets the same
destinations and sends its own events.

What is sent:

- **Security events** (every choice): `waf.unavailable` (critical; the WAF is unavailable and public traffic refused)
  and `waf.available`; every entry of the audit log, such as `signin.succeeded`, `signin.locked-out`, `config.saved`,
  `user.changed`, with its user, address and summary (never its details). Entries copied from a high-availability
  primary are not sent again.
- **Requests**: time, event (`AttackBlocked`, `RuleBlocked`, `RateLimited`, `Banned`, `AttackDetected`, …), action,
  status, client address and country, method, host, path, route, rule or signature id, attack category, IP list, score,
  duration and the configuration version. Never the query string, a cookie or other header value, the body or the
  snippet that matched.

Every message is an RFC 5424 syslog message: facility local0, the severity by event (critical for fail-closed, warning
for blocks and lockouts, notice for detections and the audit log, informational for forwarded requests), APP-NAME
`wafgateway`, the event as MSGID and this gateway's name (`Gateway:HighAvailability:NodeName` or the machine name) as
HOSTNAME. An example in JSON:

```
<132>1 2026-12-02T10:15:30.123Z gw1 wafgateway - AttackBlocked - {"time":"2026-12-02T10:15:30.123Z","gateway":"gw1","type":"request","event":"AttackBlocked","action":"Blocked","status":403,"clientIp":"203.0.113.9","country":"NL","method":"GET","host":"www.example.com","path":"/search","route":"website","rule":"941100","category":"CrossSiteScripting","score":9,"durationMs":1.2,"configVersion":58}
```

And in CEF (custom fields: `cs1` route, `cs2` rule, `cs3` attack category, `cs4` country, `cs5` IP list, `cn1` HTTP
status, `cn2` score, `cn3` configuration version):

```
CEF:0|FA-Soft|WAF Gateway|1.0.0|AttackBlocked|Attack blocked (CrossSiteScripting)|7|rt=1796206530123 dvchost=gw1 cat=request act=Blocked src=203.0.113.9 requestMethod=GET dhost=www.example.com request=/search cn1=403 cn1Label=httpStatus cs1=website cs1Label=route cs2=941100 cs2Label=rule cs3=CrossSiteScripting cs3Label=attackCategory cs4=NL cs4Label=country cn2=9 cn2Label=anomalyScore cn3=58 cn3Label=configVersion
```

Events wait in a queue per destination (10,000 by default, `Gateway:EventExport:QueueCapacity`); requests never wait for
a syslog server. While a server is unreachable the gateway tries again, from every second up to every minute; when the
queue is full, new events are dropped and counted (the page, and the metric `waf_event_export_dropped_total` with its
alert in [docs/monitoring.md](monitoring.md#wafeventexportdropping)).

The examples below are starting points; adapt names, paths and addresses to your installation.

**rsyslog** (TLS on port 6514, JSON written to a file):

```
# /etc/rsyslog.d/60-waf.conf
global(DefaultNetstreamDriver="gtls"
       DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.pem"
       DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/server.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/server.key")
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
input(type="imtcp" port="6514" ruleset="waf")
template(name="waf-json" type="string" string="%msg%\n")
ruleset(name="waf") {
  if $app-name == "wafgateway" then action(type="omfile" file="/var/log/waf/events.json" template="waf-json")
}
```

With `StreamDriver.AuthMode="x509/certvalid"` rsyslog also asks for the gateway's client certificate.

**Graylog**: System → Inputs → **Syslog TCP**, port 6514, *Enable TLS* with the server's certificate and key (and *TLS
client authentication* for a client certificate). Choose JSON and octet counting on the gateway, then add a **JSON
extractor** on the `message` field of the input, so `event`, `clientIp`, `route` and the rest become fields to search
and alert on. For CEF, Graylog's **CEF TCP** input reads the fields itself.

**Wazuh**: Wazuh's manager receives syslog over UDP or TCP (not TLS: keep it on a private network, or relay through
rsyslog). In `/var/ossec/etc/ossec.conf` on the manager:

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>tcp</protocol>
  <allowed-ips>192.0.2.10/32</allowed-ips>  <!-- the gateway -->
</remote>
```

On the gateway choose TCP, port 514, **one message per line** and JSON; Wazuh's JSON decoder then gives the fields to
rules, for example a rule on `event` = `waf.unavailable` or `AttackBlocked`.

**Microsoft Sentinel**: install the *Common Event Format (CEF) via AMA* data connector and its Linux log forwarder
(rsyslog with the Azure Monitor Agent). In the data collection rule, collect facility **LOG_LOCAL0** at level
**LOG_INFO** or higher. On the gateway choose the forwarder, TCP port 514 and **CEF**. The events arrive in the
`CommonSecurityLog` table:

```kusto
CommonSecurityLog
| where DeviceVendor == "FA-Soft" and DeviceProduct == "WAF Gateway"
| where DeviceEventClassID in ("AttackBlocked", "RuleBlocked", "waf.unavailable")
| project TimeGenerated, DeviceEventClassID, Activity, SourceIP, DestinationHostName, RequestURL,
          Route = DeviceCustomString1, Rule = DeviceCustomString2, Category = DeviceCustomString3
```

#### Webhooks for alerts

Below the syslog servers, **Webhooks for alerts** posts a message when something needs attention. Add up to five
webhooks; each chooses its alerts:

| Alert | Sent when | And when it is fine again |
|---|---|---|
| **The WAF unavailable** | Public traffic is refused (fail-closed): the configuration could not be loaded or the engine failed. | The WAF is available again. |
| **Certificates** | A certificate is within 14 days of its end (once per certificate), has expired, or Let's Encrypt could not obtain or renew it (at most once a day per host name). | — |
| **Unusual traffic** | A notice of unusual traffic starts (the same notices as on the dashboard and the Performance page). | The traffic is back to normal. |
| **Sign-ins** | An admin signs in from an address that account never used before, or an account is locked out after too many failed sign-ins. | — |
| **High availability** | The pair has been out of sync or out of contact for more than 5 minutes. | The pair is in sync again. |

Each alert is sent once per change. When the webhook does not answer, answers 408, 429 or 5xx, it is tried again
after 2, 4, 8 and 16 seconds, then given up and counted (the page and the metric `waf_alerts_dropped_total`). Other
answers, such as 404 when the webhook was removed, are not tried again; the page shows the problem. **Send a test
alert** sends one at once. Alerts are in English. Only the active gateway of a high-availability pair sends them; the
standby has the same webhooks and takes over when it is promoted.

**Microsoft Teams**: in the channel, open **Workflows** (⋯ next to the channel name) and choose the template **Post to a
channel when a webhook request is received**; copy the URL it shows. On the gateway, choose the format **Microsoft
Teams** and paste the URL. (The old Office 365 connectors are retired; their URLs no longer work.)

**Slack**: create a Slack app for your workspace, switch on **Incoming Webhooks**, **Add New Webhook to Workspace** and
choose the channel; copy the URL (`https://hooks.slack.com/services/…`). On the gateway, choose **Slack**.

**JSON** (a ticket system or a receiver of your own) gets:

```json
{"alert":"waf.unavailable","kind":"fail-closed","severity":"critical","title":"The WAF is unavailable",
 "text":"Every public request is refused (fail-closed) until the WAF works again. Check the dashboard and the service log.",
 "time":"2026-12-02T10:15:30Z","gateway":"gw1","facts":{"Reason":"The configuration could not be loaded."}}
```

`severity` is `critical`, `warning`, `info` or `resolved`. Every message, in every format, has these headers:

| Header | What |
|---|---|
| `X-WAF-Event` | The alert, e.g. `waf.unavailable`, `certificate.expiring`, `signin.new-address`. |
| `X-WAF-Delivery` | An id per alert, the same for every attempt: a receiver can recognise a repeated delivery. |
| `X-WAF-Timestamp` | When the message was signed, in Unix seconds. |
| `X-WAF-Signature` | `sha256=` and the HMAC-SHA256 (hex) of the timestamp, a dot and the body, with the webhook's secret. |

The secret is shown once, when the webhook is added or with **Make a new secret**; store it in your receiver. A
receiver checks that the message comes from this gateway and is recent, for example in Python:

```python
import hashlib, hmac, time

def is_from_the_gateway(secret: str, headers, body: bytes) -> bool:
    timestamp = headers["X-WAF-Timestamp"]
    if abs(time.time() - int(timestamp)) > 300:  # older than 5 minutes: a replay
        return False
    expected = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-WAF-Signature"])
```

Use the body exactly as received (the raw bytes, before parsing the JSON). The URL must start with `https://`
(`http://` only to this machine, for a local relay). The gateway does not follow redirects, and the URL is stored
encrypted and never shown again (only its host name), because Teams and Slack put their key in it.

## 13. Maintenance

- **Upgrades:** download the new package and run its installer again (`Install.ps1` or `sudo bash install.sh`). The
  new version is copied next to the running one first; then the gateway restarts, after finishing the requests in
  progress. On Linux the public ports stay open during the restart, so visitors only notice a short delay; on Windows
  the restart is a gap of a few seconds. Configuration, accounts, logs and your own settings are kept. Make a backup
  first.
- **Backups:** download a backup regularly and keep it somewhere else. With **Include secrets** the backup contains
  your certificates' private keys, so store it encrypted.
- **Certificates:** Let's Encrypt renews automatically. Uploaded certificates must be replaced before they expire; the
  dashboard warns 30 days ahead.
- **Disk space:** the request log stays within its retention limits.
- **Raspberry Pi:** see [Raspberry Pi tuning](../README.md#raspberry-pi-tuning) for a memory limit, fewer writes to
  the SD card, and moving the data to an SSD.
- **Security reports:** see [SECURITY.md](../SECURITY.md).
