# Admin UI screenshots

Screenshots of every page of the WAF Gateway admin UI at 1280×720. They use the example configuration (`schemas/gateway-config.example.json`) plus a few changes made through the UI, so the history has several versions.

- [Admin UI screenshots](#admin-ui-screenshots)
  - [Signing in](#signing-in)
  - [Dashboard](#dashboard)
  - [Performance](#performance)
  - [Request log](#request-log)
  - [Routes](#routes)
  - [Targets](#targets)
  - [Rules](#rules)
  - [Rate limits](#rate-limits)
  - [Signatures, blocklists and bans](#signatures-blocklists-and-bans)
  - [APIs](#apis)
  - [Certificates](#certificates)
  - [Templates and presets](#templates-and-presets)
  - [Test a request](#test-a-request)
  - [Configuration history](#configuration-history)
  - [Audit log](#audit-log)
  - [Backup and import](#backup-and-import)
  - [Remote access](#remote-access)
  - [Monitoring](#monitoring)
  - [Event export](#event-export)
  - [High availability](#high-availability)
  - [AI assistant](#ai-assistant)
  - [Client locations](#client-locations)
  - [Protect a path with a sign-in](#protect-a-path-with-a-sign-in)
  - [Open routes](#open-routes)
  - [E-mail](#e-mail)
  - [Users and teams](#users-and-teams)
  - [Your account](#your-account)
  - [Light and dark theme](#light-and-dark-theme)
  - [Language](#language)
  - [When no backend answers](#when-no-backend-answers)

## Signing in

First run: creating the admin account. On the gateway's own machine no setup token is needed.

![Create the admin account](images/admin-setup.png)

The sign-in page. Every other page needs a signed-in admin.

![Sign in](images/admin-login.png)

With two-factor sign-in on, the code from the authenticator app comes after the password.

![Two-factor sign-in](images/admin-two-factor-login.png)

## Dashboard

The live requests per second (good, bad, failed, and the sources of bad traffic, pushed every second), the firewall state, the active configuration version, and the routes, rules, rate limits and attack detection in plain language.

![Dashboard](images/admin-dashboard.png)

## Performance

Live: requests per second of the last five minutes, updated every second, with the current figures.

![Performance, live](images/admin-performance-live.png)

Further down in Live: every pie chart shows the last five minutes and follows the traffic every second, here where the
traffic comes from.

![Performance, live: where the traffic comes from](images/admin-performance-live-origins.png)

The last hour from the traffic history: figures that link to the request log, the stacked chart (good, bad hatched, failed dotted, and the peak), in the browser's time zone.

![Performance, the last hour](images/admin-performance-history.png)

Bad traffic by kind and its sources as pie charts ("Chart / Table" switches to the tables, with "Only this" and links to the request log).

![Bad traffic by kind and by source](images/admin-performance-breakdown.png)

Sources by network (IPv4 /24, IPv6 /48), as a table, with "Only this", "Block" and "Rate limit" (which open the editors pre-filled).

![Sources of bad traffic by network](images/admin-performance-networks.png)

Where the traffic comes from: all, good and blocked requests by the country of their client (with client locations).
Requests logged before their client's location was known get their country a few minutes after the lookup.

![Where the traffic comes from](images/admin-performance-origins.png)

The requested destinations of bad traffic (host and path), for example a scanner trying `/wp-login.php`.

![Requested destinations of bad traffic](images/admin-performance-destinations.png)

Response times: median, 95th and 99th percentile and what the gateway adds, on a logarithmic scale; the shaded band is a failover period.

![Response times](images/admin-performance-latency.png)

Backends per route (status classes, 502/503/504) and the failover periods.

![Backends and failovers](images/admin-performance-backends.png)

Notices of unusual traffic: the list of past notices (here still learning what is usual), and their settings.

![Notices of unusual traffic](images/admin-performance-notices.png)

![Notice settings](images/admin-notice-settings.png)

The built-in dashboards (the Grafana dashboards without Grafana), updated every 15 seconds: overview, attacks,
backends and gateway health, here over 24 hours.

![Dashboard: overview](images/admin-dashboard-overview.png)

![Dashboard: attacks](images/admin-dashboard-attacks.png)

![Dashboard: backends](images/admin-dashboard-backends.png)

![Dashboard: gateway health](images/admin-dashboard-health.png)

## Request log

Every public request, newest first, with filters, free-text search and a live view.

![Request log](images/admin-logs.png)

Only the blocked requests, with the rule that blocked each one.

![Blocked requests](images/admin-logs-blocked.png)

One entry in detail: an SQL injection blocked by attack detection.

![Log entry](images/admin-log-entry.png)

Log retention: size, entries, the last cleanup and the age and size limits.

![Log retention](images/admin-log-retention.png)

Further down the same page, the traffic history: the size of metrics.db, the last rollup, and how long each tier (per second up to per month) is kept, with the oldest and newest data in it.

![Traffic history](images/admin-traffic-history.png)

"Allow this (false positive)" from that entry: the exclusion form, pre-filled with the path, route and the check that fired.

![Exclusion pre-filled from a log entry](images/admin-exclusion-from-log.png)

## Routes

The list of routes: which requests go to which backends. Route "api" runs on its failover backend because its primaries do not answer.

![Routes list](images/admin-routes.png)

Editing a route: host names, path prefix, methods, backends and health check.

![Editing a route](images/admin-route-edit.png)

The HTTPS options of a route: redirect http:// to https://, and HSTS.

![HTTPS options of a route](images/admin-route-https.png)

The failover backends of a route, one per line in the order they take over; "Add as failover" adds a target there.

![Failover backends of a route](images/admin-route-failover.png)

Deleting a route is refused while rules or rate limits still refer to it.

![Deleting a route that is still in use](images/admin-route-delete.png)

## Targets

Named machines with labelled ports, and the routes that use them.

![Targets list](images/admin-targets.png)

Editing a target: name, address and its ports.

![Editing a target](images/admin-target-edit.png)

A device with an address from DHCP: its MAC address, filled in with "Look up MAC address", and how often it is looked up.

![A target with a MAC address](images/admin-target-mac.png)

In the route editor, a target is picked under "Add a target" or written as `nas/web` in the backends.

![A route forwarding to a target](images/admin-route-target.png)

## Rules

The rules in priority order, with the global detection-only switch.

![Rules list](images/admin-rules.png)

Editing a rule: action, priority, detection-only, route scope and conditions.

![Editing a rule](images/admin-rule-edit.png)

A rule on the client's country, opened with "Block this country" on a request in the log.

![A rule on the country](images/admin-rule-edit-country.png)

An IP block list: paste addresses and CIDR ranges, one per line.

![IP block list](images/admin-ip-block-list.png)

## Rate limits

The rate limits and what each one counts.

![Rate limits list](images/admin-rate-limits.png)

Editing a rate limit: limit, window, what is counted, routes and conditions.

![Editing a rate limit](images/admin-rate-limit-edit.png)

## Signatures, blocklists and bans

The signature packs of attack detection: off by default, with a test period in which new signatures only log.

![Signatures](images/admin-signatures.png)

Blocklists: lists of addresses downloaded from a source and kept up to date, for rules to block.

![Blocklists](images/admin-blocklists.png)

Addresses banned for a while, by hand or automatically by flood protection, and the connections refused.

![Banned addresses](images/admin-bans.png)

![Flood protection](images/admin-flood-protection.png)

The browser check: what a visitor must pass before a challenged request is let through.

![Browser check settings](images/admin-challenge-settings.png)

## APIs

The API inventory: the endpoints discovered per route, once API discovery is on.

![API inventory](images/admin-api-inventory.png)

The API contract of a route, and the GraphQL limits of a route.

![API contract of a route](images/admin-route-api-contract.png)

![GraphQL limits of a route](images/admin-route-graphql.png)

The identity providers that issue the tokens and sign-ins of routes, with the steps per provider.

![Identity providers](images/admin-identity-providers.png)

## Certificates

The host names with their certificate, how long it is valid and its status, and the uploaded certificates.

![Certificates](images/admin-certificates.png)

Uploading a certificate: a PFX file with its password, or PEM certificate and key files.

![Upload a certificate](images/admin-certificate-upload.png)

After uploading: choose the host names that use the certificate.

![Choose host names for a certificate](images/admin-certificate-hosts.png)

Let's Encrypt: the account settings, the staging switch, and choosing Let's Encrypt for a host name.

![Let's Encrypt](images/admin-letsencrypt.png)

HSTS: how long browsers use HTTPS only, for the routes that send the header.

![HSTS settings](images/admin-hsts.png)

## Templates and presets

The library of one-click presets and templates for routes, rules and rate limits.

![Templates and presets](images/admin-library.png)

The preset "Allow only some countries": the path, the countries, and whether unknown locations are refused too.

![Allow only some countries](images/admin-preset-countries.png)

The preview of the "Block common attacks" preset: nothing changes until you apply it.

![Preset preview](images/admin-preset-preview.png)

The "Lock a path to your IP addresses" preset, with its settings and the preview of the rule it adds.

![Lock a path preset](images/admin-preset-lock-path.png)

## Test a request

Describe a request to see whether the firewall would allow or block it, without sending anything.

![Test a request](images/admin-test-request.png)

The result: a blocked SQL injection, with the reason.

![Test result](images/admin-test-request-result.png)

## Configuration history

Every configuration version, with the active one marked, who stored it and a link to its audit entry.

![Configuration history](images/admin-history.png)

A version's details: what restoring it would change compared with the running configuration.

![Version details and restore](images/admin-history-version.png)

## Audit log

Who changed what, and when: configuration changes (with what each version changed), sign-ins and sign-outs, security settings, downloads and backups. Filter by kind, user or configuration version.

![Audit log](images/admin-audit.png)

## Backup and import

Export the configuration, import a file, download a full backup or restore one.

![Backup and import](images/admin-backup.png)

The preview of an import: the file was exported without secrets, so the running values are kept.

![Import preview](images/admin-import-preview.png)

## Remote access

Remote access: off by default; the requirements, the admin address and the optional allowlist.

![Remote access](images/admin-remote-access.png)

## Monitoring

The Prometheus endpoint on this machine and the metrics port for other machines.

![Monitoring](images/admin-monitoring.png)

With a Grafana address, links to the four dashboards, and the dashboards and alert rules as a zip (see [monitoring.md](monitoring.md)).

![Grafana dashboards and alert rules](images/admin-monitoring-grafana.png)

## Event export

Syslog servers and SIEMs that get the gateway's events, and webhooks for alerts.

![Event export](images/admin-event-export.png)

## High availability

Pairing two gateways: a primary and a standby that takes over.

![High availability](images/admin-high-availability.png)

## AI assistant

The AI assistant: describe a change in a sentence; the list of proposals with their status.

![AI assistant](images/admin-ai.png)

Reviewing a proposal: the model's summary, the differences in plain language, and Apply or Discard.

![AI proposal](images/admin-ai-proposal.png)

The AI assistant settings: off until an Anthropic API key is saved; the key's last four characters, and the summary of the configuration that would be sent.

![AI assistant settings](images/admin-ai-settings.png)

## Client locations

Where requests come from (ip2location.io): off until switched on, with the privacy notice, the daily number of
lookups, the optional API key and the status: the addresses known and waiting, the older addresses from the request log
that wait for a lookup when there is time, and how many requests got their country afterwards.

![Client locations](images/admin-client-locations.png)

## Protect a path with a sign-in

The preset: the route to copy, the users and teams, the idle time and the maximum open time, with its preview.

![The preset](images/admin-preset-protect-path.png)

The sign-in section of a route.

![The sign-in of a route](images/admin-route-sign-in.png)

What a visitor of a protected path sees: the gateway's own sign-in page, in the visitor's language, with how long to stay
signed in (the route's settings filled in).

![The sign-in page](images/public-sign-in.png)

## Open routes

Who has a protected route open, for a WAF Administrator: the route, the user, when they signed in, their last activity
and when the access ends, with **Close**; the list can be narrowed to one route.

![Open routes](images/admin-open-routes.png)

The same on the route's page, under **Open now**, with **Close all** for the route.

![Open now on a route's page](images/admin-route-open-now.png)

A user who is not a WAF Administrator signs in to the admin UI and sees only their own open routes, to close them.

![Your open routes](images/admin-your-open-routes.png)

## E-mail

The mail server, the account (the password is never shown again), the sender and the address used in links, and the
test e-mail.

![E-mail settings](images/admin-email.png)

Microsoft 365 with an app: the steps to register the app in Microsoft Entra ID, the tenant and application ID, and the
app's certificate (made on the gateway; its public part is downloaded and uploaded to the app).

![E-mail through Microsoft 365 with an app](images/admin-email-microsoft365.png)

## Users and teams

The users with their status (invited, active, locked), role, teams and two-factor sign-in, and the line of who can
administer the WAF.

![Users](images/admin-users.png)

Inviting a user: the one-time password goes to the e-mail address, in the chosen language.

![Invite a user](images/admin-user-invite.png)

A user who has not finished the invitation: the one-time password's validity, and sending it again.

![A user](images/admin-user-edit.png)

The teams, and a team with its members and the WAF Administrator role.

![Teams](images/admin-teams.png)

![A team](images/admin-team-edit.png)

## Your account

Two-factor sign-in, the previous sign-in with the failed attempts since, sessions (with a link to your open routes),
and changing the password.

![Your account](images/admin-account.png)

Turning on two-factor sign-in: scan the QR code, or type the key, and enter the first code.

![Two-factor setup](images/admin-two-factor-setup.png)

The login history: sign-ins, failed attempts (highlighted), lockouts and sign-outs.

![Login history](images/admin-login-history.png)

## Light and dark theme

The theme menu at the top right: **Standard** (the FA-Soft company colors) is the default; **System** follows the device's setting; **Light** or **Dark** is stored with the account, so it applies at the next sign-in on any device. The dashboard, the request log and the Performance page with **Dark** chosen:

![Dashboard in the dark theme](images/admin-dashboard-dark.png)

![Request log in the dark theme](images/admin-logs-dark.png)

![Performance in the dark theme](images/admin-performance-dark.png)

## Language

The language menu at the top right: **Browser** (the default) follows the browser's language; English, Nederlands, Français or Deutsch is stored with the account, like the theme.

![Language menu](images/admin-language.png)

The same admin UI in Dutch, French and German: the sign-in page (in the browser's language, before signing in), the dashboard and the route editor.

![Sign-in page in Dutch](images/admin-login-nl.png)

![Dashboard in Dutch](images/admin-dashboard-nl.png)

![Route editor in Dutch](images/admin-route-edit-nl.png)

![Sign-in page in French](images/admin-login-fr.png)

![Dashboard in French](images/admin-dashboard-fr.png)

![Route editor in French](images/admin-route-edit-fr.png)

![Sign-in page in German](images/admin-login-de.png)

![Dashboard in German](images/admin-dashboard-de.png)

![Route editor in German](images/admin-route-edit-de.png)

## When no backend answers

Not part of the admin UI: what a visitor's browser shows when no backend of a route answers (here a 502). Programs get the same error as JSON, XML or a SOAP Fault. The page follows the visitor's light or dark setting:

![Error page](images/error-page.png)

![Error page in the dark theme](images/error-page-dark.png)

The same page for a visitor whose browser prefers Dutch (also French and German; English otherwise):

![Error page in Dutch](images/error-page-nl.png)
