# Monitoring with Prometheus and Grafana

The gateway publishes its numbers as Prometheus metrics and can push them over OpenTelemetry (OTLP). This page covers
the ready-made **Grafana dashboards** and **Prometheus alert rules** in [`deploy/monitoring`](../deploy/monitoring), the
three ways to set them up, and what to do when an alert fires.

You don't need any of this for the gateway's own **Performance** page, which has the same four dashboards built in
(see [Dashboards](admin-guide.md#dashboards)). Use Grafana if you already have it, want the gateway next to your other
systems or several gateways on one dashboard, or want alerts on your phone and dashboards for a team.

| File | What it is |
|---|---|
| `grafana/dashboards/*.json` | Four dashboards: overview, attacks, backends, gateway health (Grafana 10 or later) |
| `prometheus/alerts.yml` | The alert rules, with `alerts.test.yml` (`promtool test rules`) |
| `compose.yaml`, `.env.example` | Prometheus and Grafana (and optionally Alertmanager) with Docker Compose |
| `install-monitoring.sh` | Prometheus and Grafana without Docker (Ubuntu, Debian, Raspberry Pi) |
| `alertmanager/alertmanager.yml` | An Alertmanager starting point: a webhook or e-mail receiver |
| `grafana/make-dashboards.py` | Writes the dashboard JSON (edit this file, not the JSON) |

The admin UI hands you the same files with your gateway filled in: on the **Monitoring** page, **Download dashboards
and alert rules (zip)**. The download contains the address Prometheus should read and, when you paste it, the scrape
token, in `.env` and `prometheus/waf-gateway-scrape.yml`. Keep those two files private.

![The Grafana section of the Monitoring page](images/admin-monitoring-grafana.png)

## Where the metrics are

- **On the gateway's own machine**, always: `http://127.0.0.1:8900/metrics` (the admin port). It is only on the
  loopback address: never available through remote admin access. On the public ports, `/metrics` is an ordinary path
  of your sites.
- **For a Prometheus on another machine** (optional): **Monitoring** page → *Metrics port for other machines*. Choose a
  port, make a token (shown once), and optionally list the addresses of your Prometheus servers. The port speaks plain
  HTTP and refuses every request without the token, or from an address not on the list. Use it only on a private
  network.
- **OpenTelemetry**: on the same page, an OTLP endpoint (gRPC or HTTP/protobuf), optional headers (for example an API
  key, stored encrypted) and an interval. Only metrics are sent.

The dashboards let you pick the job, the gateway (`instance`) and the route. The alert rules match every job whose name
starts with `waf-gateway` (`waf-gateway`, `waf-gateway-remote`, …). If your job has another name, change the
`job=~"waf-gateway.*"` selectors in `alerts.yml`.

## Setting it up

### 1. Docker Compose (Linux)

On the gateway's machine, or on any Linux machine with Docker:

```bash
cd deploy/monitoring          # or the unpacked zip from the Monitoring page
cp .env.example .env          # the zip already has a .env
nano .env                     # set GRAFANA_ADMIN_PASSWORD
docker compose up -d
```

Open Grafana at `http://127.0.0.1:3000` and sign in as `admin` with that password. The four dashboards are in the folder
**WAF Gateway**, and the overview is the home page. Anonymous access and sign-up are off.

- Prometheus and Grafana use the host's network. Prometheus then reads the gateway's admin port on `127.0.0.1:8900`,
  which nothing else can reach. That works for a gateway installed on the host and for the Docker image (its compose
  file publishes the admin port on `127.0.0.1:8900`).
- For a gateway on another machine, set `WAF_TARGETS=gw1.example.com:9464` and `WAF_SCRAPE_TOKEN` (its metrics port
  and token) in `.env`. `WAF_SCRAPE_TOKEN` is used for every target, and each gateway makes its own token, so for
  several remote gateways add one scrape job per gateway as in method 3.
- Grafana listens on `127.0.0.1` only. From your PC, use `ssh -L 3000:127.0.0.1:3000 <server>`. Alternatively, set
  `GRAFANA_ADDR=0.0.0.0`, or better, publish Grafana through the gateway as a route with a sign-in.
- **Alertmanager**: fill in a receiver in `alertmanager/alertmanager.yml` (a webhook, or e-mail through your SMTP
  server), set `ALERTMANAGER=127.0.0.1:9093` in `.env`, then run `docker compose --profile alertmanager up -d`. Without
  Alertmanager, the alerts show in Prometheus (`http://127.0.0.1:9090/alerts`) and in Grafana's alerting view.
- **Docker Desktop** (Windows, Mac): turn on host networking (Settings → Resources → Network), or read the gateway
  through its metrics port with `WAF_TARGETS` and `WAF_SCRAPE_TOKEN`.

To update after a new gateway version, replace the folder's files (or download the zip again), then run
`docker compose up -d` and `curl -X POST http://127.0.0.1:9090/-/reload`. Grafana reloads the dashboards within a
minute.

### 2. Without Docker (Ubuntu, Debian, Raspberry Pi)

```bash
cd deploy/monitoring          # or the unpacked zip
sudo ./install-monitoring.sh --grafana-password '<password>'
# a gateway on another machine, through its metrics port:
sudo ./install-monitoring.sh --grafana-password '<password>' --target gw1.example.com:9464 --token '<token>'
```

The script installs Prometheus from its official release (the checksum is checked) as the systemd service
`prometheus`, and Grafana from Grafana's APT repository. It then puts in the alert rules, the data source and the
dashboards. Both listen on `127.0.0.1`; `--grafana-addr 0.0.0.0` opens Grafana to other machines. Run it again to change
the target, the token or the password. After an upgrade, `sudo ./install-monitoring.sh --update` puts in the new rules
and dashboards.

### Windows (manual)

1. Download Prometheus for Windows from [prometheus.io/download](https://prometheus.io/download/) and unpack it, for
   example to `C:\Prometheus`. Copy `prometheus\alerts.yml` next to `prometheus.exe`.
2. Write `C:\Prometheus\prometheus.yml`:

   ```yaml
   global:
     scrape_interval: 15s
   rule_files: [alerts.yml]
   scrape_configs:
     - job_name: waf-gateway
       static_configs:
         - targets: ['127.0.0.1:8900']
   ```

3. Run it as a service, for example with `sc.exe create`, NSSM or the Task Scheduler:
   `prometheus.exe --config.file=prometheus.yml --web.listen-address=127.0.0.1:9090`.
4. Install Grafana with the Windows installer from [grafana.com](https://grafana.com/grafana/download?platform=windows).
   Add the data source (Connections → Data sources → Prometheus, `http://127.0.0.1:9090`), then import the four
   dashboards (Dashboards → New → Import → upload each JSON file and choose that data source).

### 3. Grafana Cloud or an existing Prometheus

Add a scrape job (the zip has it as `prometheus/waf-gateway-scrape.yml`, filled in):

```yaml
scrape_configs:
  - job_name: waf-gateway
    static_configs:
      - targets: ['127.0.0.1:8900']          # a Prometheus on the gateway's machine
  - job_name: waf-gateway-remote
    authorization:
      credentials_file: /etc/prometheus/waf-scrape-token   # the token of the Monitoring page
    static_configs:
      - targets: ['gw1.example.com:9464']
rule_files:
  - alerts.yml
```

**Grafana Cloud** doesn't scrape your private network. Run a Prometheus (or Grafana Alloy) next to the gateway and send
the series on with `remote_write`:

```yaml
remote_write:
  - url: https://prometheus-prod-01-eu-west-0.grafana.net/api/prom/push   # your stack's "Prometheus" URL
    basic_auth:
      username: '123456'                                                  # the stack's instance id
      password_file: /etc/prometheus/grafana-cloud-token                  # an access policy token with metrics:write
```

Alternatively, use the gateway's own OTLP export (Monitoring page) with your stack's OTLP endpoint and an
`Authorization=Basic …` header. Import the dashboards in Grafana (Dashboards → New → Import). Load the alert rules into
your Grafana Cloud stack with `mimirtool rules load alerts.yml`, or keep them in your own Prometheus.

## The dashboards

All four have the variables **Data source**, **Job**, **Gateway** and (overview and backends) **Route**, links to each
other, and two annotations: *Configuration changed* (amber) and *Gateway restarted* (light blue).

| Dashboard | What it shows |
|---|---|
| **WAF Gateway: overview** (`waf-overview`) | The WAF engine's state (running or fail-closed), requests per second, the share refused and the share of server errors, the configuration version, certificate days left; requests by outcome, refused requests by kind, attack blocks by category, top routes, and days left per certificate |
| **WAF Gateway: attacks** (`waf-attacks`) | Attack blocks per category; blocks per rule, limit and list; blocked next to *would block* (detection-only rules and categories, and new categories in test mode); bodies too large; top signatures (when signature labels are on); refused requests per country; bans and refused connections |
| **WAF Gateway: backends** (`waf-backends`) | Backend response times p50, p95 and p99 per route; forwarded per route; 502, 503 and 504 per route; backend health over time; clusters without a healthy backend, clusters on failover, unhealthy destinations per cluster |
| **WAF Gateway: gateway health** (`waf-health`) | Version, uptime, memory against the limit, the WAF engine, the pair, open connections; CPU, memory, garbage collections, GC pause time and the thread pool; connections, request log and traffic count queues with drops, rate limiter clients, bans, route sessions, event export and alerts, failed configuration changes, Let's Encrypt failures |

Source networks and single addresses are deliberately **not** in Prometheus: the gateway never puts a client address in
a label (no personal data, and few series). The top source addresses and networks are on the admin UI's Performance
page.

The dashboards are provisioned read-only. To change one, use *Save as* to make a copy, so that a new version of the
gateway can replace the originals.

The pictures below are of a test gateway under load for ten minutes, with an attack wave in the middle. It has no
certificates and no pair, so those panels are empty.

![WAF Gateway: overview](images/grafana-overview.png)

![WAF Gateway: attacks](images/grafana-attacks.png)

![WAF Gateway: backends](images/grafana-backends.png)

![WAF Gateway: gateway health](images/grafana-health.png)

## The alerts

| Alert | Severity | Fires when |
|---|---|---|
| [WafGatewayFailClosed](#wafgatewayfailclosed) | critical | the gateway refuses all public traffic for 1 minute |
| [WafMetricsDown](#wafmetricsdown) | critical | Prometheus cannot read the gateway for 2 minutes |
| [WafCertificateExpiresVerySoon](#wafcertificateexpiresverysoon) | critical | a certificate expires within 7 days |
| [WafAllBackendsUnhealthy](#wafallbackendsunhealthy) | critical | every backend of a route fails its health check for 2 minutes |
| [WafAttackWave](#wafattackwave) | warning | blocks are 10 times the 7-day level for 10 minutes |
| [WafServerErrors](#wafservererrors) | warning | more than 5% of the requests end in 502, 503, 504 or 500 for 5 minutes |
| [WafCertificateExpiresSoon](#wafcertificateexpiressoon) | warning | a certificate expires within 21 days |
| [WafRequestLogDropping](#wafrequestlogdropping) | warning | the request log drops entries |
| [WafTrafficCountsDropping](#waftrafficcountsdropping) | warning | the traffic counts drop requests |
| [WafMemoryHigh](#wafmemoryhigh) | warning | memory above 80% of the limit for 10 minutes |
| [WafConfigurationChangeFailed](#wafconfigurationchangefailed) | warning | a configuration change could not be activated |
| [WafBackendUnhealthy](#wafbackendunhealthy) | warning | one backend fails its health check for 5 minutes |
| [WafAcmeRenewalFailing](#wafacmerenewalfailing) | warning | Let's Encrypt could not obtain or renew a certificate |
| [WafEventExportDropping](#wafeventexportdropping) | warning | events for a syslog server or SIEM are dropped |
| [WafAlertWebhookFailing](#wafalertwebhookfailing) | warning | alerts could not be delivered to a webhook |
| [WafPairOutOfSync](#wafpairoutofsync) | warning | the high-availability pair is out of sync for 5 minutes |

Each rule has a `summary`, a `description`, a `dashboard` path (add your Grafana address in front of it, for example in
an Alertmanager template) and a `runbook_url` pointing to the section below. The example Alertmanager configuration
silences a gateway's warnings while it can't be read, and the backend warnings while a whole route is down.

### WafGatewayFailClosed

**Meaning:** the WAF engine is unavailable, so every public request gets a 503 rather than pass unchecked.
**Do:** open the admin UI. The Dashboard says why: usually a configuration that couldn't be loaded, or a missing
signature pack. Check the service log (`journalctl -u wafgateway`, or the Windows event log). Restore the previous
configuration on the History page if a change caused it.

### WafMetricsDown

**Meaning:** Prometheus could not read the metrics for 2 minutes.
**Do:** check that the gateway runs (`systemctl status wafgateway`) and that the machine is up. For the metrics port,
check the port, the token and the allowed addresses on the Monitoring page; after **Make a new token**, put the new token
in Prometheus.

### WafCertificateExpiresVerySoon

**Meaning:** a certificate expires within 7 days. Visitors get a browser error once it does.
**Do:** for Let's Encrypt, see [WafAcmeRenewalFailing](#wafacmerenewalfailing): renewals have been failing for over
three weeks. For an own certificate, upload the new one on the Certificates page.

### WafAllBackendsUnhealthy

**Meaning:** every backend of a route fails its health check, so visitors get 503 answers. The alert needs active health
checks (a health check path on the route). Without them, backends count as healthy.
**Do:** check the backend servers and their health check path (**Routes** → the route). The Backends dashboard shows
since when.

### WafAttackWave

**Meaning:** the gateway blocks more than 10 times its 7-day average for 10 minutes (and more than one request every two
seconds): an attack wave, a scanner, or a new false positive.
**Do:** on the Attacks dashboard and the admin UI's Logs page, look at which category, rule and countries. If one source
causes it, ban it or block its country or network. If ordinary visitors are blocked after a change, roll back the change
or add an exclusion.

### WafServerErrors

**Meaning:** more than 5% of the requests got a 502 (backend error), 503 (no healthy backend), 504 (backend timeout) or
500 (gateway error) for 5 minutes, with at least 5 errors in that time.
**Do:** the Backends dashboard shows which route and which code. Check the backend's own logs; for 504, its response
times and the route's timeout.

### WafCertificateExpiresSoon

**Meaning:** a certificate expires within 21 days. Let's Encrypt renews 30 days ahead, so its renewal is failing.
**Do:** see [WafAcmeRenewalFailing](#wafacmerenewalfailing), or replace an own certificate in time.

### WafRequestLogDropping

**Meaning:** the request log's queue was full, so entries were dropped. The disk is too slow or full.
**Do:** check the free space (`df -h /var/lib/wafgateway`) and the log retention on the Log settings page.

### WafTrafficCountsDropping

**Meaning:** too many traffic counts were waiting (`Gateway:Metrics:MaxPendingCounts`), so the Performance page misses
requests.
**Do:** check the disk as above. On a very busy gateway, raise `MaxPendingCounts`.

### WafMemoryHigh

**Meaning:** the gateway's working set is above 80% of the memory it may use (the container or service limit, otherwise
the machine's memory) for 10 minutes.
**Do:** the Gateway health dashboard shows whether it grows steadily (report it) or follows the traffic. Check the rate
limiter's tracked clients and the bans. Raise the limit (`--memory-max` of the installer, or the container's limit).

### WafConfigurationChangeFailed

**Meaning:** a change could not be activated, restored or applied: it was invalid, or its routes or WAF engine could
not be built. The previous configuration keeps running.
**Do:** the Audit and History pages show who tried what; an automation (the API, `wafctl`, an appsettings import) may be
sending an invalid configuration. On a standby, the primary's version could not be applied: check the High availability
page.

### WafBackendUnhealthy

**Meaning:** one backend fails its health check; the others of the route take its requests.
**Do:** check that backend. Nothing is lost while the others cope, but there is no spare left.

### WafAcmeRenewalFailing

**Meaning:** Let's Encrypt could not obtain or renew a certificate.
**Do:** the Certificates page shows the error. Usually port 80 is not reachable from the internet, or the DNS name no
longer points to the gateway.

### WafEventExportDropping

**Meaning:** events for a syslog server or SIEM were dropped because its queue was full.
**Do:** check that server on the Event export page; it is unreachable or too slow.

### WafAlertWebhookFailing

**Meaning:** an alert could not be delivered to a webhook after the retries.
**Do:** test the webhook on the Event export page.

### WafPairOutOfSync

**Meaning:** the standby of a high-availability pair does not have the primary's configuration.
**Do:** the High availability page shows the state of both, and why.

## The metrics

All from the meter `FASoft.Waf`, with the names the Prometheus exporter gives them:

| Metric | Type | Labels | What |
|---|---|---|---|
| `waf_requests_total` | counter | `outcome` (good, bad, failed), `kind`, `route` | Every public request, as the Performance page counts it |
| `waf_blocks_total` | counter | `kind`, `reason` (rule, limit or list name; attack category), `signature` (opt-in) | Refused requests |
| `waf_blocks_by_country_total` | counter | `country` (ISO code, `local` or `unknown`) | Refused requests by the client's country |
| `waf_detections_total` | counter | `reason` | Forwarded requests a detection-only rule, category or limit would have blocked |
| `waf_backend_duration_seconds` | histogram | `route` | Time spent forwarding to the backend (buckets from about 1 ms to 70 s) |
| `waf_fail_closed` | gauge | | 1 while the WAF is unavailable and every public request is refused |
| `waf_configuration_version` | gauge | | The active configuration version |
| `waf_configuration_failures_total` | counter | | Configuration changes that could not be activated, restored or applied |
| `waf_backend_healthy` | gauge | `cluster`, `destination` | 1 healthy (or not checked), 0 marked unhealthy |
| `waf_certificate_expiry_days` | gauge | `host` | Days until the certificate of a host name expires |
| `waf_acme_failures_total` | counter | | Let's Encrypt certificates that could not be obtained or renewed |
| `waf_rate_limiter_tracked_clients` | gauge | | Rate-limit counters in memory |
| `waf_request_log_queue`, `waf_request_log_dropped_total` | gauge, counter | | Request log entries waiting, and dropped |
| `waf_traffic_counts_dropped_total` | counter | | Requests not counted (`MaxPendingCounts`) |
| `waf_event_export_sent_total`, `waf_event_export_dropped_total` | counter | | Events sent to syslog servers and SIEMs, and dropped |
| `waf_alerts_sent_total`, `waf_alerts_dropped_total` | counter | | Alerts delivered to webhooks, and given up |
| `waf_route_sessions`, `waf_bans` | gauge | | Open sign-ins of protected routes, banned addresses |
| `waf_connections_open`, `waf_connections_refused_total` | gauge, counter | | Public connections, and those refused by the limits or a ban |
| `waf_ha_in_sync` | gauge | `role` | High availability: 1 in sync, 0 not (only while paired) |
| `waf_memory_limit_bytes` | gauge | | The memory the gateway may use (container or service limit, else the machine's) |
| `waf_build_info` | gauge | `version` | Always 1; the gateway's version |
| `waf_start_time_seconds` | gauge | | When the gateway started (Unix time); uptime is `time() - waf_start_time_seconds` |

Also exported: ASP.NET Core (`http_server_request_duration_seconds`, …), Kestrel (`kestrel_*`) and the .NET runtime
(`dotnet_process_cpu_time_seconds_total`, `dotnet_process_memory_working_set_bytes`, `dotnet_gc_*`,
`dotnet_thread_pool_*`, …).

**No personal data:** labels never contain a client address, a path, a query string or a user name. Route, rule, limit,
list, cluster, destination and host names come from your configuration; countries are ISO codes. Signature ids are only
added when you switch them on (more series).

**Cost:** counting a request allocates nothing. It takes about 12 ns for a forwarded request and 130 ns for a refused
one (`WafMetersBenchmarks`, the desktop of [performance.md](performance.md)).

## Keeping the dashboards and rules up to date

The dashboards and rules belong to a gateway version: a new version can add metrics, panels or alerts (the release
notes say so). After upgrading the gateway, download the zip again from the Monitoring page, or take
`deploy/monitoring` from the release, and:

- Docker Compose: replace the files, run `docker compose up -d`, then reload Prometheus
  (`curl -X POST http://127.0.0.1:9090/-/reload`).
- Without Docker: `sudo ./install-monitoring.sh --update`.
- Imported dashboards: import them again with *Overwrite*. The uids stay the same, so links and bookmarks keep working.

For contributors: the dashboards are written by `deploy/monitoring/grafana/make-dashboards.py`, so change that file and
run it. CI checks that:

- the JSON matches the script
- `promtool check rules` and `promtool test rules` pass
- every metric used is one the gateway exports (`MonitoringTests`)
- Grafana loads the dashboards and Prometheus accepts every query against a gateway under load
  (`deploy/monitoring/check-stack.py`)
- stopping a backend fires *WafAllBackendsUnhealthy* within 3 minutes

A new alert needs a test in `alerts.test.yml` and a runbook section here.
