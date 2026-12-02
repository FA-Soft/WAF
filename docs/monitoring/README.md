# Monitoring with Prometheus, Grafana and OpenTelemetry

The gateway publishes its numbers as Prometheus metrics, and can push them over OpenTelemetry (OTLP). This folder holds
a ready Grafana dashboard and Prometheus alert rules.

| File | What it is |
|---|---|
| [`waf-dashboard.json`](waf-dashboard.json) | Grafana dashboard: state, traffic by outcome and route, blocks by kind and reason, backend response times, certificates, backend health, queues and drops |
| [`waf-alerts.yml`](waf-alerts.yml) | Prometheus alert rules: fail-closed for a minute, gateway not scraped, certificate under 14 days, ACME renewals failing, request log or traffic counts dropping, unhealthy backend, pair out of sync, event export dropping, alert webhook failing |

## Where the metrics are

- **On the gateway's own machine**, always: `http://127.0.0.1:8900/metrics` (the admin port). Only on the loopback
  address: never through remote admin access, and on the public ports `/metrics` is an ordinary path of your sites.
- **For a Prometheus on another machine** (optional): **Monitoring** page → *Metrics port for other machines*. Choose
  a port, make a token (shown once), and optionally list the addresses of your Prometheus servers. The port speaks plain
  HTTP and refuses every request without the token, or from an address not on the list: use it on a private network.
- **OpenTelemetry**: on the same page, an OTLP endpoint (gRPC or HTTP/protobuf), optional headers (for example an API
  key, stored encrypted) and an interval. Only metrics are sent.

Prometheus configuration (the Monitoring page shows it filled in):

```yaml
scrape_configs:
  - job_name: waf-gateway
    static_configs:
      - targets: ['127.0.0.1:8900']
  # From another machine, with the port and token of the Monitoring page:
  - job_name: waf-gateway-remote
    authorization:
      credentials: <the token>
    static_configs:
      - targets: ['gw1.example.com:9464']
rule_files:
  - waf-alerts.yml
```

The dashboard and the rules use `job="waf-gateway"`; change it there if your job has another name. Import the dashboard
in Grafana (Dashboards → New → Import) and choose your Prometheus data source.

## The metrics

All from the meter `FASoft.Waf`, with the Prometheus names the exporter gives them:

| Metric | Type | Labels | What |
|---|---|---|---|
| `waf_requests_total` | counter | `outcome` (good, bad, failed), `kind`, `route` | Every public request, as the Performance page counts it |
| `waf_blocks_total` | counter | `kind`, `reason` (rule, limit or list name; attack category), `signature` (opt-in) | Refused requests |
| `waf_backend_duration_seconds` | histogram | `route` | Time spent forwarding to the backend (buckets from about 1 ms to 70 s) |
| `waf_fail_closed` | gauge | | 1 while the WAF is unavailable and every public request is refused |
| `waf_configuration_version` | gauge | | The active configuration version |
| `waf_backend_healthy` | gauge | `cluster`, `destination` | 1 healthy (or not checked), 0 marked unhealthy |
| `waf_certificate_expiry_days` | gauge | `host` | Days until the certificate of a host name expires |
| `waf_acme_failures_total` | counter | | Let's Encrypt certificates that could not be obtained or renewed |
| `waf_rate_limiter_tracked_clients` | gauge | | Rate-limit counters in memory |
| `waf_request_log_queue`, `waf_request_log_dropped_total` | gauge, counter | | Request log entries waiting, and dropped |
| `waf_traffic_counts_dropped_total` | counter | | Requests not counted (`MaxPendingCounts`) |
| `waf_event_export_sent_total`, `waf_event_export_dropped_total` | counter | | Events sent to syslog servers and SIEMs, and dropped because a queue was full (step 76) |
| `waf_alerts_sent_total`, `waf_alerts_dropped_total` | counter | | Alerts delivered to webhooks, and given up after the retries (step 76.2) |
| `waf_route_sessions`, `waf_bans` | gauge | | Open sign-ins of protected routes, banned addresses |
| `waf_connections_open`, `waf_connections_refused_total` | gauge, counter | | Public connections, and those refused by the limits or a ban |
| `waf_ha_in_sync` | gauge | `role` | High availability: 1 in sync, 0 not (only while paired) |

Also exported: ASP.NET Core (`http_server_request_duration_seconds`, …), Kestrel (`kestrel_*`) and the .NET runtime
(`dotnet_*`).

**No personal data:** labels never contain a client address, a path, a query string or a user name. Route, rule, limit,
list, cluster, destination and host names come from your configuration. Signature ids are only added when you switch
them on (more series).

**Cost:** counting a request allocates nothing; about 12 ns for a forwarded request and 130 ns for a refused one
(`WafMetersBenchmarks`, the desktop of [performance.md](../performance.md)).
