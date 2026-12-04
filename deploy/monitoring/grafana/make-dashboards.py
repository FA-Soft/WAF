#!/usr/bin/env python3
"""Writes the four Grafana dashboards of the WAF Gateway (step 83) to grafana/dashboards/.

Change a dashboard here, then run:  python3 deploy/monitoring/grafana/make-dashboards.py
CI runs it with --check and fails when the JSON files differ from what this script writes.

Every query filters on $job and $instance (and $route where the metric has a route label). No query uses a client
address or a path: the gateway never exports them (docs/monitoring.md).
"""

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent / "dashboards"
DOCS = "https://github.com/FA-Soft/WAF/blob/main/docs/monitoring.md"

S = 'job="$job", instance=~"$instance"'
R = S + ', route=~"$route"'
RI = "$__rate_interval"

UIDS = {
    "overview": ("waf-overview", "WAF Gateway: overview"),
    "attacks": ("waf-attacks", "WAF Gateway: attacks"),
    "backends": ("waf-backends", "WAF Gateway: backends"),
    "health": ("waf-health", "WAF Gateway: gateway health"),
}


def ds():
    return {"type": "prometheus", "uid": "${datasource}"}


def target(expr, legend="", ref="A", instant=False):
    t = {"datasource": ds(), "expr": expr, "legendFormat": legend, "refId": ref}
    if instant:
        t["instant"] = True
        t["range"] = False
    return t


class Board:
    def __init__(self, key, description, route=True):
        self.uid, self.title = UIDS[key]
        self.description = description
        self.route = route
        self.panels = []
        self.next_id = 1
        self.y = 0
        self.x = 0
        self.row_h = 0

    def _place(self, w, h):
        if self.x + w > 24:
            self.y += self.row_h
            self.x = 0
            self.row_h = 0
        pos = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.x += w
        self.row_h = max(self.row_h, h)
        return pos

    def row(self, title):
        if self.x:
            self.y += self.row_h
            self.x = 0
            self.row_h = 0
        self.panels.append({"type": "row", "title": title, "id": self.next_id, "collapsed": False,
                            "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []})
        self.next_id += 1
        self.y += 1

    def panel(self, kind, title, targets, w=12, h=8, unit=None, description="", options=None, field=None, overrides=None,
              pid=None):
        p = {
            "type": kind,
            "title": title,
            "id": pid or self.next_id,
            "datasource": ds(),
            "description": description,
            "gridPos": self._place(w, h),
            "targets": [t if isinstance(t, dict) else target(*t) for t in targets],
            "fieldConfig": {"defaults": dict(field or {}), "overrides": overrides or []},
            "options": options or {},
        }
        for i, t in enumerate(p["targets"]):
            t["refId"] = chr(ord("A") + i)
        if unit:
            p["fieldConfig"]["defaults"]["unit"] = unit
        self.next_id = max(self.next_id, p["id"]) + 1
        self.panels.append(p)
        return p

    def timeseries(self, title, targets, unit="reqps", stack=False, **kw):
        field = {"custom": {"fillOpacity": 15 if stack else 5, "lineWidth": 1, "showPoints": "never",
                            "stacking": {"mode": "normal" if stack else "none", "group": "A"}}}
        field.update(kw.pop("field", {}))
        opts = {"legend": {"displayMode": "table", "placement": "right", "calcs": ["mean", "max"], "showLegend": True},
                "tooltip": {"mode": "multi", "sort": "desc"}}
        return self.panel("timeseries", title, targets, unit=unit, field=field, options=opts, **kw)

    def stat(self, title, expr, unit=None, thresholds=None, mappings=None, w=4, h=4, text_mode="auto", legend="", **kw):
        field = {"thresholds": {"mode": "absolute", "steps": thresholds or [{"color": "green", "value": None}]},
                 "mappings": mappings or [], "color": {"mode": "thresholds"}}
        opts = {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "colorMode": "background",
                "graphMode": "none", "textMode": text_mode, "justifyMode": "center"}
        return self.panel("stat", title, [target(expr, legend, instant=True)], w=w, h=h, unit=unit, field=field, options=opts,
                          **kw)

    def bars(self, title, expr, legend, unit="short", w=12, h=8, thresholds=None, mappings=None, **kw):
        # A top list in one colour (the longest bar is not an alarm); with thresholds, coloured by them (certificates).
        field = {"color": {"mode": "thresholds"} if thresholds else {"mode": "fixed", "fixedColor": "blue"}, "min": 0,
                 "mappings": mappings or []}
        if thresholds:
            field["thresholds"] = {"mode": "absolute", "steps": thresholds}
        opts = {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}, "orientation": "horizontal",
                "displayMode": "basic", "showUnfilled": True, "valueMode": "color", "namePlacement": "left"}
        return self.panel("bargauge", title, [target(expr, legend, instant=True)], w=w, h=h, unit=unit, field=field,
                          options=opts, **kw)

    def text(self, title, content, w=24, h=3):
        p = {"type": "text", "title": title, "id": self.next_id, "gridPos": self._place(w, h),
             "options": {"mode": "markdown", "content": content}}
        self.next_id += 1
        self.panels.append(p)

    def json(self):
        variables = [
            {"name": "datasource", "label": "Data source", "type": "datasource", "query": "prometheus", "current": {},
             "hide": 0, "refresh": 1, "regex": "", "options": []},
            {"name": "job", "label": "Job", "type": "query", "datasource": ds(), "definition": "label_values(waf_build_info, job)",
             "query": {"query": "label_values(waf_build_info, job)", "refId": "job"}, "refresh": 2, "sort": 1, "current": {},
             "hide": 0, "includeAll": False, "multi": False, "options": [], "regex": ""},
            {"name": "instance", "label": "Gateway", "type": "query", "datasource": ds(),
             "definition": 'label_values(waf_build_info{job="$job"}, instance)',
             "query": {"query": 'label_values(waf_build_info{job="$job"}, instance)', "refId": "instance"}, "refresh": 2,
             "sort": 1, "current": {}, "hide": 0, "includeAll": True, "allValue": ".*", "multi": True, "options": [],
             "regex": ""},
        ]
        if self.route:
            variables.append(
                {"name": "route", "label": "Route", "type": "query", "datasource": ds(),
                 "definition": 'label_values(waf_requests_total{job="$job", instance=~"$instance"}, route)',
                 "query": {"query": 'label_values(waf_requests_total{job="$job", instance=~"$instance"}, route)',
                           "refId": "route"},
                 "refresh": 2, "sort": 1, "current": {}, "hide": 0, "includeAll": True, "allValue": ".*", "multi": True,
                 "options": [], "regex": ""})
        links = [{"title": t, "type": "link", "url": f"/d/{u}/{u}?${{__url_time_range}}&${{__all_variables}}",
                  "targetBlank": False, "icon": "dashboard", "tooltip": "", "asDropdown": False, "includeVars": False,
                  "keepTime": False, "tags": []}
                 for u, t in UIDS.values() if u != self.uid]
        links.append({"title": "Runbook", "type": "link", "url": DOCS, "targetBlank": True, "icon": "doc", "tooltip": "",
                      "asDropdown": False, "includeVars": False, "keepTime": False, "tags": []})
        return {
            "uid": self.uid,
            "title": self.title,
            "description": self.description,
            "tags": ["waf-gateway", "fa-soft"],
            "editable": True,
            "graphTooltip": 1,
            "schemaVersion": 39,
            "version": 1,
            "refresh": "30s",
            "time": {"from": "now-6h", "to": "now"},
            "timepicker": {},
            "timezone": "browser",
            "fiscalYearStartMonth": 0,
            "liveNow": False,
            "weekStart": "",
            "links": links,
            "annotations": {"list": [
                {"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True, "hide": True,
                 "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"},
                {"datasource": ds(), "enable": True, "iconColor": "#e8a33d", "name": "Configuration changed",
                 "expr": f'changes(waf_configuration_version{{{S}}}[2m]) > 0', "step": "1m",
                 "titleFormat": "Configuration changed", "textFormat": "{{instance}}", "useValueForTime": False},
                {"datasource": ds(), "enable": True, "iconColor": "#7aa7dc", "name": "Gateway restarted",
                 "expr": f'changes(waf_start_time_seconds{{{S}}}[2m]) > 0', "step": "1m",
                 "titleFormat": "Gateway restarted", "textFormat": "{{instance}}", "useValueForTime": False},
            ]},
            "templating": {"list": variables},
            "panels": self.panels,
        }


FAIL_CLOSED = [{"type": "value", "options": {"0": {"text": "Running", "color": "green"},
                                              "1": {"text": "FAIL-CLOSED", "color": "red"}}}]
CERT_STEPS = [{"color": "red", "value": None}, {"color": "orange", "value": 7}, {"color": "green", "value": 21}]
# No certificate metric: the gateway has no certificates (HTTP only), which is not an alarm.
NO_CERTIFICATES = [{"type": "special", "options": {"match": "null", "result": {"text": "no certificates", "color": "blue"}}}]
# The outcomes in their own colours, the same on every graph.
OUTCOME_COLORS = [{"matcher": {"id": "byName", "options": name}, "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": color}}]}
                  for name, color in (("good", "green"), ("bad", "orange"), ("failed", "red"))]


def overview():
    b = Board("overview", "Traffic, blocks, the fail-closed state, the configuration version and certificates.")
    b.row("State")
    b.stat("WAF engine", f"max(waf_fail_closed{{{S}}})", mappings=FAIL_CLOSED, pid=2,
           description="FAIL-CLOSED: the WAF is unavailable and every public request is refused (alert WafGatewayFailClosed).")
    b.stat("Requests per second", f"sum(rate(waf_requests_total{{{R}}}[5m]))", unit="reqps", pid=3)
    b.stat("Refused", f'sum(rate(waf_requests_total{{{R}, outcome="bad"}}[5m])) / sum(rate(waf_requests_total{{{R}}}[5m]))',
           unit="percentunit", pid=4, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.2},
                                                   {"color": "red", "value": 0.5}],
           description="Share of requests refused because of the visitor: blocked, rate limited, banned, no route.")
    b.stat("Server errors", f'(sum(rate(waf_requests_total{{{R}, kind=~"no_backend|backend_error|backend_timeout|gateway_error"}}[5m])) or vector(0))'
           f' / sum(rate(waf_requests_total{{{R}}}[5m]))', unit="percentunit", pid=5,
           thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 0.05}],
           description="502, 503, 504 and 500 answers (alert WafServerErrors above 5%).")
    b.stat("Configuration version", f"max(waf_configuration_version{{{S}}})", pid=6,
           thresholds=[{"color": "blue", "value": None}], description="The amber marks on the graphs show changes.")
    b.stat("Certificate days left", f"min(waf_certificate_expiry_days{{{S}}})", unit="d", pid=7, thresholds=CERT_STEPS,
           mappings=NO_CERTIFICATES,
           description="The certificate that expires first (alerts at 21 and 7 days).")
    b.row("Traffic")
    b.timeseries("Requests per second by outcome", [(f"sum by (outcome) (rate(waf_requests_total{{{R}}}[{RI}]))", "{{outcome}}")],
                 stack=True, pid=10, w=12, overrides=OUTCOME_COLORS,
                 description="good: forwarded, redirected or answered; bad: refused because of the visitor; failed: the backend or gateway failed.")
    b.timeseries("Refused per second by kind", [(f'sum by (kind) (rate(waf_requests_total{{{R}, outcome="bad"}}[{RI}]))', "{{kind}}")],
                 stack=True, pid=11, w=12, description="rule_blocked, attack_blocked, rate_limited, ip_list_blocked, banned, no_route, …")
    b.timeseries("Attack blocks by category", [(f'sum by (reason) (rate(waf_blocks_total{{{S}, kind="attack_blocked"}}[{RI}]))', "{{reason}}")],
                 stack=True, pid=12, w=12, description="See the Attacks dashboard for detail.")
    b.bars("Top routes (requests in the time range)", f"topk(10, sum by (route) (increase(waf_requests_total{{{R}}}[$__range])))",
           "{{route}}", pid=13, w=12)
    b.row("Certificates")
    b.bars("Certificate days left per host name", f"min by (host) (waf_certificate_expiry_days{{{S}}})", "{{host}}", unit="d",
           pid=20, w=24, h=7, thresholds=CERT_STEPS, mappings=NO_CERTIFICATES)
    return b


def attacks():
    b = Board("attacks", "Blocks per category and signature, detection-only next to real blocks, countries.", route=False)
    b.row("Blocks")
    b.timeseries("Attack blocks per category", [(f'sum by (reason) (rate(waf_blocks_total{{{S}, kind="attack_blocked"}}[{RI}]))', "{{reason}}")],
                 stack=True, pid=2, w=12)
    b.timeseries("Blocks per rule, limit and list", [(f'sum by (kind, reason) (rate(waf_blocks_total{{{S}, kind!="attack_blocked"}}[{RI}]))',
                                                     "{{kind}} {{reason}}")], stack=True, pid=3, w=12)
    b.timeseries("Blocked and would block (detection only)", [
        (f"sum(rate(waf_blocks_total{{{S}}}[{RI}]))", "blocked"),
        (f"sum(rate(waf_detections_total{{{S}}}[{RI}]))", "would block"),
    ], pid=4, w=12, description="Would block: a rule, attack category or limit in detection-only mode matched; the request was forwarded.")
    b.timeseries("Would block per reason (detection-only and new categories in test mode)",
                 [(f"sum by (reason) (rate(waf_detections_total{{{S}}}[{RI}]))", "{{reason}}")], stack=True, pid=5, w=12,
                 description="Check these before you switch a rule or category to blocking.")
    b.timeseries("Bodies too large", [
        (f'sum(rate(waf_requests_total{{{S}, kind="body_too_large"}}[{RI}]))', "refused"),
        (f'sum(rate(waf_requests_total{{{S}, kind="body_not_fully_inspected"}}[{RI}]))', "forwarded, not fully inspected"),
    ], pid=6, w=12)
    b.timeseries("Top signatures", [(f'topk(10, sum by (signature) (rate(waf_blocks_total{{{S}, signature!=""}}[{RI}])))', "{{signature}}")],
                 pid=7, w=12, description="Empty unless 'Label attack blocks with the signature id' is on (Monitoring page).")
    b.row("Sources")
    b.bars("Refused requests per country (time range)", f"topk(15, sum by (country) (increase(waf_blocks_by_country_total{{{S}}}[$__range])))",
           "{{country}}", pid=10, w=12, h=10, description="local: a private address; unknown: no location (yet).")
    b.timeseries("Bans and refused connections", [
        (f"sum(waf_bans{{{S}}})", "banned addresses"),
        (f"sum(rate(waf_connections_refused_total{{{S}}}[{RI}]))", "connections refused per second"),
    ], unit="short", pid=11, w=12, h=10)
    b.text("Source networks", "Source networks and single addresses are not in Prometheus: the gateway never puts a client "
           "address in a label (no personal data, few series). See **Performance → Top sources** in the admin UI.",
           w=24, h=3)
    return b


def backends():
    b = Board("backends", "Response times per route, backend health, 502/503/504 and failover.")
    b.row("Response times")
    for pid, q in ((2, "0.5"), (3, "0.95"), (4, "0.99")):
        b.timeseries(f"Backend response time p{int(float(q) * 100)} per route",
                     [(f"histogram_quantile({q}, sum by (le, route) (rate(waf_backend_duration_seconds_bucket{{{R}}}[{RI}])))", "{{route}}")],
                     unit="s", pid=pid, w=8)
    b.timeseries("Forwarded per second per route", [(f'sum by (route) (rate(waf_requests_total{{{R}, kind="forwarded"}}[{RI}]))', "{{route}}")],
                 pid=5, w=12)
    b.timeseries("502, 503 and 504 per second", [(f'sum by (route, kind) (rate(waf_requests_total{{{R}, kind=~"backend_error|no_backend|backend_timeout"}}[{RI}]))',
                                                  "{{route}} {{kind}}")], pid=6, w=12,
                 description="backend_error: 502; no_backend: 503 (no healthy backend); backend_timeout: 504.")
    b.row("Health")
    b.panel("state-timeline", "Backend health", [(f"min by (cluster, destination) (waf_backend_healthy{{{S}}})", "{{cluster}} / {{destination}}")],
            w=24, h=8, pid=10, field={"mappings": [{"type": "value", "options": {"0": {"text": "unhealthy", "color": "red"},
                                                                                "1": {"text": "healthy", "color": "green"}}}],
                                      "thresholds": {"mode": "absolute", "steps": [{"color": "red", "value": None},
                                                                                   {"color": "green", "value": 1}]},
                                      "color": {"mode": "thresholds"}},
            options={"showValue": "never", "mergeValues": True, "rowHeight": 0.8, "legend": {"showLegend": False}},
            description="Needs active health checks (a health check path on the route). Alert WafAllBackendsUnhealthy: every destination of a cluster down.")
    b.stat("Clusters without a healthy backend", f"count(max by (instance, cluster) (waf_backend_healthy{{{S}}}) == 0) or vector(0)",
           pid=11, w=6, thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}])
    b.stat("Clusters on failover", f"count((min by (instance, cluster) (waf_backend_healthy{{{S}}}) == 0) and (max by (instance, cluster) (waf_backend_healthy{{{S}}}) == 1)) or vector(0)",
           pid=12, w=6, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}],
           description="Clusters where a destination is down and the others take its requests.")
    b.timeseries("Unhealthy destinations per cluster", [(f"count by (cluster) (waf_backend_healthy{{{S}}} == 0)", "{{cluster}}")],
                 unit="short", pid=13, w=12, h=4)
    return b


def health():
    b = Board("health", "CPU, memory, GC, thread pool, connections, queues, uptime and version.", route=False)
    b.row("Gateway")
    b.stat("Version", f"max by (version) (waf_build_info{{{S}}})", text_mode="name", legend="{{version}}", pid=2, w=4,
           thresholds=[{"color": "blue", "value": None}])
    b.stat("Uptime", f"time() - max(waf_start_time_seconds{{{S}}})", unit="s", pid=3, w=4,
           thresholds=[{"color": "blue", "value": None}])
    b.stat("Memory of the limit", f"max(dotnet_process_memory_working_set_bytes{{{S}}}) / max(waf_memory_limit_bytes{{{S}}})",
           unit="percentunit", pid=4, w=4, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.6},
                                                        {"color": "red", "value": 0.8}],
           description="The working set against the container or machine limit (alert WafMemoryHigh above 80%).")
    b.stat("WAF engine", f"max(waf_fail_closed{{{S}}})", mappings=FAIL_CLOSED, pid=5, w=4)
    b.stat("Pair in sync", f"min(waf_ha_in_sync{{{S}}})", pid=6, w=4,
           mappings=[{"type": "value", "options": {"0": {"text": "out of sync", "color": "red"}, "1": {"text": "in sync", "color": "green"}}},
                     {"type": "special", "options": {"match": "null", "result": {"text": "not paired", "color": "blue"}}}])
    b.stat("Open connections", f"sum(waf_connections_open{{{S}}})", pid=7, w=4, thresholds=[{"color": "blue", "value": None}])
    b.row("Process")
    b.timeseries("CPU", [(f"sum by (instance) (rate(dotnet_process_cpu_time_seconds_total{{{S}}}[{RI}])) / max by (instance) (dotnet_process_cpu_count{{{S}}})",
                          "{{instance}}")], unit="percentunit", pid=10, w=12, description="Share of all the machine's cores.")
    b.timeseries("Memory", [
        (f"max by (instance) (dotnet_process_memory_working_set_bytes{{{S}}})", "working set {{instance}}"),
        (f"sum by (instance) (dotnet_gc_last_collection_heap_size_bytes{{{S}}})", "GC heap {{instance}}"),
    ], unit="bytes", pid=11, w=12,
        description="The limit is often the whole machine's memory, which would flatten these lines: see Memory of the limit.")
    b.timeseries("Garbage collections per second", [(f"sum by (gc_heap_generation) (rate(dotnet_gc_collections_total{{{S}}}[{RI}]))", "{{gc_heap_generation}}")],
                 unit="short", pid=12, w=8)
    b.timeseries("GC pause time", [(f"sum by (instance) (rate(dotnet_gc_pause_time_seconds_total{{{S}}}[{RI}]))", "{{instance}}")],
                 unit="percentunit", pid=13, w=8, description="Share of the time the process was paused by the GC.")
    b.timeseries("Thread pool", [
        (f"sum by (instance) (dotnet_thread_pool_thread_count{{{S}}})", "threads {{instance}}"),
        (f"sum by (instance) (dotnet_thread_pool_queue_length{{{S}}})", "queued work items {{instance}}"),
    ], unit="short", pid=14, w=8)
    b.row("Connections and queues")
    b.timeseries("Connections", [
        (f"sum by (instance) (waf_connections_open{{{S}}})", "open {{instance}}"),
        (f"sum by (instance) (rate(waf_connections_refused_total{{{S}}}[{RI}]))", "refused per second {{instance}}"),
    ], unit="short", pid=20, w=12)
    b.timeseries("Request log and traffic counts", [
        (f"sum by (instance) (waf_request_log_queue{{{S}}})", "request log queue {{instance}}"),
        (f"sum by (instance) (rate(waf_request_log_dropped_total{{{S}}}[{RI}]))", "request log dropped/s {{instance}}"),
        (f"sum by (instance) (rate(waf_traffic_counts_dropped_total{{{S}}}[{RI}]))", "traffic counts dropped/s {{instance}}"),
    ], unit="short", pid=21, w=12, description="Anything dropped fires WafRequestLogDropping or WafTrafficCountsDropping.")
    b.timeseries("Rate limiter, bans and route sessions", [
        (f"sum by (instance) (waf_rate_limiter_tracked_clients{{{S}}})", "rate limiter clients {{instance}}"),
        (f"sum by (instance) (waf_bans{{{S}}})", "bans {{instance}}"),
        (f"sum by (instance) (waf_route_sessions{{{S}}})", "route sessions {{instance}}"),
    ], unit="short", pid=22, w=12)
    b.timeseries("Event export and alerts", [
        (f"sum by (instance) (rate(waf_event_export_sent_total{{{S}}}[{RI}]))", "events sent/s {{instance}}"),
        (f"sum by (instance) (rate(waf_event_export_dropped_total{{{S}}}[{RI}]))", "events dropped/s {{instance}}"),
        (f"sum by (instance) (rate(waf_alerts_dropped_total{{{S}}}[{RI}]))", "alerts dropped/s {{instance}}"),
    ], unit="short", pid=23, w=12)
    b.timeseries("Configuration changes that failed", [(f"sum by (instance) (increase(waf_configuration_failures_total{{{S}}}[{RI}]))", "{{instance}}")],
                 unit="short", pid=24, w=12, description="Alert WafConfigurationChangeFailed.")
    b.timeseries("Let's Encrypt failures", [(f"sum by (instance) (increase(waf_acme_failures_total{{{S}}}[{RI}]))", "{{instance}}")],
                 unit="short", pid=25, w=12)
    return b


def main():
    check = "--check" in sys.argv
    OUT.mkdir(exist_ok=True)
    stale = []
    for make in (overview, attacks, backends, health):
        board = make()
        text = json.dumps(board.json(), indent=2, ensure_ascii=False) + "\n"
        path = OUT / f"{board.uid}.json"
        if check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(path.name)
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {path}")
    if stale:
        print("Out of date (run deploy/monitoring/grafana/make-dashboards.py): " + ", ".join(stale))
        sys.exit(1)


if __name__ == "__main__":
    main()
