#!/usr/bin/env python3
"""Checks a running monitoring stack (compose.yaml) against a gateway under load (step 83; CI runs it).

    python3 deploy/monitoring/check-stack.py [--prometheus http://127.0.0.1:9090] [--grafana http://127.0.0.1:3000]
                                             [--password <Grafana admin password>]

Fails when Prometheus cannot read the gateway, the alert rules are not loaded, a dashboard is missing in Grafana, a
panel query is rejected by Prometheus, or a query that must have data under load has none. Queries of things a test
gateway does not have (certificates, a pair, failed backends, ...) may be empty; they are listed, not failed.
"""

import argparse
import base64
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DASHBOARDS = Path(__file__).resolve().parent / "grafana" / "dashboards"

# Panels that must show data with the CI gateway under load (title fragments).
MUST_HAVE_DATA = [
    "WAF engine", "Requests per second", "Requests per second by outcome", "Refused per second by kind",
    "Attack blocks by category", "Top routes", "Attack blocks per category", "Refused requests per country",
    "Backend response time p95 per route", "Forwarded per second per route", "Backend health", "Version", "Uptime",
    "Memory of the limit", "CPU", "Memory", "Thread pool", "Connections", "Configuration version",
]


def get(url, auth=None):
    request = urllib.request.Request(url)
    if auth:
        request.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read())


def wait(what, check, seconds=120):
    deadline = time.time() + seconds
    while True:
        try:
            if check():
                return
        except Exception as error:  # noqa: BLE001 - retried until the deadline
            last = error
        else:
            last = None
        if time.time() > deadline:
            sys.exit(f"FAIL: {what}" + (f" ({last})" if last else ""))
        time.sleep(3)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prometheus", default="http://127.0.0.1:9090")
    parser.add_argument("--grafana", default="http://127.0.0.1:3000")
    parser.add_argument("--password", default="")
    args = parser.parse_args()
    prom = args.prometheus.rstrip("/")
    graf = args.grafana.rstrip("/")
    auth = f"admin:{args.password}"
    failures = []

    def targets_up():
        active = get(f"{prom}/api/v1/targets")["data"]["activeTargets"]
        return any(t["labels"].get("job", "").startswith("waf-gateway") and t["health"] == "up" for t in active)

    wait("Prometheus reads the gateway (target up)", targets_up)
    print("ok   Prometheus reads the gateway")

    groups = get(f"{prom}/api/v1/rules")["data"]["groups"]
    rules = [r["name"] for g in groups for r in g["rules"]]
    if len(rules) < 10 or "WafGatewayFailClosed" not in rules:
        failures.append(f"alert rules not loaded: {rules}")
    else:
        print(f"ok   {len(rules)} alert rules loaded")

    wait("Grafana answers", lambda: get(f"{graf}/api/health")["database"] == "ok")
    variables = {"job": "waf-gateway", "instance": ".*", "route": ".*"}
    job = get(f"{prom}/api/v1/label/job/values")["data"]
    variables["job"] = next((j for j in job if j.startswith("waf-gateway")), "waf-gateway")

    # The query results need some scrapes of traffic first.
    time.sleep(5)
    empty = []
    for path in sorted(DASHBOARDS.glob("*.json")):
        board = json.loads(path.read_text(encoding="utf-8"))
        try:
            loaded = get(f"{graf}/api/dashboards/uid/{board['uid']}", auth)
        except Exception as error:  # noqa: BLE001
            failures.append(f"dashboard {board['uid']} not in Grafana: {error}")
            continue
        if loaded["meta"].get("folderTitle") != "WAF Gateway":
            failures.append(f"dashboard {board['uid']} not in the folder 'WAF Gateway'")
        print(f"ok   dashboard {board['uid']} loaded in Grafana")

        for panel in board["panels"]:
            for target in panel.get("targets", []):
                expr = target["expr"]
                for name, value in variables.items():
                    expr = expr.replace(f"${name}", value)
                expr = re.sub(r"\$__rate_interval", "1m", expr)
                expr = re.sub(r"\$__range", "10m", expr)
                query = urllib.parse.urlencode({"query": expr})
                try:
                    result = get(f"{prom}/api/v1/query?{query}")
                except urllib.error.HTTPError as error:
                    failures.append(f"{board['uid']} '{panel['title']}': query rejected: {error.read().decode()[:300]}")
                    continue
                if result.get("status") != "success":
                    failures.append(f"{board['uid']} '{panel['title']}': {result}")
                elif not result["data"]["result"]:
                    if any(panel["title"] == title or panel["title"].startswith(title + " ") for title in MUST_HAVE_DATA):
                        failures.append(f"{board['uid']} '{panel['title']}': no data under load ({target['legendFormat'] or expr})")
                    else:
                        empty.append(f"{board['uid']} '{panel['title']}' ({target['legendFormat'] or 'A'})")

    for line in empty:
        print(f"note no data (expected on a test gateway): {line}")
    for line in failures:
        print(f"FAIL {line}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
