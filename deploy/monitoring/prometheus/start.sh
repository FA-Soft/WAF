#!/bin/sh
# Starts Prometheus in compose.yaml (step 83). Prometheus does not read environment variables in its configuration, so
# this writes prometheus.yml from them first:
#   WAF_TARGETS        the gateways' metrics addresses, comma-separated (default 127.0.0.1:8900: a gateway on this host)
#   WAF_SCRAPE_TOKEN   the token of the metrics port (Monitoring page); empty for the admin port on this host
#   ALERTMANAGER       the Alertmanager address, e.g. 127.0.0.1:9093 (compose sets it with --profile alertmanager)
#   PROMETHEUS_ADDR    where Prometheus listens (default 127.0.0.1:9090)
#   RETENTION          how long Prometheus keeps the metrics (default 30d)
set -eu

config=/prometheus/prometheus.yml
targets=""
old_ifs=$IFS
IFS=,
for target in ${WAF_TARGETS:-127.0.0.1:8900}; do
    target=$(echo "$target" | tr -d ' ')
    [ -n "$target" ] && targets="$targets'$target', "
done
IFS=$old_ifs
targets=${targets%, }

{
    echo "# Written by start.sh when the container starts: change the environment variables, not this file."
    echo "global:"
    echo "  scrape_interval: 15s"
    echo "  evaluation_interval: 15s"
    echo "rule_files:"
    echo "  - /etc/prometheus/alerts.yml"
    if [ -n "${ALERTMANAGER:-}" ]; then
        echo "alerting:"
        echo "  alertmanagers:"
        echo "    - static_configs:"
        echo "        - targets: ['$ALERTMANAGER']"
    fi
    echo "scrape_configs:"
    if [ -n "${WAF_SCRAPE_TOKEN:-}" ]; then
        echo "  - job_name: waf-gateway-remote"
        echo "    authorization:"
        echo "      credentials_file: /prometheus/scrape-token"
    else
        echo "  - job_name: waf-gateway"
    fi
    echo "    static_configs:"
    echo "      - targets: [$targets]"
} > "$config"

if [ -n "${WAF_SCRAPE_TOKEN:-}" ]; then
    umask 077
    printf '%s' "$WAF_SCRAPE_TOKEN" > /prometheus/scrape-token
fi

exec /bin/prometheus --config.file="$config" --storage.tsdb.path=/prometheus \
    --storage.tsdb.retention.time="${RETENTION:-30d}" --web.listen-address="${PROMETHEUS_ADDR:-127.0.0.1:9090}" \
    --web.enable-lifecycle
