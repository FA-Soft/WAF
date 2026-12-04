#!/usr/bin/env bash
# Installs Prometheus and Grafana without Docker on Ubuntu or Debian (Raspberry Pi: arm64; or x64), with the WAF
# Gateway's alert rules and dashboards (step 83).
#
#   sudo ./install-monitoring.sh --grafana-password '<password>'
#        Prometheus reads the gateway on this machine (127.0.0.1:8900); Grafana on 127.0.0.1:3000.
#   sudo ./install-monitoring.sh --grafana-password '<password>' --target gw1.example.com:9464 --token '<token>'
#        Prometheus reads a gateway on another machine through its metrics port (Monitoring page of the admin UI).
#   --target can be given more than once. --grafana-addr 0.0.0.0 opens Grafana to other machines.
#   sudo ./install-monitoring.sh --update     put in the rules and dashboards of this folder again (after an upgrade)
#
# Prometheus: the official release from github.com/prometheus/prometheus (checksum checked), as the systemd service
# "prometheus" running as the user "prometheus", data in /var/lib/prometheus, configuration in /etc/prometheus.
# Grafana: the official package from apt.grafana.com. The dashboards are in /etc/grafana/dashboards/waf-gateway.
# Run it again to change the target, the token or the password. docs/monitoring.md explains everything.
set -euo pipefail

PROMETHEUS_VERSION="${PROMETHEUS_VERSION:-3.16.0}"
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGETS=()
TOKEN=
GRAFANA_PASSWORD=
GRAFANA_ADDR=127.0.0.1
UPDATE_ONLY=0

step() { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --target) [ $# -ge 2 ] || fail "--target needs host:port"; TARGETS+=("$2"); shift 2 ;;
        --token) [ $# -ge 2 ] || fail "--token needs a value"; TOKEN="$2"; shift 2 ;;
        --grafana-password) [ $# -ge 2 ] || fail "--grafana-password needs a value"; GRAFANA_PASSWORD="$2"; shift 2 ;;
        --grafana-addr) [ $# -ge 2 ] || fail "--grafana-addr needs an address"; GRAFANA_ADDR="$2"; shift 2 ;;
        --update) UPDATE_ONLY=1; shift ;;
        -h|--help) usage 0 ;;
        *) printf 'Unknown option: %s\n\n' "$1" >&2; usage 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || fail "Run as root (sudo)."
command -v apt-get >/dev/null || fail "This script is for Ubuntu or Debian (apt). See docs/monitoring.md for other systems."
[ -f "$SOURCE/prometheus/alerts.yml" ] && [ -d "$SOURCE/grafana/dashboards" ] || fail "Run it from the deploy/monitoring folder (or the unpacked zip of the Monitoring page)."
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=("127.0.0.1:8900")
for target in "${TARGETS[@]}"; do
    [[ "$target" =~ ^[A-Za-z0-9.:_\[\]-]+:[0-9]+$ ]] || fail "'$target' is not host:port."
done

case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    armv7l) ARCH=armv7 ;;
    *) fail "Unsupported processor: $(uname -m)" ;;
esac

install_files() {
    step "Alert rules and dashboards"
    install -d -m 0755 /etc/prometheus /etc/grafana/dashboards/waf-gateway /etc/grafana/provisioning/dashboards /etc/grafana/provisioning/datasources
    install -m 0644 "$SOURCE/prometheus/alerts.yml" /etc/prometheus/waf-alerts.yml
    install -m 0644 "$SOURCE"/grafana/dashboards/*.json /etc/grafana/dashboards/waf-gateway/
    install -m 0644 "$SOURCE/grafana/provisioning/dashboards/waf-gateway.yml" /etc/grafana/provisioning/dashboards/waf-gateway.yml
    install -m 0644 "$SOURCE/grafana/provisioning/datasources/prometheus.yml" /etc/grafana/provisioning/datasources/waf-prometheus.yml
}

if [ "$UPDATE_ONLY" -eq 1 ]; then
    install_files
    systemctl reload prometheus 2>/dev/null || systemctl restart prometheus
    systemctl restart grafana-server
    step "Done: rules and dashboards updated."
    exit 0
fi

if [ -z "$GRAFANA_PASSWORD" ] && [ ! -f /etc/grafana/grafana.ini ]; then
    fail "Give --grafana-password (the password of Grafana's admin user)."
fi

step "Packages"
apt-get update -qq
apt-get install -y -qq curl ca-certificates gnupg tar >/dev/null

step "Prometheus $PROMETHEUS_VERSION ($ARCH)"
if ! /usr/local/bin/prometheus --version 2>/dev/null | grep -q "version $PROMETHEUS_VERSION "; then
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    name="prometheus-$PROMETHEUS_VERSION.linux-$ARCH"
    base="https://github.com/prometheus/prometheus/releases/download/v$PROMETHEUS_VERSION"
    curl -fsSL -o "$work/$name.tar.gz" "$base/$name.tar.gz"
    curl -fsSL -o "$work/sha256sums.txt" "$base/sha256sums.txt"
    (cd "$work" && grep " $name.tar.gz\$" sha256sums.txt | sha256sum -c --quiet -) || fail "The Prometheus download does not match its checksum."
    tar -xzf "$work/$name.tar.gz" -C "$work"
    install -m 0755 "$work/$name/prometheus" "$work/$name/promtool" /usr/local/bin/
else
    note "already installed"
fi

id prometheus >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin prometheus
install -d -o prometheus -g prometheus -m 0750 /var/lib/prometheus
install_files

step "Prometheus configuration (/etc/prometheus/prometheus.yml)"
list=""
for target in "${TARGETS[@]}"; do list="$list'$target', "; done
list="${list%, }"
{
    echo "# Written by install-monitoring.sh: run it again to change the targets or the token."
    echo "global:"
    echo "  scrape_interval: 15s"
    echo "  evaluation_interval: 15s"
    echo "rule_files:"
    echo "  - /etc/prometheus/waf-alerts.yml"
    echo "scrape_configs:"
    if [ -n "$TOKEN" ]; then
        echo "  - job_name: waf-gateway-remote"
        echo "    authorization:"
        echo "      credentials_file: /etc/prometheus/waf-scrape-token"
    else
        echo "  - job_name: waf-gateway"
    fi
    echo "    static_configs:"
    echo "      - targets: [$list]"
} > /etc/prometheus/prometheus.yml
if [ -n "$TOKEN" ]; then
    (umask 077 && printf '%s' "$TOKEN" > /etc/prometheus/waf-scrape-token)
    chown prometheus:prometheus /etc/prometheus/waf-scrape-token
fi
/usr/local/bin/promtool check config /etc/prometheus/prometheus.yml >/dev/null || fail "promtool rejects /etc/prometheus/prometheus.yml."

cat > /etc/systemd/system/prometheus.service <<'UNIT'
[Unit]
Description=Prometheus (WAF Gateway monitoring)
After=network-online.target
Wants=network-online.target

[Service]
User=prometheus
Group=prometheus
ExecStart=/usr/local/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/var/lib/prometheus \
    --storage.tsdb.retention.time=30d --web.listen-address=127.0.0.1:9090 --web.enable-lifecycle
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/prometheus

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now prometheus >/dev/null
systemctl restart prometheus

step "Grafana (apt.grafana.com)"
if [ ! -f /etc/apt/sources.list.d/grafana.list ]; then
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://apt.grafana.com/gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/grafana.gpg
    echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" > /etc/apt/sources.list.d/grafana.list
    apt-get update -qq
fi
apt-get install -y -qq grafana >/dev/null

install -d -m 0755 /etc/systemd/system/grafana-server.service.d
cat > /etc/systemd/system/grafana-server.service.d/waf-gateway.conf <<CONF
[Service]
Environment=PROMETHEUS_URL=http://127.0.0.1:9090
Environment=GF_SERVER_HTTP_ADDR=$GRAFANA_ADDR
Environment=GF_AUTH_ANONYMOUS_ENABLED=false
Environment=GF_USERS_ALLOW_SIGN_UP=false
Environment=GF_ANALYTICS_REPORTING_ENABLED=false
Environment=GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH=/etc/grafana/dashboards/waf-gateway/waf-overview.json
CONF
systemctl daemon-reload
systemctl enable grafana-server >/dev/null
systemctl restart grafana-server
if [ -n "$GRAFANA_PASSWORD" ]; then
    for _ in $(seq 1 30); do curl -fs -o /dev/null http://127.0.0.1:3000/api/health && break; sleep 2; done
    grafana cli --homepath /usr/share/grafana --config /etc/grafana/grafana.ini admin reset-admin-password "$GRAFANA_PASSWORD" >/dev/null \
        || fail "Could not set Grafana's admin password."
fi

step "Done"
note "Prometheus: http://127.0.0.1:9090 (reads ${TARGETS[*]})"
note "Grafana:    http://$GRAFANA_ADDR:3000  user admin; dashboards in the folder 'WAF Gateway'"
[ "$GRAFANA_ADDR" = 127.0.0.1 ] && note "From your PC: ssh -L 3000:127.0.0.1:3000 <this machine>, then open http://127.0.0.1:3000"
