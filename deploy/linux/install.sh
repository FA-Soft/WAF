#!/usr/bin/env bash
# Installs WAF Gateway as a systemd service on Ubuntu (Raspberry Pi: arm64, or x64), or removes it.
#
#   sudo ./install.sh                 install or upgrade, and start the service
#   sudo ./install.sh --ufw           also allow 80/tcp and 443/tcp in UFW
#   sudo ./install.sh --no-start      install or upgrade without starting
#   sudo ./install.sh --memory-max 512M   limit the service's memory (Raspberry Pi); --memory-max none removes it
#   sudo ./install.sh --uninstall     remove the service and program files; keep data and configuration
#   sudo ./install.sh --uninstall --purge   also delete data, configuration and the service user
#
# The service runs as the dedicated system user "wafgateway" (no login, no home folder of its own), with only the
# CAP_NET_BIND_SERVICE capability (ports 80 and 443) and the hardening of wafgateway.service. Data lives in
# /var/lib/wafgateway, optional settings in /etc/wafgateway/appsettings.json, the program in /opt/wafgateway.
#
# Upgrades without interruption: systemd holds the public ports (wafgateway.socket) and keeps them open while the
# service restarts. The new version is copied next to the running one first; the restart then finishes the requests in
# progress, and connections that arrive meanwhile wait and are answered by the new version. The first upgrade from a
# version without wafgateway.socket (and a change of the public ports) has one short interruption.
set -euo pipefail

SERVICE=wafgateway
SERVICE_USER=wafgateway
PREFIX=/opt/wafgateway
DATA_DIR=/var/lib/wafgateway
CONFIG_DIR=/etc/wafgateway
UNIT_FILE=/etc/systemd/system/$SERVICE.service
SOCKET_FILE=/etc/systemd/system/$SERVICE.socket
WAFCTL_LINK=/usr/local/bin/wafctl
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION=install
PURGE=0
START=1
UFW=0
MEMORY_MAX=
MEMORY_DROPIN=/etc/systemd/system/$SERVICE.service.d/memory.conf

step() { printf '==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --source) SOURCE="$(cd "$2" && pwd)"; shift 2 ;;
        --uninstall) ACTION=uninstall; shift ;;
        --purge) PURGE=1; shift ;;
        --no-start) START=0; shift ;;
        --ufw) UFW=1; shift ;;
        --memory-max) MEMORY_MAX="${2:-}"; shift 2 || { printf 'Missing size after --memory-max\n\n' >&2; usage 2; } ;;
        -h|--help) usage 0 ;;
        *) printf 'Unknown option: %s\n\n' "$1" >&2; usage 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || fail "Run the installer as root: sudo $0 $*"
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || fail "systemd is not running on this machine."
[ "$PURGE" -eq 0 ] || [ "$ACTION" = uninstall ] || fail "--purge is only valid with --uninstall."
case "$MEMORY_MAX" in
    ''|none) ;;
    *) printf '%s' "$MEMORY_MAX" | grep -Eq '^[1-9][0-9]*[KMG]?$' \
        || fail "--memory-max takes a size such as 512M or 1G, or none (was: $MEMORY_MAX)." ;;
esac

# The effective Gateway:Endpoints:<name> (built-in appsettings.json, overridden by the one in /etc/wafgateway).
endpoint_setting() {
    local name="$1" value="$2" file found
    for file in "$PREFIX/appsettings.json" "$CONFIG_DIR/appsettings.json"; do
        [ -f "$file" ] || continue
        found="$(tr -d '\r' < "$file" | grep -o "\"$name\"[[:space:]]*:[[:space:]]*[0-9]\+" | grep -o '[0-9]\+$' | tail -n 1 || true)"
        [ -z "$found" ] || value="$found"
    done
    printf '%s' "$value"
}

# The effective Gateway:Endpoints:<name> for a text value (PublicBindAddress).
endpoint_text() {
    local name="$1" value="$2" file found
    for file in "$PREFIX/appsettings.json" "$CONFIG_DIR/appsettings.json"; do
        [ -f "$file" ] || continue
        found="$(tr -d '\r' < "$file" | grep -o "\"$name\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" | sed 's/.*:[[:space:]]*"\([^"]*\)"$/\1/' | tail -n 1 || true)"
        [ -z "$found" ] || value="$found"
    done
    printf '%s' "$value"
}

# The ListenStream= line of wafgateway.socket for port $2 on bind address $1 (* for all interfaces, IPv4 and IPv6).
listen_stream() {
    case "$1" in
        '*') printf 'ListenStream=%s' "$2" ;;
        *:*) printf 'ListenStream=[%s]:%s' "$1" "$2" ;;
        *) printf 'ListenStream=%s:%s' "$1" "$2" ;;
    esac
}

is_active() { systemctl is-active --quiet "$1" 2>/dev/null; }

# Programs (other than the gateway) listening on TCP port $1.
port_listeners() {
    ss -Hltnp "sport = :$1" 2>/dev/null | grep -v '"WafGateway"' || true
}

ufw_rules() {
    local verb="$1" port
    command -v ufw >/dev/null 2>&1 || { warn "UFW is not installed; nothing to $verb."; return; }
    for port in "${@:2}"; do
        if [ "$verb" = allow ]; then
            ufw allow "$port/tcp" comment 'WAF Gateway' >/dev/null
            note "UFW: $port/tcp allowed."
        else
            ufw delete allow "$port/tcp" >/dev/null 2>&1 && note "UFW: rule for $port/tcp removed." || true
        fi
    done
}

# ---------------------------------------------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------------------------------------------
if [ "$ACTION" = uninstall ]; then
    step "Removing WAF Gateway"
    http_port="$(endpoint_setting HttpPort 80)"
    https_port="$(endpoint_setting HttpsPort 443)"
    if [ -f "$UNIT_FILE" ] || [ -f "$SOCKET_FILE" ]; then
        systemctl disable --now "$SERVICE.socket" "$SERVICE" >/dev/null 2>&1 || true
        rm -f "$UNIT_FILE" "$SOCKET_FILE"
        rm -rf "/etc/systemd/system/$SERVICE.service.d"
        systemctl daemon-reload
        note "Service removed."
    fi
    [ "$UFW" -eq 0 ] || ufw_rules delete "$http_port" "$https_port"
    rm -f "$WAFCTL_LINK"
    rm -rf "$PREFIX"
    note "$PREFIX removed."
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$DATA_DIR" "$CONFIG_DIR"
        note "$DATA_DIR and $CONFIG_DIR deleted."
        if id "$SERVICE_USER" >/dev/null 2>&1; then
            userdel "$SERVICE_USER" >/dev/null 2>&1 || warn "Could not remove the user $SERVICE_USER."
            getent group "$SERVICE_USER" >/dev/null 2>&1 && groupdel "$SERVICE_USER" >/dev/null 2>&1 || true
            note "User $SERVICE_USER removed."
        fi
    else
        note "Kept: $DATA_DIR (configuration, accounts, request log, keys) and $CONFIG_DIR. Delete them with --uninstall --purge."
    fi
    step "WAF Gateway is removed."
    exit 0
fi

# ---------------------------------------------------------------------------------------------------------------
# Install or upgrade
# ---------------------------------------------------------------------------------------------------------------
for file in WafGateway wafctl appsettings.json wafgateway.service wafgateway.socket; do
    [ -f "$SOURCE/$file" ] || fail "$file is not in $SOURCE. Run the installer from the extracted package, or pass --source."
done

# The package must match this machine (linux-arm64 on a Raspberry Pi, linux-x64 on a PC or server).
machine="$(uname -m)"
case "$machine" in
    aarch64|arm64) rid=linux-arm64 ;;
    x86_64|amd64) rid=linux-x64 ;;
    *) fail "Unsupported processor architecture: $machine (supported: aarch64, x86_64)." ;;
esac
if [ -f "$SOURCE/PACKAGE" ]; then
    package_rid="$(sed -n 's/^runtime=//p' "$SOURCE/PACKAGE" | tr -d '\r')"
    # WAFGATEWAY_ALLOW_FOREIGN_ARCH=1 is for tests only: an arm64 package on an x64 machine that runs it with QEMU.
    [ "$package_rid" = "$rid" ] || [ "${WAFGATEWAY_ALLOW_FOREIGN_ARCH:-0}" = 1 ] \
        || fail "This package is for $package_rid, but this machine needs $rid."
fi

# An upgrade keeps the running version until the new one is in place (step 7); nothing is stopped before.
if systemctl is-enabled "$SERVICE" >/dev/null 2>&1 || [ -f "$UNIT_FILE" ]; then
    step "Upgrading WAF Gateway in $PREFIX"
else
    step "Installing WAF Gateway in $PREFIX"
fi
# A version that does not start (it crashes and systemd keeps restarting it, or gave up: failed) serves nothing. Stop
# it and its socket unit first, so systemd does not start the old files again while they are swapped; the new version
# then starts as on a new installation.
service_state="$(systemctl show -p ActiveState --value "$SERVICE" 2>/dev/null || true)"
service_restarts="$(systemctl show -p NRestarts --value "$SERVICE" 2>/dev/null || true)"
if [ "$service_state" = failed ] || { [ "$service_state" = activating ] && [ "${service_restarts:-0}" -gt 0 ] 2>/dev/null; }; then
    note "The installed version does not start (it crashed ${service_restarts:-0} times); it is stopped before the upgrade."
    systemctl stop "$SERVICE.socket" "$SERVICE" 2>/dev/null || true
    systemctl reset-failed "$SERVICE" 2>/dev/null || true
fi
service_was_active=0
socket_was_active=0
! is_active "$SERVICE" || service_was_active=1
! is_active "$SERVICE.socket" || socket_was_active=1

# 1. The service user: a system account without login shell.
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin \
        --comment "WAF Gateway" "$SERVICE_USER"
    note "System user $SERVICE_USER created (no login)."
fi

# 2. Program files: owned by root, read-only for the service; replaced as a whole. They are copied next to the
#    running version first; then two renames swap the folders. The running process keeps its own (now renamed) files
#    until the restart in step 7; the old folder is deleted after it.
if [ "$SOURCE" != "$PREFIX" ]; then
    staging="$PREFIX.new"
    rm -rf "$staging"
    mkdir -p "$staging"
    cp -R "$SOURCE/." "$staging/"
    chown -R root:root "$staging"
    find "$staging" -type d -exec chmod 0755 {} +
    find "$staging" -type f -exec chmod 0644 {} +
    chmod 0755 "$staging/WafGateway" "$staging/wafctl" "$staging/install.sh" 2>/dev/null || chmod 0755 "$staging/WafGateway" "$staging/wafctl"
    rm -rf "$PREFIX.old"
    [ ! -d "$PREFIX" ] || mv "$PREFIX" "$PREFIX.old"
    mv "$staging" "$PREFIX"
    note "Program files copied to $PREFIX."
fi

# 3. wafctl on the PATH; run as root it switches to the service user, so files it writes stay the service's.
cat > "$WAFCTL_LINK" <<EOF
#!/bin/sh
# WAF Gateway recovery tool. Run with sudo; it works as the service user $SERVICE_USER on $DATA_DIR.
if [ "\$(id -u)" -eq 0 ]; then
    exec runuser -u $SERVICE_USER -- $PREFIX/wafctl "\$@"
fi
exec $PREFIX/wafctl "\$@"
EOF
chmod 0755 "$WAFCTL_LINK"

# 4. Data and configuration folders (systemd also creates them; existing files are handed to the service user).
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
chmod 0750 "$DATA_DIR"
install -d -m 0750 -o root -g "$SERVICE_USER" "$CONFIG_DIR"
note "Data: $DATA_DIR (only $SERVICE_USER). Settings: $CONFIG_DIR (read-only for the service)."

# 5. The systemd units: the service, and the socket unit that holds the public ports across restarts.
sed "s|@PREFIX@|$PREFIX|g" "$SOURCE/wafgateway.service" > "$UNIT_FILE"
chmod 0644 "$UNIT_FILE"
http_port="$(endpoint_setting HttpPort 80)"
https_port="$(endpoint_setting HttpsPort 443)"
admin_port="$(endpoint_setting AdminPort 8900)"
bind_address="$(endpoint_text PublicBindAddress '*')"
socket_before="$(cat "$SOCKET_FILE" 2>/dev/null || true)"
listen="$(listen_stream "$bind_address" "$http_port")\n$(listen_stream "$bind_address" "$https_port")"
awk -v listen="$listen" '$0 == "@LISTEN@" { print listen; next } { print }' "$SOURCE/wafgateway.socket" > "$SOCKET_FILE"
chmod 0644 "$SOCKET_FILE"
# The ports stay open across the restart only when the running socket unit already listens on the same ones.
socket_changed=1
[ "$socket_was_active" -eq 0 ] || [ "$socket_before" != "$(cat "$SOCKET_FILE")" ] || socket_changed=0

# Memory limit, in a drop-in so upgrades keep it. .NET reads the limit and keeps its heap below it (75%).
if [ "$MEMORY_MAX" = none ]; then
    rm -f "$MEMORY_DROPIN"
    note "Memory limit removed."
elif [ -n "$MEMORY_MAX" ]; then
    mkdir -p "$(dirname "$MEMORY_DROPIN")"
    printf '# Written by install.sh --memory-max.\n[Service]\nMemoryMax=%s\n' "$MEMORY_MAX" > "$MEMORY_DROPIN"
    chmod 0644 "$MEMORY_DROPIN"
    note "Memory limit: $MEMORY_MAX (change with --memory-max, remove with --memory-max none)."
fi
systemctl daemon-reload
systemctl enable "$SERVICE.socket" "$SERVICE" >/dev/null 2>&1
note "Service $SERVICE enabled (starts at boot, restarts after a failure); its public ports are held by $SERVICE.socket."

# 6. Firewall: only on request (--ufw); otherwise a note.
if [ "$UFW" -eq 1 ]; then
    ufw_rules allow "$http_port" "$https_port"
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    note "UFW is active: allow the public ports with: sudo ufw allow $http_port/tcp && sudo ufw allow $https_port/tcp (or run the installer with --ufw)."
fi
note "The admin port $admin_port listens on 127.0.0.1 and ::1 only; never open it in the firewall."

# 7. Start or restart.
#    - The socket unit already holds the same ports: restart the service only. The ports stay open; the old version
#      finishes its requests, new connections wait in the queue and the new version answers them.
#    - Otherwise (a new installation, the first upgrade to socket activation, other public ports): stop what runs,
#      check that no other program holds the ports (nginx, Apache, ...), then start the socket unit and the service.
started=0
if [ "$START" -eq 0 ]; then
    systemctl stop "$SERVICE.socket" "$SERVICE" 2>/dev/null || true
    step "Installed; not started (--no-start). Start it with: sudo systemctl start $SERVICE.socket $SERVICE"
elif [ "$socket_changed" -eq 0 ]; then
    if [ "$service_was_active" -eq 1 ]; then
        note "Restarting with the public ports kept open: requests in progress are finished, new ones wait."
        systemctl restart "$SERVICE" && started=1
    else
        systemctl start "$SERVICE" && started=1
    fi
else
    if [ "$service_was_active" -eq 1 ] || [ "$socket_was_active" -eq 1 ]; then
        note "The public ports move to $SERVICE.socket: a short interruption this once; later upgrades have none."
        systemctl stop "$SERVICE.socket" "$SERVICE" 2>/dev/null || true
    fi
    busy="$(port_listeners "$http_port"; port_listeners "$https_port")"
    if [ -n "$busy" ]; then
        step "Installed, but not started: the public ports are in use"
        printf '%s\n' "$busy"
        note "Stop or move that program (for example a web server you now add as a route), then: sudo systemctl start $SERVICE.socket $SERVICE"
    elif systemctl start "$SERVICE.socket"; then
        # Type=notify: start returns when the listeners are up, or fails when the gateway exits first.
        systemctl start "$SERVICE" && started=1
    else
        warn "The public ports could not be opened by $SERVICE.socket: journalctl -u $SERVICE.socket -n 20 --no-pager"
    fi
fi

if [ "$started" -eq 1 ]; then
    healthy=0
    for _ in $(seq 1 60); do
        # Not running any more (failed, or waiting to restart after a crash): stop waiting.
        [ "$(systemctl show -p SubState --value "$SERVICE")" = running ] || break
        if ! command -v curl >/dev/null 2>&1; then healthy=1; break; fi
        if curl -fs -o /dev/null --max-time 5 "http://127.0.0.1:$admin_port/healthz"; then healthy=1; break; fi
        sleep 1
    done
    if [ "$healthy" -eq 1 ]; then
        step "WAF Gateway is running"
    else
        warn "The service did not start. Its last log lines (more with: journalctl -u $SERVICE -n 100 --no-pager):"
        journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
    fi
elif [ "$START" -eq 1 ] && [ -z "${busy:-}" ]; then
    warn "The service did not start. Its last log lines (more with: journalctl -u $SERVICE -n 100 --no-pager):"
    journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
fi

# The previous version's files: no longer in use once the new version runs (or the service is stopped).
rm -rf "$PREFIX.old"

note "Admin UI (on this machine only): http://localhost:$admin_port - the first visit creates the admin account."
note "From another computer: ssh -L $admin_port:localhost:$admin_port <user>@<this machine>, then open http://localhost:$admin_port."
note "Logs: journalctl -u $SERVICE    Recovery tool: sudo wafctl status"
