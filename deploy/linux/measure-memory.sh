#!/usr/bin/env bash
# Measures the gateway's memory and throughput on this machine (step 78), for the Raspberry Pi table of
# docs/performance.md: memory after start, idle, and the peak under every load-test scenario, with the requests per
# second. Runs the package in a temporary folder on spare ports (backend 18500, gateway 18080, admin 18900); installs
# nothing, needs no root, and leaves an installed gateway alone.
#
#   deploy/linux/measure-memory.sh <package folder> <waf-loadtest> [idle seconds]
#
#   <package folder>  the unpacked wafgateway-linux-arm64 (or -x64) package
#   <waf-loadtest>    the load-test tool for this machine, built on a PC:
#                       dotnet publish tests/Waf.LoadTests -c Release -r linux-arm64 --self-contained \
#                         -p:PublishSingleFile=true -o loadtest-linux-arm64
#   [idle seconds]    how long the gateway stays idle before the scenarios (default 3600: "idle after 1 hour")
#
# The gateway's data folder goes in the temporary folder: set TMPDIR to measure on a given disk, for example
# TMPDIR=/mnt/ssd/tmp for the SSD.
#
# Writes memory-<board>-<storage>.md and .json in the current folder. Extra waf-loadtest options can be given in
# LOADTEST_OPTIONS, for example LOADTEST_OPTIONS="--concurrency 8 --set DOTNET_GCConserveMemory=5".
set -euo pipefail

PACKAGE="$(cd "${1:?usage: measure-memory.sh <package folder> <waf-loadtest> [idle seconds]}" && pwd)"
LOADTEST="${2:?usage: measure-memory.sh <package folder> <waf-loadtest> [idle seconds]}"
IDLE="${3:-3600}"
[ -x "$PACKAGE/WafGateway" ] || chmod +x "$PACKAGE/WafGateway" "$PACKAGE/wafctl" 2>/dev/null || true
[ -x "$LOADTEST" ] || chmod +x "$LOADTEST"

# The board (a Raspberry Pi names itself in the device tree) and the storage the temporary folder is on.
board="$(tr -d '\0' </proc/device-tree/model 2>/dev/null || true)"
[ -n "$board" ] || board="$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1)"
[ -n "$board" ] || board="$(uname -m)"
source_device="$(findmnt -n -o SOURCE -T "${TMPDIR:-/tmp}" 2>/dev/null || true)"
case "$source_device" in
    /dev/mmcblk*) storage="SD card" ;;
    /dev/nvme*) storage="NVMe SSD" ;;
    /dev/sd*) storage="USB or SATA disk ($(lsblk -dno TRAN,MODEL "/dev/$(lsblk -no PKNAME "$source_device" 2>/dev/null | head -n 1)" 2>/dev/null | xargs || echo unknown))" ;;
    tmpfs) storage="memory (tmpfs)" ;;
    *) storage="${source_device:-unknown}" ;;
esac
memory_total="$(awk '/MemTotal/ { printf "%.1f GB", $2 / 1024 / 1024 }' /proc/meminfo)"
name="$(printf '%s-%s' "$board" "$storage" | tr -cs 'A-Za-z0-9' '-' | sed 's/-*$//' | tr '[:upper:]' '[:lower:]')"

echo "Board: $board ($memory_total, $(nproc) cores)"
echo "Storage of the data folder: $storage"
echo "Idle for $IDLE s before the scenarios; this takes about $((IDLE / 60 + 6)) minutes."

# shellcheck disable=SC2086 # LOADTEST_OPTIONS holds several options on purpose
"$LOADTEST" suite --gateway "$PACKAGE/WafGateway" --idle-seconds "$IDLE" ${LOADTEST_OPTIONS:-} \
    --output "memory-$name.md" --json "memory-$name.json"

echo
echo "Add a row per scenario to the Raspberry Pi table of docs/performance.md:"
echo "| $board | $storage | <scenario> | 32 | <requests/s> | <p50> | <p99> | <peak MB of that scenario> |"
echo "and the memory after start and idle from the memory table above (memory-$name.md, memory-$name.json)."
