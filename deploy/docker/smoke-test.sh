#!/usr/bin/env bash
# Smoke test of the container image (step 77), as deploy/linux/smoke-test.sh is for the package. Uses its own network,
# volume and containers, and removes them afterwards.
#
#   deploy/docker/smoke-test.sh wafgateway:dev                     the image for this machine's architecture
#   deploy/docker/smoke-test.sh wafgateway:dev linux/arm64         under QEMU emulation (slow: SMOKE_TIMEOUT=600)
#
# Checks: the gateway runs as a non-root user and becomes healthy; the admin UI answers on 127.0.0.1 of the host
# (container mode) and refuses a foreign Host header; the first admin can only be created with the token from the
# log; a request is forwarded to a backend container and an attack is blocked; the data survive a new container on the
# same volume (an update); without container mode the admin port cannot be reached from outside the container.
# Needs docker and curl.
set -euo pipefail

IMAGE="${1:?usage: smoke-test.sh <image> [platform]}"
PLATFORM="${2:-}"
TIMEOUT="${SMOKE_TIMEOUT:-180}"
NAME="waf-smoke-$$"
BACKEND="$NAME-backend"
NETWORK="$NAME-net"
VOLUME="$NAME-data"
HTTP_PORT="${SMOKE_HTTP_PORT:-28080}"
ADMIN_PORT="${SMOKE_ADMIN_PORT:-28900}"
WORK="$(mktemp -d)"
PASSWORD="Smoke-test passphrase $$ for the container"
platform_args=()
[ -z "$PLATFORM" ] || platform_args=(--platform "$PLATFORM")
# Git Bash on Windows: docker gets container paths (/var/lib/...) unchanged; curl keeps its converted local paths.
docker() { MSYS_NO_PATHCONV=1 command docker "$@"; }

cleanup() {
    docker rm -f "$NAME" "$NAME-loopback" "$BACKEND" >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
    docker volume rm "$VOLUME" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    docker logs "$NAME" 2>&1 | tail -n 40 >&2 || true
    exit 1
}

# The admin UI with a cookie jar (antiforgery and the session); a failing curl stops the test with its exit code.
admin() { curl -s --max-time 30 -b "$WORK/cookies" -c "$WORK/cookies" "$@" || fail "curl $* failed (exit $?)."; }

# The gateway with one route to the backend container (only read at the first start: then config.db is the truth).
start() {
    docker run -d --name "$NAME" --network "$NETWORK" ${platform_args[@]+"${platform_args[@]}"} \
        -v "$VOLUME:/var/lib/wafgateway" -p "127.0.0.1:$HTTP_PORT:8080" -p "127.0.0.1:$ADMIN_PORT:8900" \
        -e Gateway__Routes__0__Name=backend \
        -e Gateway__Routes__0__Destinations__0__Scheme=http \
        -e Gateway__Routes__0__Destinations__0__Address="$BACKEND" \
        -e Gateway__Routes__0__Destinations__0__Port=8080 \
        "$IMAGE" >/dev/null
}

wait_healthy() {
    local started=$SECONDS
    until [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null)" = healthy ]; do
        [ "$(docker inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" = true ] || fail "The container stopped."
        [ $((SECONDS - started)) -lt "$TIMEOUT" ] || fail "Not healthy within $TIMEOUT seconds."
        sleep 2
    done
    echo "Healthy after $((SECONDS - started)) s (HEALTHCHECK: wafctl health)."
}

token_of() { sed -n 's/.*name="__RequestVerificationToken" value="\([^"]*\)".*/\1/p' "$1" | head -n 1; }

echo "=== $IMAGE${PLATFORM:+ ($PLATFORM)}"
docker network create "$NETWORK" >/dev/null
docker run -d --name "$BACKEND" --network "$NETWORK" ${platform_args[@]+"${platform_args[@]}"} busybox:stable \
    sh -c 'mkdir -p /www && echo smoke-ok > /www/index.html && exec httpd -f -p 8080 -h /www' >/dev/null
start
wait_healthy

echo '=== Non-root'
user="$(docker inspect -f '{{.Config.User}}' "$NAME")"
[ "$user" = 1654 ] || fail "The image runs as '$user', not as user 1654."
uid="$(docker top "$NAME" -o pid,uid | awk 'NR == 2 { print $2 }')"
[ "$uid" = 1654 ] || fail "The gateway process runs as UID $uid."
echo "Runs as UID $uid."

echo '=== Admin UI on 127.0.0.1 of the host'
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$ADMIN_PORT/healthz")"
[ "$code" = 200 ] || fail "/healthz on 127.0.0.1:$ADMIN_PORT answered $code."
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Host: attacker.example' "http://127.0.0.1:$ADMIN_PORT/account/login")"
[ "$code" = 400 ] || fail "A foreign Host header got $code instead of 400."
echo "/healthz answers; a foreign Host header is refused."

echo '=== First admin with the token from the log'
admin "http://127.0.0.1:$ADMIN_PORT/account/setup" >"$WORK/setup.html"
grep -q 'name="Model.SetupToken"' "$WORK/setup.html" || fail "The setup page does not ask for the token (the connection is not local)."
admin -o "$WORK/wrong.html" --data-urlencode "__RequestVerificationToken=$(token_of "$WORK/setup.html")" --data-urlencode _handler=setup \
    --data-urlencode Model.SetupToken=wrong --data-urlencode Model.UserName=admin \
    --data-urlencode "Model.Password=$PASSWORD" --data-urlencode "Model.ConfirmPassword=$PASSWORD" "http://127.0.0.1:$ADMIN_PORT/account/setup"
! grep -q 'action="account/logout"' "$WORK/wrong.html" || fail "An admin was created with a wrong token."
setup_token="$(docker logs "$NAME" 2>&1 | sed -n 's/.*one-time setup token: \([A-Za-z0-9_-]*\).*/\1/p' | tail -n 1)"
[ -n "$setup_token" ] || fail "No setup token in the log."
admin "http://127.0.0.1:$ADMIN_PORT/account/setup" >"$WORK/setup.html"
admin -L -o "$WORK/created.html" --data-urlencode "__RequestVerificationToken=$(token_of "$WORK/setup.html")" --data-urlencode _handler=setup \
    --data-urlencode "Model.SetupToken=$setup_token" --data-urlencode Model.UserName=admin \
    --data-urlencode "Model.Password=$PASSWORD" --data-urlencode "Model.ConfirmPassword=$PASSWORD" "http://127.0.0.1:$ADMIN_PORT/account/setup"
grep -q 'action="account/logout"' "$WORK/created.html" || fail "The first admin was not created with the token from the log."
echo "Refused with a wrong token; created with the token from the log."

echo '=== Traffic'
body="$(curl -s --max-time 10 "http://127.0.0.1:$HTTP_PORT/")"
[ "$body" = smoke-ok ] || fail "The request was not forwarded to the backend: '$body'."
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://127.0.0.1:$HTTP_PORT/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")"
[ "$code" = 403 ] || fail "An XSS attack got $code instead of 403."
echo "Forwarded to the backend container; an attack is blocked."

echo '=== Update: a new container on the same volume'
docker rm -f "$NAME" >/dev/null
start
wait_healthy
# The log in a file first: with pipefail, grep -q stopping at the first match makes docker logs fail (SIGPIPE).
docker logs "$NAME" >"$WORK/update.log" 2>&1
grep -q 'Running configuration version' "$WORK/update.log" || fail "The configuration of the volume was not used."
! grep -q 'No admin account exists yet' "$WORK/update.log" || fail "The admin account was lost."
admin "http://127.0.0.1:$ADMIN_PORT/account/login" >"$WORK/login.html"
admin -L -o "$WORK/signed-in.html" --data-urlencode "__RequestVerificationToken=$(token_of "$WORK/login.html")" --data-urlencode _handler=login \
    --data-urlencode Model.UserName=admin --data-urlencode "Model.Password=$PASSWORD" "http://127.0.0.1:$ADMIN_PORT/account/login"
grep -q 'action="account/logout"' "$WORK/signed-in.html" || fail "Signing in after the update failed."
[ "$(curl -s --max-time 10 "http://127.0.0.1:$HTTP_PORT/")" = smoke-ok ] || fail "Forwarding stopped after the update."
echo "Configuration, admin account and route kept."

echo '=== Without container mode the admin port stays inside the container'
docker run -d --name "$NAME-loopback" --network "$NETWORK" ${platform_args[@]+"${platform_args[@]}"} \
    -e Gateway__Admin__ContainerMode=false "$IMAGE" >/dev/null
started=$SECONDS
until [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME-loopback")" = healthy ]; do
    [ $((SECONDS - started)) -lt "$TIMEOUT" ] || fail "The loopback-only container did not become healthy."
    sleep 2
done
outside="$(docker run --rm --network "$NETWORK" busybox:stable sh -c "wget -q -T 5 -O - http://$NAME-loopback:8900/healthz >/dev/null 2>&1 && echo reachable || echo closed")"
[ "$outside" = closed ] || fail "The admin port is reachable from another container without container mode."
public="$(docker run --rm --network "$NETWORK" busybox:stable sh -c "wget -q -T 5 -S -O /dev/null http://$NAME-loopback:8080/ 2>&1 | grep -c 'HTTP/' || true")"
[ "$public" -ge 1 ] || fail "The public port of the loopback-only container does not answer."
echo "Healthy inside, the admin port closed from outside, the public port open."

echo 'Smoke test passed.'
