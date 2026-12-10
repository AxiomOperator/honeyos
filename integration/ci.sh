#!/usr/bin/env bash
# Start the HoneyOS image exactly as docker-compose.yml would (same hardening),
# check that it is healthy, and attack it with the integration suite.
#
#   integration/ci.sh up      start the container and wait until healthy
#   integration/ci.sh check   smoke assertions (health, dashboard, API, logs)
#   integration/ci.sh test    run integration/run.py from the tools image
#   integration/ci.sh logs    print the container's logs
#   integration/ci.sh down    stop and remove it, and its data
#
# The image must exist already (HONEYOS_IMAGE, default honeyos-ci:latest), and
# for `test` the tools image too (TOOLS_IMAGE, default honeyos-integration).
# Everything else is kept apart from a real install: its own container name,
# compose project, env file and data directory, and loopback-only ports
# (CI_DASHBOARD_PORT / CI_API_PORT, default 7777 / 7778).
set -euo pipefail

cd "$(dirname "$0")/.."

export HONEYOS_IMAGE="${HONEYOS_IMAGE:-honeyos-ci:latest}"
export CI_CONTAINER_NAME="${CI_CONTAINER_NAME:-honeyos-ci}"
export CI_DASHBOARD_PORT="${CI_DASHBOARD_PORT:-7777}"
export CI_API_PORT="${CI_API_PORT:-7778}"
export CI_WORK_DIR="${CI_WORK_DIR:-/tmp/honeyos-ci}"
export CI_ENV_FILE="${CI_ENV_FILE:-$CI_WORK_DIR/ci.env}"
export CI_DATA_DIR="${CI_DATA_DIR:-$CI_WORK_DIR/data}"
PROJECT="${CI_PROJECT:-honeyosci}"
WAIT_SECONDS="${CI_WAIT_SECONDS:-240}"
TOOLS_IMAGE="${TOOLS_IMAGE:-honeyos-integration}"

compose() {
    docker compose -p "$PROJECT" -f docker-compose.yml -f integration/compose.ci.yml "$@"
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

setup_token() {
    grep '^SETUP_TOKEN=' "$CI_ENV_FILE" | tail -n 1 | cut -d= -f2-
}

cmd_up() {
    # Leave the data directory for Docker to create (root-owned), as it is on
    # an install made by install.sh / setup-pi.sh.  start.sh cannot create
    # /data/certs in a /data owned by another host user: compose drops
    # CAP_DAC_OVERRIDE, so root in the container gets no write access there.
    mkdir -p "$CI_WORK_DIR"
    if [ ! -f "$CI_ENV_FILE" ]; then
        {
            echo "SECRET_KEY=$(openssl rand -hex 32)"
            echo "SETUP_TOKEN=${SETUP_TOKEN:-$(openssl rand -hex 16)}"
            echo "DASHBOARD_BIND=127.0.0.1"
        } > "$CI_ENV_FILE"
    fi
    compose up -d --no-build

    echo "Waiting up to ${WAIT_SECONDS}s for $CI_CONTAINER_NAME to become healthy..."
    local status="" waited=0
    while [ "$waited" -lt "$WAIT_SECONDS" ]; do
        status=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
            "$CI_CONTAINER_NAME" 2>/dev/null || echo missing)
        [ "$status" = "healthy" ] && break
        sleep 5
        waited=$((waited + 5))
    done
    if [ "$status" != "healthy" ]; then
        docker logs --tail 80 "$CI_CONTAINER_NAME" >&2 || true
        fail "$CI_CONTAINER_NAME is '$status' after ${WAIT_SECONDS}s"
    fi
    echo "healthy after ~${waited}s"
}

cmd_check() {
    local restarts uid code status_json logs

    restarts=$(docker inspect -f '{{.RestartCount}}' "$CI_CONTAINER_NAME")
    [ "$restarts" = "0" ] || fail "container restarted $restarts time(s)"
    echo "ok: no restarts"

    # start.sh drops root before starting anything: PID 1 must not be root.
    uid=$(docker exec "$CI_CONTAINER_NAME" awk '/^Uid:/ {print $2}' /proc/1/status)
    [ "$uid" != "0" ] || fail "PID 1 runs as root"
    echo "ok: services run as uid $uid"

    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 "https://127.0.0.1:$CI_API_PORT/health")
    [ "$code" = "200" ] || fail "/health returned $code"
    echo "ok: /health 200"

    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 "https://127.0.0.1:$CI_DASHBOARD_PORT/")
    [ "$code" = "200" ] || fail "dashboard returned $code"
    echo "ok: dashboard 200"

    status_json=$(curl -sk --max-time 15 "https://127.0.0.1:$CI_API_PORT/api/auth/status")
    python3 - "$status_json" <<'PY' || fail "/api/auth/status: $status_json"
import json, sys
s = json.loads(sys.argv[1])
assert s["setup_token_required"] is True and s["has_admin"] is False, s
PY
    echo "ok: /api/auth/status says setup is required"

    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 15 "https://127.0.0.1:$CI_API_PORT/api/events")
    [ "$code" = "401" ] || fail "/api/events before setup returned $code, expected 401"
    echo "ok: API refuses requests before setup"

    logs=$(docker logs "$CI_CONTAINER_NAME" 2>&1)
    if grep -nE 'Traceback|\[ERROR\]' <<<"$logs"; then
        fail "errors in the container log (above)"
    fi
    echo "ok: no Traceback or [ERROR] in the log"
}

cmd_test() {
    local ip report_dir
    ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_default\").IPAddress}}" \
        "$CI_CONTAINER_NAME")
    [ -n "$ip" ] || fail "no IP for $CI_CONTAINER_NAME on ${PROJECT}_default"
    report_dir="$CI_WORK_DIR/report"
    mkdir -p "$report_dir"
    # TOOLS_IP pins the attacker's address: throttle blocks are stored in the
    # database, so a re-run from an address an earlier run got blocked would
    # fail checks that should pass.
    docker run --rm --network "${PROJECT}_default" ${TOOLS_IP:+--ip "$TOOLS_IP"} \
        -e TARGET="$ip" -e PORT_MODE=internal \
        -e API_URL="https://$ip:7778" \
        -e SETUP_TOKEN="$(setup_token)" \
        -e ADMIN_PASSWORD="${ADMIN_PASSWORD:-}" \
        -e ONLY="${ONLY:-}" \
        -e REPORT_JSON=/report/integration.json \
        -v "$report_dir:/report" \
        "$TOOLS_IMAGE"
}

cmd_logs() {
    docker logs "$CI_CONTAINER_NAME" 2>&1 || true
}

cmd_down() {
    compose down --remove-orphans -v || true
    # The data directory is owned by the container's service user.
    docker run --rm -v "$CI_WORK_DIR:/w" --entrypoint sh "$HONEYOS_IMAGE" \
        -c 'rm -rf /w/data /w/ci.env /w/report' 2>/dev/null || true
}

case "${1:-}" in
    up) cmd_up ;;
    check) cmd_check ;;
    test) cmd_test ;;
    logs) cmd_logs ;;
    down) cmd_down ;;
    *) echo "usage: $0 up|check|test|logs|down" >&2; exit 2 ;;
esac
