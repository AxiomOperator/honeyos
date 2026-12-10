#!/bin/bash
# HoneyOS container entrypoint: Caddy (TLS) in front of gunicorn and Next.js.
#
# Runs the three processes under a small supervisor: if any of them exits,
# the others are stopped and the container exits non-zero, so the restart
# policy brings everything back instead of leaving a half-dead container
# that still reports "running".
set -euo pipefail

APP_USER=honeyos

# ── Drop root ─────────────────────────────────────────────────────────
# Started as root only to hand /data to the service user: it is a host
# bind mount, and installs from older versions created it root-owned.
if [ "$(id -u)" = "0" ]; then
    # Root here has CAP_CHOWN but not CAP_DAC_OVERRIDE, so it can't write
    # into a /data owned by some other host user: take ownership of the
    # directory itself first, and create anything inside it after dropping.
    chown "$APP_USER:$APP_USER" /data
    find /data \! -user "$APP_USER" -exec chown "$APP_USER:$APP_USER" {} + 2>/dev/null || true
    # No --bounding-set here: dropping it needs CAP_SETPCAP, which compose
    # drops, and the container then crash-loops.  It isn't needed: switching
    # to a non-root uid clears every effective and permitted capability, and
    # no-new-privileges stops them being regained.
    #
    # Host-sensor mode (docker-compose.host-sensor.yml) sets
    # HONEYOS_AMBIENT_CAPS so the service user keeps NET_RAW (ICMP/ARP
    # sensor) and NET_BIND_SERVICE (standard ports without port mapping).
    # Only those two are ever granted, whatever the variable says.
    caps=()
    IFS=',' read -r -a wanted <<< "${HONEYOS_AMBIENT_CAPS:-}"
    for cap in "${wanted[@]}"; do
        cap=$(echo "$cap" | tr '[:upper:]' '[:lower:]' | tr -d ' ')
        case "$cap" in
            net_raw|net_bind_service) caps+=("+$cap") ;;
            "") ;;
            *) echo "WARNING: ignoring capability '$cap' in HONEYOS_AMBIENT_CAPS" >&2 ;;
        esac
    done
    capset="-all"
    if [ "${#caps[@]}" -gt 0 ]; then
        capset="-all,$(IFS=','; echo "${caps[*]}")"
    fi
    exec setpriv --reuid="$APP_USER" --regid="$APP_USER" --init-groups \
        --inh-caps="$capset" --ambient-caps="$capset" "$0" "$@"
fi

# setpriv keeps root's environment, so HOME still points at /root, which
# this user can't write (gunicorn's control socket lives under $HOME).
export HOME=/tmp

if ! mkdir -p /data/certs 2>/dev/null || [ ! -w /data ]; then
    echo "ERROR: /data is not writable by the $APP_USER user (uid $(id -u))." >&2
    echo "       On the host: sudo chown -R $(id -u):$(id -g) <install dir>/data" >&2
    exit 1
fi

# ── Generate Caddyfile based on TLS config ───────────────────────────
TLS_CERT="${TLS_CERT:-internal}"
TLS_KEY="${TLS_KEY:-}"
# Subject of the generated certificate.  Deliberately bland: a "HoneyOS"
# subject would tell any scanner what this box is.
TLS_CERT_CN="${TLS_CERT_CN:-localhost}"
CERT_DIR="/data/certs"
SELF_CERT="$CERT_DIR/selfsigned.pem"
SELF_KEY="$CERT_DIR/selfsigned.key"
CADDYFILE=/tmp/Caddyfile

write_caddyfile() {  # $1 = tls directive line, or empty for plain HTTP
    {
        printf '{\n\tadmin off\n\tpersist_config off\n}\n'
        for pair in "7777 3000" "7778 8000"; do
            set -- "$1" $pair
            printf ':%s {\n' "$2"
            [ -n "$1" ] && printf '\t%s\n' "$1"
            printf '\treverse_proxy 127.0.0.1:%s\n}\n' "$3"
        done
    } > "$CADDYFILE"
}

make_selfsigned() {
    # Regenerate certificates from older versions, whose subject named HoneyOS.
    if [ -f "$SELF_CERT" ] && [ -f "$SELF_KEY" ] \
        && ! openssl x509 -noout -subject -in "$SELF_CERT" | grep -qi honeyos; then
        return
    fi
    openssl req -x509 -newkey rsa:2048 \
        -keyout "$SELF_KEY" -out "$SELF_CERT" \
        -days 3650 -nodes \
        -subj "/CN=${TLS_CERT_CN}" \
        -addext "subjectAltName=DNS:${TLS_CERT_CN},DNS:localhost,IP:127.0.0.1" 2>/dev/null
    chmod 600 "$SELF_KEY"
}

case "$TLS_CERT" in
    off|"")
        write_caddyfile ""
        ;;
    internal)
        make_selfsigned
        write_caddyfile "tls $SELF_CERT $SELF_KEY"
        ;;
    *)
        if [ -f "$TLS_CERT" ] && [ -n "$TLS_KEY" ] && [ -f "$TLS_KEY" ]; then
            write_caddyfile "tls $TLS_CERT $TLS_KEY"
        else
            # Automatic (ACME) certificates are not supported: the challenge
            # ports 80/443 belong to the HTTP/HTTPS honeypots.
            echo "WARNING: TLS_CERT='$TLS_CERT' is not 'off', 'internal' or a" \
                 "certificate file with TLS_KEY set; using a self-signed certificate." >&2
            make_selfsigned
            write_caddyfile "tls $SELF_CERT $SELF_KEY"
        fi
        ;;
esac

# ── Start services ───────────────────────────────────────────────────
pids=()

cd /app/backend
/app/venv/bin/gunicorn --bind 127.0.0.1:8000 --worker-class gthread \
    --workers 1 --threads 16 --timeout 120 --graceful-timeout 20 \
    --access-logfile - app:app &
pids+=($!)

cd /app/frontend
HOSTNAME=127.0.0.1 PORT=3000 node server.js &
pids+=($!)

caddy run --config "$CADDYFILE" --adapter caddyfile &
pids+=($!)

stop_all() {
    kill -TERM "${pids[@]}" 2>/dev/null || true
    wait || true
}

trap 'stop_all; exit 0' TERM INT

# Wait for the first process to exit, whichever it is.
set +e
wait -n
status=$?
set -e
echo "A HoneyOS process exited (status $status); stopping the container." >&2
stop_all
exit $(( status == 0 ? 1 : status ))
