#!/usr/bin/env bash
set -euo pipefail

# HoneyOS Installer
# Pulls images from Docker Hub and starts the stack.
# Usage: curl -sSL https://honeyos.io/setup-docker.sh | sudo bash
#
# Environment overrides:
#   HONEYOS_DIR        install directory (default /opt/honeyos)
#   HONEYOS_VERSION    image tag (default latest)
#   DASHBOARD_BIND     host address for the dashboard/API ports (default 0.0.0.0)
#   HONEYOS_ASSUME_YES=1  answer "yes" to prompts (non-interactive installs)

HONEYOS_DIR="${HONEYOS_DIR:-/opt/honeyos}"
IMAGE_PREFIX="honeyos"
TAG="${HONEYOS_VERSION:-latest}"
COMPOSE_STAMP=".docker-compose.yml.sha256"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[HoneyOS]${NC} $*"; }
ok()    { echo -e "${GREEN}[HoneyOS]${NC} $*"; }
warn()  { echo -e "${YELLOW}[HoneyOS]${NC} $*"; }
err()   { echo -e "${RED}[HoneyOS]${NC} $*" >&2; }

# Ask a yes/no question.  Under `curl ... | bash` stdin is the script itself,
# so read the answer from the terminal; with no terminal, only proceed if
# HONEYOS_ASSUME_YES=1.
confirm() {
    local answer=""
    if [ "${HONEYOS_ASSUME_YES:-0}" = "1" ]; then
        return 0
    fi
    if [ -r /dev/tty ] && [ -w /dev/tty ]; then
        read -r -p "$1 [y/N] " answer < /dev/tty || answer=""
    else
        err "$1 -- no terminal to ask on; set HONEYOS_ASSUME_YES=1 to proceed."
        return 1
    fi
    [[ "$answer" =~ ^[Yy]$ ]]
}

sha256_of() {
    if command -v sha256sum &>/dev/null; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

# -------------------------------------------------------------------
# Pre-flight checks
# -------------------------------------------------------------------
check_deps() {
    local missing=()
    for cmd in docker; do
        if ! command -v "$cmd" &>/dev/null; then
            missing+=("$cmd")
        fi
    done
    if [ ${#missing[@]} -gt 0 ]; then
        err "Missing required tools: ${missing[*]}"
        err "Install Docker: https://docs.docker.com/engine/install/"
        exit 1
    fi

    # Require Docker Compose V2 plugin (docker-compose v1 has known bugs with modern Docker)
    if docker compose version &>/dev/null; then
        COMPOSE="docker compose"
    else
        err "Docker Compose V2 plugin not found."
        err "Install it:  apt-get install docker-compose-plugin"
        err "Or see:      https://docs.docker.com/compose/install/"
        exit 1
    fi
}

# -------------------------------------------------------------------
# Setup
# -------------------------------------------------------------------
setup_dir() {
    info "Setting up HoneyOS in ${HONEYOS_DIR}"
    mkdir -p "$HONEYOS_DIR"
    mkdir -p "$HONEYOS_DIR/data"
    mkdir -p "$HONEYOS_DIR/data/certs"
    cd "$HONEYOS_DIR"
}

generate_secret() {
    # Portable random secret generation
    if command -v openssl &>/dev/null; then
        openssl rand -hex "${1:-32}"
    else
        head -c "${1:-32}" /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

write_env() {
    if [ -f .env ]; then
        warn ".env already exists, keeping existing configuration"
        return
    fi

    local secret setup_token
    secret=$(generate_secret 32)
    setup_token=$(generate_secret 16)

    info "Generating .env configuration"
    cat > .env <<EOF
# HoneyOS Configuration
# All options: https://github.com/AxiomOperator/honeyos/blob/main/.env.example
FLASK_ENV=production
SECRET_KEY=${secret}
DEBUG=false
DATABASE_URL=sqlite:////data/honeyos.db
NETWORK_INTERFACE=eth0
LOG_LEVEL=INFO

# One-time token that unlocks creating the admin password on first visit.
# It stops working once the password is set.
SETUP_TOKEN=${setup_token}

# Host address the dashboard (7777) and API (7778) listen on. 0.0.0.0 = every
# interface; a management IP or 127.0.0.1 keeps them off the honeypot network.
DASHBOARD_BIND=${DASHBOARD_BIND:-0.0.0.0}

# TLS Configuration (default is self-signed HTTPS)
# For plain HTTP:    TLS_CERT=off
# For custom certs:  TLS_CERT=/data/certs/dashboard.pem  TLS_KEY=/data/certs/dashboard.key
TLS_CERT=internal
TLS_KEY=

# Alert Configuration (optional -- fill in to enable)
# SMTP_HOST=
# SMTP_PORT=587
# SMTP_USERNAME=
# SMTP_PASSWORD=
# SMTP_FROM_ADDRESS=honeyos@localhost
# SLACK_WEBHOOK_URL=
EOF
    chmod 600 .env
}

render_compose() {
    cat <<EOF
# Written by the HoneyOS installer. If you edit this file, the installer
# leaves it alone and writes its new version to docker-compose.yml.new.
services:
  honeyos:
    image: ${IMAGE_PREFIX}/honeyos:${TAG}
    container_name: honeyos
    restart: unless-stopped
    ports:
      - "\${DASHBOARD_BIND:-0.0.0.0}:7777:7777"
      - "\${DASHBOARD_BIND:-0.0.0.0}:7778:7778"
      - "7779:7779"
      - "22:2222"
      - "80:8080"
      - "443:8443"
      - "23:2323"
      - "21:2121"
      - "3306:3307"
      - "5432:5433"
      - "53:5353/udp"
      - "53:5353/tcp"
      - "445:4450"
      - "3389:3390"
      - "40000-40049:40000-40049"
    volumes:
      - ./data:/data
    env_file:
      - .env
    environment:
      - DATABASE_URL=sqlite:////data/honeyos.db
      - TLS_CERT=\${TLS_CERT:-internal}
      - TLS_KEY=\${TLS_KEY:-}
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - FOWNER
      - SETUID
      - SETGID
    security_opt:
      - no-new-privileges:true
    mem_limit: \${HONEYOS_MEM_LIMIT:-1g}
    pids_limit: 512
    stop_grace_period: 30s
EOF
}

# The file earlier installers wrote (unstamped).  An exact match is unedited
# and safe to replace, so existing installs get the hardened template.
render_legacy_compose() {
    cat <<EOF
services:
  honeyos:
    image: ${IMAGE_PREFIX}/honeyos:${TAG}
    container_name: honeyos
    restart: unless-stopped
    ports:
      - "7777:7777"
      - "7778:7778"
      - "7779:7779"
      - "22:2222"
      - "80:8080"
      - "443:8443"
      - "23:2323"
      - "21:2121"
      - "3306:3307"
      - "5432:5433"
      - "53:5353/udp"
      - "53:5353/tcp"
      - "445:4450"
      - "3389:3390"
      - "40000-40049:40000-40049"
    volumes:
      - ./data:/data
    env_file:
      - .env
    environment:
      - DATABASE_URL=sqlite:////data/honeyos.db
      - TLS_CERT=\${TLS_CERT:-internal}
      - TLS_KEY=\${TLS_KEY:-}
EOF
}

write_compose() {
    local new=docker-compose.yml.new
    render_compose > "$new"

    if [ -f docker-compose.yml ]; then
        local current stamp=""
        current=$(sha256_of docker-compose.yml)
        [ -f "$COMPOSE_STAMP" ] && stamp=$(cat "$COMPOSE_STAMP")
        if [ -z "$stamp" ]; then
            render_legacy_compose > "$new.legacy"
            if [ "$current" = "$(sha256_of "$new.legacy")" ]; then
                stamp="$current"
            fi
            rm -f "$new.legacy"
        fi
        if [ "$current" = "$(sha256_of "$new")" ]; then
            rm -f "$new"
            sha256_of docker-compose.yml > "$COMPOSE_STAMP"
            info "docker-compose.yml is up to date"
            return
        fi
        if [ "$current" != "$stamp" ]; then
            warn "docker-compose.yml has local edits (or predates this installer); keeping it."
            warn "The installer's version is in ${HONEYOS_DIR}/${new} -- compare and merge:"
            warn "  diff ${HONEYOS_DIR}/docker-compose.yml ${HONEYOS_DIR}/${new}"
            return
        fi
        info "Updating docker-compose.yml"
    else
        info "Writing docker-compose.yml"
    fi
    mv "$new" docker-compose.yml
    sha256_of docker-compose.yml > "$COMPOSE_STAMP"
}

# -------------------------------------------------------------------
# Pull & run
# -------------------------------------------------------------------
pull_images() {
    info "Pulling images (${TAG})..."
    $COMPOSE pull
}

start_stack() {
    info "Starting HoneyOS..."
    $COMPOSE up -d --force-recreate
}

wait_healthy() {
    info "Waiting for services to become healthy..."
    local retries=60 status=""
    while [ $retries -gt 0 ]; do
        status=$(docker inspect --format='{{.State.Health.Status}}' honeyos 2>/dev/null || true)
        if [ "$status" = "healthy" ]; then
            return 0
        fi
        retries=$((retries - 1))
        sleep 2
    done
    return 1
}

# -------------------------------------------------------------------
# Port conflict check
# -------------------------------------------------------------------
check_ports() {
    local ports=(21 22 23 53 80 443 445 3306 3389 5432 7777 7778 7779)
    local p
    for p in $(seq 40000 40049); do ports+=("$p"); done

    local listening
    listening=$(ss -tulnH 2>/dev/null || netstat -tuln 2>/dev/null || true)

    local conflicts=()
    for port in "${ports[@]}"; do
        if grep -Eq "[:.]${port}[[:space:]]" <<< "$listening"; then
            conflicts+=("$port")
        fi
    done
    if [ ${#conflicts[@]} -gt 0 ]; then
        # A running HoneyOS holds its own ports; that is not a conflict.
        if docker inspect honeyos &>/dev/null; then
            info "Existing HoneyOS container found; it will be recreated."
            return
        fi
        warn "Ports already in use: ${conflicts[*]}"
        warn "HoneyOS needs these ports for honeypot services."
        warn "Stop conflicting services or edit docker-compose.yml to change port mappings."
        if [[ " ${conflicts[*]} " == *" 22 "* ]]; then
            warn "Port 22: move the host's real sshd to another port first, or you will lose SSH access to this machine."
        fi
        if [[ " ${conflicts[*]} " == *" 53 "* ]]; then
            warn "Port 53: see README Troubleshooting section to disable systemd-resolved stub listener."
        fi
        echo ""
        if ! confirm "Continue anyway?"; then
            err "Aborted."
            exit 1
        fi
    fi
}

show_setup_token() {
    local token=""
    if grep -q '^SETUP_TOKEN=.' .env 2>/dev/null; then
        token=$(grep '^SETUP_TOKEN=' .env | tail -n 1 | cut -d= -f2-)
    else
        token=$($COMPOSE logs honeyos 2>/dev/null | grep -i 'setup token:' | tail -n 1 \
                | sed -E 's/.*setup token: *//' || true)
    fi
    if [ -n "$token" ]; then
        echo -e "  Setup token: ${YELLOW}${token}${NC}"
        echo -e "               Enter it on the dashboard to create the admin password"
        echo -e "               (only needed once; ignored after setup)."
    fi
}

# -------------------------------------------------------------------
# Main
# -------------------------------------------------------------------
main() {
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║          ${GREEN}HoneyOS Installer${CYAN}               ║${NC}"
    echo -e "${CYAN}║  ${NC}Network Deception & Intrusion Detection${CYAN} ║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════╝${NC}"
    echo ""

    check_deps
    setup_dir
    write_env
    write_compose
    check_ports
    pull_images
    start_stack

    echo ""
    if wait_healthy; then
        ok "HoneyOS is running!"
    else
        warn "HoneyOS did not report healthy yet. Check: cd ${HONEYOS_DIR} && docker compose logs -f"
    fi

    local host
    host=$(hostname -I 2>/dev/null | awk '{print $1}')
    local bind
    bind=$(grep -E '^DASHBOARD_BIND=' .env 2>/dev/null | tail -n 1 | cut -d= -f2-)
    if [ -n "$bind" ] && [ "$bind" != "0.0.0.0" ]; then
        host="$bind"
    fi
    host="${host:-localhost}"

    echo ""
    echo -e "  Dashboard:  ${GREEN}https://${host}:7777${NC}"
    show_setup_token
    echo -e "  Webhook:    ${GREEN}http://$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'localhost'):7779${NC}  (canarytokens)"
    echo -e "  Config:     ${CYAN}${HONEYOS_DIR}/.env${NC}"
    echo ""
    echo -e "  TLS:        Self-signed certificate (accept browser warning)"
    echo -e "              Custom certs: place in ${CYAN}${HONEYOS_DIR}/data/certs/${NC} and update .env"
    echo ""
    echo -e "  Honeypots listening on ports: ${YELLOW}22 (SSH)  80 (HTTP)  443 (HTTPS)  23 (Telnet)  21 (FTP)  3306 (MySQL)  5432 (PostgreSQL)  53 (DNS)  445 (SMB)  3389 (RDP)${NC}"
    echo ""
    echo -e "  Manage:     ${CYAN}cd ${HONEYOS_DIR} && docker compose logs -f${NC}"
    echo -e "  Stop:       ${CYAN}cd ${HONEYOS_DIR} && docker compose down${NC}"
    # update.sh backs up the database, pulls, waits for health and rolls back on failure.
    echo -e "  Update:     ${CYAN}curl -sSL https://raw.githubusercontent.com/AxiomOperator/honeyos/main/bin/update.sh | sudo HONEYOS_DIR=${HONEYOS_DIR} bash${NC}"
    echo ""
}

main "$@"
