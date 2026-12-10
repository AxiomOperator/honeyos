#!/bin/bash
# HoneyOS Raspberry Pi Setup Script
# Run this on a fresh Raspberry Pi OS Lite installation
# Usage: curl -sSL https://raw.githubusercontent.com/AxiomOperator/honeyos/main/bin/setup-pi.sh | sudo bash
#
# Environment overrides:
#   HONEYOS_DIR=/opt/honeyos   where to check out HoneyOS
#   HONEYOS_HOSTNAME=nas01     rename the Pi (default: keep its hostname). Pick
#                              something that blends in on your network; never
#                              a name that says "honeypot".
#   HONEYOS_MDNS=1             install avahi so the Pi answers to <hostname>.local
#                              (off by default: mDNS announces the device)
#   HONEYOS_ASSUME_YES=1       answer "yes" to prompts
#
# Update an existing install (backup, pull, rebuild, health check, rollback):
#   sudo bash /opt/honeyos/bin/setup-pi.sh --update

set -euo pipefail

REPO_URL="https://github.com/AxiomOperator/honeyos.git"
INSTALL_DIR="${HONEYOS_DIR:-/opt/honeyos}"

echo "============================================"
echo "  HoneyOS - Raspberry Pi Setup"
echo "  Network Deception & Intrusion Detection"
echo "============================================"
echo ""

# Ask a yes/no question on the terminal (stdin is this script under curl | bash).
confirm() {
    local answer=""
    if [ "${HONEYOS_ASSUME_YES:-0}" = "1" ]; then
        return 0
    fi
    if [ -r /dev/tty ] && [ -w /dev/tty ]; then
        read -r -p "$1 [y/N] " answer < /dev/tty || answer=""
    else
        echo "$1 -- no terminal to ask on; set HONEYOS_ASSUME_YES=1 to proceed." >&2
        return 1
    fi
    [[ "$answer" =~ ^[Yy]$ ]]
}

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "Please run as root: curl -sSL <url> | sudo bash   (or: sudo bash setup-pi.sh)"
    exit 1
fi

if [ "${1:-}" = "--update" ]; then
    [ -f "$INSTALL_DIR/bin/update.sh" ] \
        || { echo "No HoneyOS install with bin/update.sh in $INSTALL_DIR" >&2; exit 1; }
    exec env HONEYOS_DIR="$INSTALL_DIR" bash "$INSTALL_DIR/bin/update.sh"
fi

# Check architecture
ARCH=$(uname -m)
if [[ "$ARCH" != "aarch64" && "$ARCH" != "armv7l" ]]; then
    echo "Warning: This script is designed for Raspberry Pi (ARM). Detected: $ARCH"
    confirm "Continue anyway?" || exit 1
fi

# Refuse before changing anything if the install directory holds something
# other than a git checkout -- e.g. a bin/install.sh install, whose data/
# directory is the only copy of everything HoneyOS has captured.
if [ -d "$INSTALL_DIR" ] && [ ! -d "$INSTALL_DIR/.git" ] \
    && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
    echo "ERROR: $INSTALL_DIR exists and is not a HoneyOS git checkout" >&2
    echo "(it may be an install made with bin/install.sh, which this script would replace)." >&2
    echo "Nothing was changed. Either keep using that install, or move it aside" >&2
    echo "(keeping its data/ directory) and run this script again, or set HONEYOS_DIR." >&2
    exit 1
fi

echo "[1/6] Updating system packages..."
apt-get update -qq
apt-get upgrade -y -qq

echo "[2/6] Installing Docker..."
if ! command -v docker &> /dev/null; then
    curl -fsSL https://get.docker.com | sh
    usermod -aG docker pi 2>/dev/null || usermod -aG docker "${SUDO_USER:-}" 2>/dev/null || true
else
    echo "Docker already installed"
fi

echo "[3/6] Installing Docker Compose..."
if ! docker compose version &> /dev/null; then
    apt-get install -y -qq docker-compose-plugin
else
    echo "Docker Compose already installed"
fi

echo "[4/6] Hostname and discovery..."
if [ -n "${HONEYOS_HOSTNAME:-}" ]; then
    hostnamectl set-hostname "$HONEYOS_HOSTNAME"
    sed -i "s/127\.0\.1\.1.*/127.0.1.1\t${HONEYOS_HOSTNAME}/" /etc/hosts
    echo "Hostname set to $HONEYOS_HOSTNAME"
else
    echo "Keeping hostname $(hostname) (set HONEYOS_HOSTNAME to change it)"
fi
if hostname | grep -qi -e honey -e honeypot; then
    echo "WARNING: the hostname '$(hostname)' gives the honeypot away to anyone"
    echo "         watching DHCP, mDNS or NetBIOS. Re-run with e.g. HONEYOS_HOSTNAME=nas01."
fi
if [ "${HONEYOS_MDNS:-0}" = "1" ]; then
    apt-get install -y -qq avahi-daemon
    echo "mDNS enabled: $(hostname).local"
fi

echo "[5/6] Installing HoneyOS..."
command -v git &> /dev/null || apt-get install -y -qq git
if [ -d "$INSTALL_DIR/.git" ]; then
    git -C "$INSTALL_DIR" pull --ff-only
else
    git clone "$REPO_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"

# Setup environment
if [ ! -f .env ]; then
    cp .env.example .env
    # Generate a random secret key
    SECRET=$(openssl rand -hex 32)
    sed -i "s/change-this-to-a-random-secret-key/$SECRET/" .env
    # One-time token for creating the admin password on first visit
    echo "SETUP_TOKEN=$(openssl rand -hex 16)" >> .env
    # Set default network interface
    DEFAULT_IF=$(ip route | awk '/^default/ {print $5; exit}')
    sed -i "s/^# NETWORK_INTERFACE=eth0/NETWORK_INTERFACE=${DEFAULT_IF:-eth0}/" .env
    chmod 600 .env
fi

# The SSH honeypot takes port 22: the Pi's own sshd has to move first.
if ss -tlnH 2>/dev/null | grep -Eq '[:.]22[[:space:]]'; then
    echo ""
    echo "WARNING: something (probably the Pi's own sshd) already listens on port 22,"
    echo "         which the SSH honeypot needs. Move sshd to another port, e.g."
    echo "         'Port 2200' in /etc/ssh/sshd_config, then: systemctl restart ssh"
    confirm "Start HoneyOS anyway (its SSH honeypot will fail to bind)?" || exit 1
fi

echo "[6/6] Creating systemd service..."
cat > /etc/systemd/system/honeyos.service << SYSTEMD
[Unit]
Description=HoneyOS - Network Deception System
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${INSTALL_DIR}
ExecStart=/usr/bin/docker compose up -d
ExecStop=/usr/bin/docker compose down
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
SYSTEMD

systemctl daemon-reload
systemctl enable honeyos.service

# Start HoneyOS
echo ""
echo "Starting HoneyOS..."
docker compose up -d --build

# Don't report success until the container says it is healthy: a container
# that crash-loops still counts as "started" for `docker compose up -d`.
echo "Waiting for HoneyOS to become healthy (first start on a Pi can take a few minutes)..."
status=""
for _ in $(seq 1 60); do
    status=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' honeyos 2>/dev/null || true)
    [ "$status" = "healthy" ] && break
    sleep 5
done
if [ "$status" != "healthy" ]; then
    echo ""
    echo "ERROR: HoneyOS did not become healthy (status: ${status:-unknown})." >&2
    echo "Last log lines:" >&2
    docker logs --tail 30 honeyos >&2 || true
    echo "" >&2
    echo "More: cd ${INSTALL_DIR} && docker compose logs -f" >&2
    exit 1
fi

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
TOKEN=$(grep '^SETUP_TOKEN=' .env | tail -n 1 | cut -d= -f2- || true)

echo ""
echo "============================================"
echo "  HoneyOS Setup Complete!"
echo "============================================"
echo ""
echo "  Dashboard:  https://${IP:-<this-pi>}:7777"
if [ -n "$TOKEN" ]; then
    echo "  Setup token: $TOKEN"
    echo "              (enter it on the dashboard to create the admin password)"
fi
echo "  TLS:        Self-signed certificate (accept browser warning)"
echo ""
echo "  Honeypot ports active (standard ports):"
echo "    SSH:    22"
echo "    HTTP:   80"
echo "    HTTPS:  443"
echo "    Telnet: 23"
echo "    FTP:    21"
echo "    MySQL:      3306"
echo "    PostgreSQL: 5432"
echo "    DNS:    53"
echo "    SMB:    445"
echo "    RDP:    3389"
echo ""
echo "  To view logs: cd ${INSTALL_DIR} && docker compose logs -f"
echo "  To stop:      cd ${INSTALL_DIR} && docker compose down"
echo "============================================"
