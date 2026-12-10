# HoneyOS

**Network Deception & Intrusion Detection System**

HoneyOS deploys silent decoy devices on your local network to detect internal threats, catch attackers during lateral movement, and record malicious activities — with zero false positives.

An open-source, self-hosted alternative to commercial honeypot appliances. No cloud. No accounts. No cost.

---

## What It Does

When an attacker compromises a device on your network, they scan for other targets — file servers, databases, admin panels. HoneyOS creates convincing fake versions of these services that no legitimate user would ever touch. Any interaction is an immediate indicator of compromise.

**Supported Protocols**: SSH, HTTP, HTTPS, Telnet, FTP, MySQL, PostgreSQL, DNS, SMB, RDP

**Key Capabilities**:
- Catches ransomware, lateral movement, and insider threats
- Alerts the first time any internal machine touches the honeypot, and groups activity into incidents
- Records attacker keystrokes and commands (HackerCam), and captures passwords and NetNTLM hashes (SSH, Telnet, FTP, SMB, RDP including NLA, databases)
- Tripwires on unused ports, port-scan and (optionally) ping-sweep detection
- Device personas (NAS, Windows file server, printer, Linux server) keep every banner consistent
- Breadcrumbs: fake credentials to plant on real machines, so a theft names the machine it came from
- Alerts via email, Slack, webhooks, ntfy, Microsoft Teams, Discord or Pushover; forwards events to a SIEM (syslog/CEF/JSON)
- Several sensors can report to one central dashboard
- Monitors WAN ports for newly exposed services
- Zero false positives — no real services, no real users

## Quick Start

### Docker (any Linux host)

```bash
git clone https://github.com/AxiomOperator/honeyos.git
cd honeyos
make setup    # creates .env from template
make prod     # builds and starts everything
```

Open `https://localhost:7777` in your browser (accept the self-signed certificate warning).

### Raspberry Pi

```bash
curl -sSL https://raw.githubusercontent.com/AxiomOperator/honeyos/main/bin/setup-pi.sh | sudo bash
```

Access at `https://<pi-address>:7777` after setup completes (accept the self-signed certificate warning). The script keeps the Pi's hostname unless you set `HONEYOS_HOSTNAME`; pick something believable such as `nas01`, not `honeyos`.

### First-run setup

The dashboard and API refuse every request until an admin password is set. To set one you need the one-time **setup token**, which only someone with access to the host can read:

```bash
docker compose logs honeyos | grep "setup token"   # or: make setup-token
```

Enter it with your new password on the setup screen. You can also choose the token yourself with `SETUP_TOKEN` in `.env`. It stops working once the password is set.

The dashboard (7777) and API (7778) listen on every interface by default so a headless box can be managed from another machine. Attackers on the same network can reach them too, so where you can, set `DASHBOARD_BIND` in `.env` to a management interface address or `127.0.0.1`.

## Architecture

```
┌──────────────────────────────────────────────────┐
│                    Your Network                  │
│                                                  │
│  ┌──────────┐  ┌─────────┐  ┌─────────┐          │
│  │ Attacker │  │ Devices │  │  Users  │          │
│  └────┬─────┘  └─────────┘  └─────────┘          │
│       │                                          │
│       ▼                                          │
│  ┌────────────────────────────────────────────┐  │
│  │              HoneyOS                       │  │
│  │                                            │  │
│  │  ┌──────┐ ┌──────┐ ┌────────┐ ┌─────┐      │  │
│  │  │ SSH  │ │ HTTP │ │ Telnet │ │ FTP │ ...  │  │
│  │  │:2222 │ │:8080 │ │ :2323  │ │:2121│      │  │
│  │  └──┬───┘ └──┬───┘ └───┬────┘ └──┬──┘      │  │
│  │     └────┬───┴────┬────┘         │         │  │
│  │          ▼        ▼              ▼         │  │
│  │  ┌─────────────────────────────────┐       │  │
│  │  │     Event Processor             │       │  │
│  │  │  → Session Recording            │       │  │
│  │  │  → Alert Engine                 │       │  │
│  │  │  → SQLite Database              │       │  │
│  │  └─────────────────────────────────┘       │  │
│  │          │                                 │  │
│  │          ▼                                 │  │
│  │  ┌─────────────┐  ┌─────────────────┐      │  │
│  │  │  Dashboard  │  │    Alerts       │      │  │
│  │  │  :7777      │  │ Email/Slack/etc │      │  │
│  │  └─────────────┘  └─────────────────┘      │  │
│  └────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────┘
```

## Dashboard

The web dashboard at port 7777 provides:

- **Incidents** — activity grouped per attacker, with acknowledge/close and notes
- **Real-time event feed** — live stream of all honeypot interactions
- **Session replay** — watch attacker keystrokes in a terminal player
- **Breadcrumbs** — generate lures to plant and see which one was used
- **Threat analytics** — top attackers, protocol breakdown, timeline charts
- **Honeypot management** — enable/disable services, configure ports
- **Alert configuration** — email, Slack, webhook, ntfy, Teams, Discord, Pushover
- **Settings** — two-factor login, SIEM forwarding, sensors, backups, system info
- **WAN monitoring** — scan and track public-facing open ports

## Configuration

Copy `.env.example` to `.env` and customize. See [Environment Variables](#environment-variables) for the full list of options and their defaults.

## Environment Variables

All settings are configured via environment variables in `.env`. Copy `.env.example` to get started.

| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | `honeyos-default-secret-change-me` | Flask secret key. Generate with `openssl rand -hex 32` |
| `DEBUG` | `false` | Enable Flask debug mode |
| `READ_ONLY` | `false` | Lock dashboard to read-only mode. Login/logout still works; manage honeypots via `*_HONEYPOT_ENABLED` env vars instead |
| `READ_ONLY_PASSWORD` | *(empty)* | When `READ_ONLY` is true, display this password on the login screen so visitors can log in |
| `SETUP_TOKEN` | *(random, printed to the log)* | One-time token required to create the admin password |
| `DASHBOARD_BIND` | `0.0.0.0` | Host address ports 7777/7778 are published on. Use a management address or `127.0.0.1` to hide the dashboard from the LAN |
| `CORS_ORIGINS` | *(empty)* | Extra origins allowed to call the API, comma-separated. The dashboard's own origin is always allowed |
| `DATABASE_URL` | `sqlite:///honeyos.db` | SQLAlchemy database URI |
| `BIND_HOST` | `0.0.0.0` | Address the backend binds to |
| `API_PORT` | `7778` | Backend API port |
| `NETWORK_INTERFACE` | `eth0` | Primary network interface for scanning |
| `SSH_HONEYPOT_PORT` | `2222` | Internal SSH honeypot port |
| `HTTP_HONEYPOT_PORT` | `8080` | Internal HTTP honeypot port |
| `HTTPS_HONEYPOT_PORT` | `8443` | Internal HTTPS honeypot port |
| `TELNET_HONEYPOT_PORT` | `2323` | Internal Telnet honeypot port |
| `FTP_HONEYPOT_PORT` | `2121` | Internal FTP honeypot port |
| `MYSQL_HONEYPOT_PORT` | `3307` | Internal MySQL honeypot port |
| `POSTGRESQL_HONEYPOT_PORT` | `5433` | Internal PostgreSQL honeypot port |
| `DNS_HONEYPOT_PORT` | `5353` | Internal DNS honeypot port |
| `SMB_HONEYPOT_PORT` | `4450` | Internal SMB honeypot port |
| `RDP_HONEYPOT_PORT` | `3390` | Internal RDP honeypot port |
| `SSH_EXTERNAL_PORT` | `22` | External-facing SSH port (after Docker/firewall NAT) |
| `HTTP_EXTERNAL_PORT` | `80` | External-facing HTTP port |
| `HTTPS_EXTERNAL_PORT` | `443` | External-facing HTTPS port |
| `TELNET_EXTERNAL_PORT` | `23` | External-facing Telnet port |
| `FTP_EXTERNAL_PORT` | `21` | External-facing FTP port |
| `MYSQL_EXTERNAL_PORT` | `3306` | External-facing MySQL port |
| `POSTGRESQL_EXTERNAL_PORT` | `5432` | External-facing PostgreSQL port |
| `DNS_EXTERNAL_PORT` | `53` | External-facing DNS port |
| `SMB_EXTERNAL_PORT` | `445` | External-facing SMB port |
| `RDP_EXTERNAL_PORT` | `3389` | External-facing RDP port |
| `SSH_HONEYPOT_ENABLED` | `true` | Enable SSH honeypot on startup |
| `HTTP_HONEYPOT_ENABLED` | `true` | Enable HTTP honeypot on startup |
| `HTTPS_HONEYPOT_ENABLED` | `true` | Enable HTTPS honeypot on startup |
| `TELNET_HONEYPOT_ENABLED` | `true` | Enable Telnet honeypot on startup |
| `FTP_HONEYPOT_ENABLED` | `true` | Enable FTP honeypot on startup |
| `MYSQL_HONEYPOT_ENABLED` | `true` | Enable MySQL honeypot on startup |
| `POSTGRESQL_HONEYPOT_ENABLED` | `true` | Enable PostgreSQL honeypot on startup |
| `DNS_HONEYPOT_ENABLED` | `true` | Enable DNS honeypot on startup |
| `SMB_HONEYPOT_ENABLED` | `true` | Enable SMB honeypot on startup |
| `RDP_HONEYPOT_ENABLED` | `true` | Enable RDP honeypot on startup |
| `ABUSECH_API_KEY` | *(empty)* | abuse.ch API key for ThreatFox/URLhaus threat intelligence lookups |
| `CENSYS_API_TOKEN` | *(empty)* | Censys API personal access token for perimeter monitoring |
| `PUBLIC_IP` | *(empty)* | Override public IP detection (auto-detected if empty) |
| `GEOIP_ENABLED` | `true` | Enable GeoIP lookups via ip-api.com (free, no key needed) |
| `GEOIP_API_URL` | ip-api.com free endpoint (HTTP) | Lookup URL with an `{ip}` placeholder. The free tier is HTTP only, so attacker IPs are sent in clear; set an HTTPS endpoint (e.g. a paid ip-api key) to avoid that |
| `RETENTION_DAYS` | `7` | Days to retain event data |
| `ALERT_COOLDOWN_SECONDS` | `300` | Minimum seconds between repeated alerts |
| `THROTTLE_EVENT_THRESHOLD` | `500` | Events from one IP on one protocol within the window before blocking new connections. Honeytoken and canary hits are always recorded |
| `THROTTLE_BLOCK_SECONDS` | `3600` | Duration (seconds) to block an IP after threshold is exceeded |
| `MAX_CONNECTIONS_PER_IP` | `20` | Max concurrent connections from a single IP. Extra connections are refused one by one; nothing is blocked |
| `MAX_TOTAL_CONNECTIONS` | `200` | Max concurrent connections across all TCP honeypots. Reaching it records a `global_connection_limit` event |
| `LOG_LEVEL` | `INFO` | Log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `SMTP_HOST` | *(empty)* | SMTP server for email alerts |
| `SMTP_PORT` | `587` | SMTP server port |
| `SMTP_USERNAME` | *(empty)* | SMTP username |
| `SMTP_PASSWORD` | *(empty)* | SMTP password |
| `SMTP_USE_TLS` | `true` | Use TLS for SMTP |
| `SMTP_FROM_ADDRESS` | `honeyos@localhost` | From address for alert emails |
| `SLACK_WEBHOOK_URL` | *(empty)* | Slack incoming webhook URL for alerts |
| `WEBHOOK_ENABLED` | `true` | Run the inbound canarytokens.org webhook listener |
| `WEBHOOK_PORT` | `7779` | Port for the canarytokens webhook listener (separate from the API and all honeypots) |
| `WEBHOOK_PUBLIC_URL` | *(empty)* | Public URL canarytokens.org should POST to. Set when a proxy fronts the host; otherwise derived from `host:WEBHOOK_PORT` |
| `CANARY_AWS_ACCESS_KEY_ID` | *(empty)* | canarytokens.org AWS access key ID to plant in the bait `.env` |
| `CANARY_AWS_SECRET_ACCESS_KEY` | *(empty)* | canarytokens.org AWS secret key to plant in the bait `.env` |
| `SESSION_TIMEOUT_HOURS` | `168` | Hours before admin session expires (default 7 days) |
| `FRONTEND_PORT` | `7777` | Port the web dashboard listens on |
| `API_URL` | *(auto-detected)* | Backend API URL the browser uses. Runtime — no rebuild needed. Only set if the default `https://<hostname>:7778` doesn't work |
| `TLS_CERT` | `internal` | Dashboard TLS certificate: `internal` (self-signed), `off`, or a certificate file path |
| `TLS_CERT_CN` | `localhost` | Common name for the self-signed certificates used by the dashboard and the HTTPS/FTP/RDP honeypots |
| `TLS_KEY` | *(empty)* | TLS private key file path (used with custom certs only) |
| `FTP_PASV_ADDRESS` | *(empty)* | IP to advertise in FTP PASV responses (set to host/public IP in Docker) |

## Default Honeypot Ports

In production (Docker/Pi), honeypots bind to standard ports so they look real to attackers. Internally the containers use high ports to avoid running as root.

| Protocol | External Port | Internal Port |
|----------|--------------|---------------|
| SSH | 22 | 2222 |
| HTTP | 80 | 8080 |
| HTTPS | 443 | 8443 |
| Telnet | 23 | 2323 |
| FTP | 21 | 2121 |
| MySQL | 3306 | 3307 |
| PostgreSQL | 5432 | 5433 |
| DNS | 53 | 5353 (UDP + TCP) |
| SMB | 445 | 4450 |
| RDP | 3389 | 3390 |
| Tripwires | 135, 139, 1433, 1521, 2375, 5900, 5985, 6379, 8888, 9200, 11211, 27017 (TCP); 161, 1900, 5060 (UDP) | 40xxx |

What each service claims to be (banners, versions, login pages, host and share names, certificate names) comes from the **persona** (`PERSONA`, default `ubuntu-server`; also `synology-nas`, `qnap-nas`, `windows-file-server`, `hp-printer`). If a host port is already taken (5900 by a VNC server, say), delete that line from `docker-compose.yml` and the port from `TRIPWIRE_TCP_PORTS`.

In development, the high ports are exposed directly (2222, 8080, etc.) to avoid conflicts with host services. All ports are configurable through the dashboard or API.

When enabled, the canarytokens webhook listener additionally binds port `7779` — separate from the API and every honeypot port. See [Canarytokens Integration](#canarytokens-integration-optional).

## API

Full REST API available at port 7778:

```
GET  /health                    # Health check
GET  /api/events                # List events (with filters)
GET  /api/sessions              # List recorded sessions
GET  /api/sessions/{id}/replay  # Session replay data
GET  /api/honeypots             # List honeypot services
GET  /api/dashboard/summary     # Dashboard analytics
GET  /api/dashboard/timeline    # Event timeline data
GET  /api/network-scans         # WAN scan results
GET  /api/config                # System configuration
```

## Development

```bash
make dev          # Start with hot-reload
make logs         # Tail all logs
make test         # Run all tests
make status       # Check service status
```

### Manual development (without Docker):

```bash
# Backend
cd backend
pip install -r requirements.txt
python app.py

# Frontend (separate terminal)
cd frontend
npm install
npm run dev
```

## Tech Stack

- **Backend**: Python 3.15, Flask, SQLAlchemy, SQLite, Paramiko
- **Frontend**: Next.js 16, React 19, Tailwind CSS 4, Zustand, Recharts
- **Infrastructure**: Docker Compose, GitHub Actions, multi-arch builds (amd64 + arm64)

## Use Cases

- **Home labs**: Detect compromised IoT devices or malware
- **Small businesses**: Internal threat detection without enterprise costs
- **Schools**: Catch unauthorized network activity
- **MSPs**: Add honeypot monitoring to client networks
- **Security research**: Study attacker behavior and techniques

## TLS / HTTPS

The dashboard is served over HTTPS on port 7777 with a self-signed certificate by default. A Caddy reverse proxy handles TLS termination automatically.

### Custom Certificates

Place your cert and key in the data directory and set env vars in `.env`:

```
TLS_CERT=/data/certs/honeyos.pem
TLS_KEY=/data/certs/honeyos.key
```

Restart HoneyOS to apply: `docker compose up -d`

### Plain HTTP (no TLS)

To disable TLS entirely, set in `.env`:

```
TLS_CERT=off
```

### Development Mode

`make dev` bypasses Caddy entirely and serves plain HTTP on ports 7777/7778, published on `127.0.0.1` only.

## Detection, Integrations and Operations

Every setting below is documented, with its default, in `.env.example`.

- **Internal contact alerts** (`INTERNAL_CONTACT_ALERTS`, on by default): the first time a private-range address (or anything in `INTERNAL_NETWORKS`) touches the honeypot, every alert channel fires. Exclude your own scanners with `INTERNAL_IGNORE`.
- **Incidents**: events from one source within `INCIDENT_GAP_MINUTES` form one incident, which escalates with more protocols, port scans and honeytoken use. One notification per new or escalated incident.
- **Login policy** (`SSH_AUTH_POLICY`, also Telnet/FTP): by default a login succeeds only after 2–4 attempts, because accepting the first password is a well-known honeypot tell. Every attempt is recorded.
- **Breadcrumbs**: in the dashboard, create a lure (credentials file, `.ssh/config`, `.rdp` file, mapped-drive script, `.pgpass`, `my.cnf`, PuTTY session, AWS-style credentials) and plant it on a real machine. Its credentials are unique, so any use raises a critical alert naming the breadcrumb.
- **SIEM forwarding**: `FORWARD_SYSLOG_HOST` (RFC 5424 or CEF, over UDP/TCP/TLS) and/or `FORWARD_HTTP_URL` (JSON lines), or set it up under Settings.
- **Several sensors, one dashboard**: set `SENSOR_MODE=central` on the dashboard instance and register each sensor there (Settings → Sensors) to get its key. On each sensor set `SENSOR_MODE=sensor`, `CENTRAL_URL=https://<central>:7778` and `SENSOR_KEY`. Sensors send their events and finished session recordings.
- **Two-factor login**: Settings → Security. Keep the recovery codes; changing `SECRET_KEY` makes the stored authenticator secret unreadable.
- **Backups**: the database is backed up every `BACKUP_INTERVAL_HOURS` (default 24) to `/data/backups`, keeping `BACKUP_KEEP` copies. Download them from Settings → System.
- **Updates**: `make update` (or `sudo bin/setup-pi.sh --update` on a Pi) backs up the database, pulls, rebuilds, waits until healthy, and rolls back to the previous version if the new one is not.
- **Ping sweeps** (optional): ICMP and ARP sweep detection needs host networking: `docker compose -f docker-compose.yml -f docker-compose.host-sensor.yml up -d`. Read the comments in that file first; in this mode the dashboard listens on every interface.

## Censys Integration (Optional)

HoneyOS can check your public IP against [Censys](https://search.censys.io) to detect perimeter drift — ports that are unexpectedly open or missing compared to what you've declared. This is optional; without it the Network page still tracks declared ports but can't compare them against what's actually visible externally.

### Setup

1. Create a free account at [search.censys.io](https://search.censys.io)
2. Go to [Account > API](https://app.censys.io/account/api) and copy your **Personal Access Token**
3. Add it to your `.env` file:

```
CENSYS_API_TOKEN=your-token-here
```

4. Optionally set your public IP if auto-detection doesn't work:

```
PUBLIC_IP=203.0.113.50
```

5. Restart HoneyOS:

```bash
docker compose up -d
```

6. Open the Network page and click **Check Now** to run your first scan

### What it checks

- **Drift detection** — compares your declared honeypot ports against what Censys sees externally. Unexpected ports may indicate unauthorized services; missing ports may indicate firewall misconfiguration.
- **Host overview** — shows your IP's organization, ISP, OS, and hostnames as seen by Censys.
- **Banner comparison** — checks whether the banners Censys captured match what your honeypots are configured to send. Mismatches may mean your honeypots are being fingerprinted.
- **Honeypot flagging** — warns you if Censys has tagged your IP as a known honeypot.

## Canarytokens Integration (Optional)

HoneyOS can plant a [Canarytokens](https://canarytokens.org) AWS credential in the bait files its HTTP/HTTPS honeypots serve (the fake `.env`, `config.php`, and `.git/config`). When an attacker who scraped those files tries the AWS key against AWS — from anywhere in the world — Thinkst detects the use and notifies HoneyOS via a webhook, which records it as a **critical** event on your dashboard. Because the key belongs to Thinkst's trap account, you don't provision any AWS infrastructure yourself; you only plant the key.

This complements HoneyOS's built-in honeytokens: the bait `.env` also contains locally-generated database credentials that point at this host's own MySQL honeypot, so credentials read from the bait and replayed against **any** honeypot protocol are flagged as `honeytoken` events. The Canarytokens AWS key extends that reach beyond your own box.

### The webhook listener

Triggers arrive on a standalone listener on `WEBHOOK_PORT` (default `7779`), deliberately separate from the admin API and every honeypot port so inbound notifications never touch admin authentication. It authenticates callers with a per-install random path secret. Disable it entirely with `WEBHOOK_ENABLED=false`.

### Setup

1. At [canarytokens.org](https://canarytokens.org), create an **AWS keys** token (the simple, free one — *not* the "AWS decoys" Terraform wizard). It hands you a fake access key ID and secret immediately.

2. In the HoneyOS dashboard, open **Settings → Canarytokens Webhook** and copy the webhook URL (it embeds the per-install secret). Set that URL as the token's notification/webhook target on canarytokens.org.

3. Add the generated key pair to your `.env`:

```
CANARY_AWS_ACCESS_KEY_ID=AKIA...
CANARY_AWS_SECRET_ACCESS_KEY=...
```

4. Restart HoneyOS so the honeypots rebuild their bait files with the planted key:

```bash
docker compose up -d
```

**Reachability:** canarytokens.org must be able to POST to the webhook from the public internet. If a reverse proxy or CDN fronts your host, expose the listener through it and set `WEBHOOK_PUBLIC_URL` to the externally-reachable URL (e.g. `https://honeyos.example.com/canary`); otherwise the dashboard advertises `http://<host>:7779` and port `7779` must be open inbound.

### What you'll see

A trigger appears as a `canary` protocol event at **critical** severity, carrying the token's memo, source IP, and user agent. Filter to it on the **Events** page (the `CANARY` protocol option) — it renders with a distinct yellow badge. Since the planted key is random per install, a trigger is high-confidence proof that someone read your bait and tried the credentials.

## Troubleshooting

### Port 53 conflict (DNS honeypot)

On Ubuntu/Debian, `systemd-resolved` listens on port 53 by default. Docker cannot bind the DNS honeypot to port 53 until this is disabled.

To free port 53:

```bash
# Disable the stub listener
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo tee /etc/systemd/resolved.conf.d/no-stub.conf > /dev/null <<EOF
[Resolve]
DNSStubListener=no
EOF

# Point resolv.conf to the full resolver (DNS still works)
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf

# Restart resolved
sudo systemctl restart systemd-resolved
```

Verify port 53 is free:

```bash
ss -tlnp | grep :53
```

Then restart HoneyOS (`docker compose up -d`). To undo this later, remove the conf file and restore the symlink:

```bash
sudo rm /etc/systemd/resolved.conf.d/no-stub.conf
sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
sudo systemctl restart systemd-resolved
```

## License

AGPL — see [LICENSE](LICENSE) for details.
