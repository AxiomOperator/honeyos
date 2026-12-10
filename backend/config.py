"""
HoneyOS configuration module.

Loads settings from environment variables with sensible defaults
for running on Docker or Raspberry Pi.
"""

import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Application configuration loaded from environment variables."""

    # --- Core ---
    SECRET_KEY = os.getenv("SECRET_KEY", "honeyos-default-secret-change-me")
    DEBUG = os.getenv("DEBUG", "false").lower() in ("true", "1", "yes")
    READ_ONLY = os.getenv("READ_ONLY", "false").lower() in ("true", "1", "yes")
    READ_ONLY_PASSWORD = os.getenv("READ_ONLY_PASSWORD", "")

    # --- Database ---
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///honeyos.db")
    SQLALCHEMY_DATABASE_URI = DATABASE_URL
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # SQLite connections are cheap file handles — use NullPool to avoid the
    # QueuePool size limit that causes timeouts under heavy bot traffic.
    if DATABASE_URL.startswith("sqlite"):
        from sqlalchemy.pool import NullPool
        SQLALCHEMY_ENGINE_OPTIONS: dict = {
            "poolclass": NullPool,
            "connect_args": {"timeout": 10},
        }
    else:
        SQLALCHEMY_ENGINE_OPTIONS: dict = {}

    # --- Network ---
    NETWORK_INTERFACE = os.getenv("NETWORK_INTERFACE", "eth0")
    PORT_RANGE_START = int(os.getenv("PORT_RANGE_START", "1"))
    PORT_RANGE_END = int(os.getenv("PORT_RANGE_END", "1024"))
    BIND_HOST = os.getenv("BIND_HOST", "0.0.0.0")
    API_PORT = int(os.getenv("API_PORT", "7778"))

    # --- SMTP / Email Alerts ---
    SMTP_HOST = os.getenv("SMTP_HOST", "")
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
    SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() in ("true", "1", "yes")
    SMTP_FROM_ADDRESS = os.getenv("SMTP_FROM_ADDRESS", "honeyos@localhost")

    # --- Slack ---
    SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")

    # --- Inbound Webhook (canarytokens.org triggers) ---
    # Runs as its own listener on WEBHOOK_PORT, separate from the admin API
    # and every honeypot port.  Disable if you don't use canarytokens.
    WEBHOOK_ENABLED = os.getenv("WEBHOOK_ENABLED", "true").lower() in ("true", "1", "yes")
    WEBHOOK_PORT = int(os.getenv("WEBHOOK_PORT", "7779"))
    # What canarytokens.org should POST to.  Set this when a proxy/Cloudflare
    # sits in front (e.g. https://honeyos.io/canary); otherwise the dashboard
    # derives host:WEBHOOK_PORT from the incoming request.
    WEBHOOK_PUBLIC_URL = os.getenv("WEBHOOK_PUBLIC_URL", "")

    # --- canarytokens.org planted AWS credentials ---
    # Create an "AWS keys" token at canarytokens.org, point its webhook at
    # this install, and put the key pair here; it gets planted in the bait
    # .env so it fires when tried against AWS from anywhere.
    CANARY_AWS_ACCESS_KEY_ID = os.getenv("CANARY_AWS_ACCESS_KEY_ID", "")
    CANARY_AWS_SECRET_ACCESS_KEY = os.getenv("CANARY_AWS_SECRET_ACCESS_KEY", "")

    # --- Logging ---
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

    # --- Data Retention ---
    RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "7"))

    # --- Rate Limiting ---
    ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "300"))

    # --- Connection Throttling ---
    THROTTLE_EVENT_THRESHOLD = int(os.getenv("THROTTLE_EVENT_THRESHOLD", "500"))
    THROTTLE_BLOCK_SECONDS = int(os.getenv("THROTTLE_BLOCK_SECONDS", "3600"))
    MAX_CONNECTIONS_PER_IP = int(os.getenv("MAX_CONNECTIONS_PER_IP", "20"))
    MAX_TOTAL_CONNECTIONS = int(os.getenv("MAX_TOTAL_CONNECTIONS", "200"))
    # Max seconds a honeypot connection handler may run before forced close
    HONEYPOT_CONNECTION_TIMEOUT = int(os.getenv("HONEYPOT_CONNECTION_TIMEOUT", "30"))

    # --- Honeypot Defaults ---
    SSH_HONEYPOT_PORT = int(os.getenv("SSH_HONEYPOT_PORT", "2222"))
    HTTP_HONEYPOT_PORT = int(os.getenv("HTTP_HONEYPOT_PORT", "8080"))
    HTTPS_HONEYPOT_PORT = int(os.getenv("HTTPS_HONEYPOT_PORT", "8443"))
    TELNET_HONEYPOT_PORT = int(os.getenv("TELNET_HONEYPOT_PORT", "2323"))
    FTP_HONEYPOT_PORT = int(os.getenv("FTP_HONEYPOT_PORT", "2121"))
    FTP_PASV_ADDRESS = os.getenv("FTP_PASV_ADDRESS", "")
    MYSQL_HONEYPOT_PORT = int(os.getenv("MYSQL_HONEYPOT_PORT", "3307"))
    POSTGRESQL_HONEYPOT_PORT = int(os.getenv("POSTGRESQL_HONEYPOT_PORT", "5433"))
    DNS_HONEYPOT_PORT = int(os.getenv("DNS_HONEYPOT_PORT", "5353"))
    SMB_HONEYPOT_PORT = int(os.getenv("SMB_HONEYPOT_PORT", "4450"))
    RDP_HONEYPOT_PORT = int(os.getenv("RDP_HONEYPOT_PORT", "3390"))

    # --- External Port Mapping ---
    # The port attackers/scanners see externally (after Docker/firewall NAT).
    # Defaults match production docker-compose.yml mappings.
    SSH_EXTERNAL_PORT = int(os.getenv("SSH_EXTERNAL_PORT", "22"))
    HTTP_EXTERNAL_PORT = int(os.getenv("HTTP_EXTERNAL_PORT", "80"))
    HTTPS_EXTERNAL_PORT = int(os.getenv("HTTPS_EXTERNAL_PORT", "443"))
    TELNET_EXTERNAL_PORT = int(os.getenv("TELNET_EXTERNAL_PORT", "23"))
    FTP_EXTERNAL_PORT = int(os.getenv("FTP_EXTERNAL_PORT", "21"))
    MYSQL_EXTERNAL_PORT = int(os.getenv("MYSQL_EXTERNAL_PORT", "3306"))
    POSTGRESQL_EXTERNAL_PORT = int(os.getenv("POSTGRESQL_EXTERNAL_PORT", "5432"))
    DNS_EXTERNAL_PORT = int(os.getenv("DNS_EXTERNAL_PORT", "53"))
    SMB_EXTERNAL_PORT = int(os.getenv("SMB_EXTERNAL_PORT", "445"))
    RDP_EXTERNAL_PORT = int(os.getenv("RDP_EXTERNAL_PORT", "3389"))

    # --- Honeypot Enable/Disable ---
    SSH_HONEYPOT_ENABLED = os.getenv("SSH_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    HTTP_HONEYPOT_ENABLED = os.getenv("HTTP_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    HTTPS_HONEYPOT_ENABLED = os.getenv("HTTPS_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    TELNET_HONEYPOT_ENABLED = os.getenv("TELNET_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    FTP_HONEYPOT_ENABLED = os.getenv("FTP_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    MYSQL_HONEYPOT_ENABLED = os.getenv("MYSQL_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    POSTGRESQL_HONEYPOT_ENABLED = os.getenv("POSTGRESQL_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    DNS_HONEYPOT_ENABLED = os.getenv("DNS_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    SMB_HONEYPOT_ENABLED = os.getenv("SMB_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")
    RDP_HONEYPOT_ENABLED = os.getenv("RDP_HONEYPOT_ENABLED", "true").lower() in ("true", "1", "yes")

    HONEYPOT_ENABLED: dict[str, bool] = {
        "ssh": SSH_HONEYPOT_ENABLED,
        "http": HTTP_HONEYPOT_ENABLED,
        "https": HTTPS_HONEYPOT_ENABLED,
        "telnet": TELNET_HONEYPOT_ENABLED,
        "ftp": FTP_HONEYPOT_ENABLED,
        "mysql": MYSQL_HONEYPOT_ENABLED,
        "postgresql": POSTGRESQL_HONEYPOT_ENABLED,
        "dns": DNS_HONEYPOT_ENABLED,
        "smb": SMB_HONEYPOT_ENABLED,
        "rdp": RDP_HONEYPOT_ENABLED,
    }

    EXTERNAL_PORT: dict[str, int] = {
        "ssh": SSH_EXTERNAL_PORT,
        "http": HTTP_EXTERNAL_PORT,
        "https": HTTPS_EXTERNAL_PORT,
        "telnet": TELNET_EXTERNAL_PORT,
        "ftp": FTP_EXTERNAL_PORT,
        "mysql": MYSQL_EXTERNAL_PORT,
        "postgresql": POSTGRESQL_EXTERNAL_PORT,
        "dns": DNS_EXTERNAL_PORT,
        "smb": SMB_EXTERNAL_PORT,
        "rdp": RDP_EXTERNAL_PORT,
    }

    # --- Deception / personas / tripwires ---
    # Device persona every honeypot imitates (services/persona.py lists them).
    PERSONA = os.getenv("PERSONA", "ubuntu-server").strip().lower()
    # When a login is accepted: after_n (on attempt N, random between the
    # min and max for each connection), wordlist (only common passwords),
    # always, or never.  Every attempt is recorded whatever the policy.
    SSH_AUTH_POLICY = os.getenv("SSH_AUTH_POLICY", "after_n").strip().lower()
    SSH_AUTH_MIN_ATTEMPTS = int(os.getenv("SSH_AUTH_MIN_ATTEMPTS", "2"))
    SSH_AUTH_MAX_ATTEMPTS = int(os.getenv("SSH_AUTH_MAX_ATTEMPTS", "4"))
    # Telnet and FTP use the same policy unless set separately.
    TELNET_AUTH_POLICY = os.getenv("TELNET_AUTH_POLICY", "").strip().lower() or SSH_AUTH_POLICY
    FTP_AUTH_POLICY = os.getenv("FTP_AUTH_POLICY", "").strip().lower() or SSH_AUTH_POLICY
    # Tripwires: "external:internal" pairs (or a bare port for both), as
    # published in docker-compose.yml.  Anything touching them is logged.
    TRIPWIRE_TCP_PORTS = os.getenv(
        "TRIPWIRE_TCP_PORTS",
        "135:40135,139:40139,1433:41433,1521:41521,2375:42375,5900:45900,"
        "5985:45985,6379:46379,8888:48888,9200:49200,11211:41211,27017:47017",
    )
    TRIPWIRE_UDP_PORTS = os.getenv("TRIPWIRE_UDP_PORTS", "161:40161,1900:41900,5060:45060")
    TRIPWIRE_ENABLED = os.getenv("TRIPWIRE_ENABLED", "true").lower() in ("true", "1", "yes")
    # One source touching this many distinct honeypot/tripwire ports within
    # the window is reported once as a port scan.
    PORTSCAN_THRESHOLD = int(os.getenv("PORTSCAN_THRESHOLD", "3"))
    PORTSCAN_WINDOW_SECONDS = int(os.getenv("PORTSCAN_WINDOW_SECONDS", "60"))
    # ICMP / ARP sensor: needs host networking and NET_RAW
    # (docker-compose.host-sensor.yml), so it is off by default.
    ICMP_SENSOR_ENABLED = os.getenv("ICMP_SENSOR_ENABLED", "false").lower() in ("true", "1", "yes")
    # A source sending ARP who-has for this many distinct addresses within
    # the window is reported as a ping sweep.
    PING_SWEEP_THRESHOLD = int(os.getenv("PING_SWEEP_THRESHOLD", "20"))
    PING_SWEEP_WINDOW_SECONDS = int(os.getenv("PING_SWEEP_WINDOW_SECONDS", "10"))
    # Sources never reported as sweeping (e.g. the router), comma-separated.
    PING_SWEEP_IGNORE = os.getenv("PING_SWEEP_IGNORE", "")
    # RDP Network Level Authentication (CredSSP): "fallback" uses it only
    # for clients that offer nothing else (NLA-only clients yield a
    # NetNTLMv2 hash); "prefer" uses it whenever offered (only hashes, never
    # passwords); "off" never.  Without NLA, clients send the password itself.
    RDP_NLA_MODE = os.getenv("RDP_NLA_MODE", "fallback").strip().lower()

    HONEYPOT_ENABLED = {**HONEYPOT_ENABLED,
                        "tripwire": TRIPWIRE_ENABLED,
                        "icmp": ICMP_SENSOR_ENABLED}
    # --- end deception / personas / tripwires ---

    # --- Frontend ---
    FRONTEND_PORT = int(os.getenv("FRONTEND_PORT", "7777"))

    # --- Authentication ---
    SESSION_TIMEOUT_HOURS = int(os.getenv("SESSION_TIMEOUT_HOURS", "168"))

    # --- Geolocation ---
    GEOIP_ENABLED = os.getenv("GEOIP_ENABLED", "true").lower() in ("true", "1", "yes")

    # --- Threat Intelligence ---
    ABUSECH_API_KEY = os.getenv("ABUSECH_API_KEY", "")

    # --- Perimeter / Censys ---
    CENSYS_API_TOKEN = os.getenv("CENSYS_API_TOKEN", "")
    PUBLIC_IP = os.getenv("PUBLIC_IP", "")

    # --- Detection / integrations / sensors ---
    # Any contact from an internal address (RFC 1918, CGNAT, link-local, ULA,
    # plus INTERNAL_NETWORKS) raises a critical "first internal contact" alert,
    # repeated at most once per INTERNAL_CONTACT_REALERT_HOURS per address.
    INTERNAL_CONTACT_ALERTS = os.getenv("INTERNAL_CONTACT_ALERTS", "true").lower() in ("true", "1", "yes")
    INTERNAL_CONTACT_REALERT_HOURS = float(os.getenv("INTERNAL_CONTACT_REALERT_HOURS", "24"))
    # Extra CIDRs to treat as internal, and addresses/CIDRs never treated as
    # internal (e.g. a vulnerability scanner or monitoring host). Comma-separated.
    INTERNAL_NETWORKS = os.getenv("INTERNAL_NETWORKS", "")
    INTERNAL_IGNORE = os.getenv("INTERNAL_IGNORE", "")
    # Inside Docker, traffic from the host itself arrives from the bridge
    # gateway; ignore it so the host's own probes don't raise alerts.
    INTERNAL_IGNORE_DOCKER_GATEWAY = os.getenv("INTERNAL_IGNORE_DOCKER_GATEWAY", "true").lower() in ("true", "1", "yes")

    # Events from one source are grouped into an incident while they keep
    # arriving less than INCIDENT_GAP_MINUTES apart.
    INCIDENT_GAP_MINUTES = int(os.getenv("INCIDENT_GAP_MINUTES", "30"))
    # One notification per new incident and per escalation, sent to every
    # enabled alert channel (a channel opts out with conditions
    # {"builtin_notifications": false}).
    INCIDENT_ALERTS = os.getenv("INCIDENT_ALERTS", "true").lower() in ("true", "1", "yes")
    INCIDENT_ALERT_MIN_SEVERITY = os.getenv("INCIDENT_ALERT_MIN_SEVERITY", "low").lower()
    # Cap on built-in notifications (internal contact + incidents) per minute,
    # so a flood of spoofed sources cannot spam every channel.
    BUILTIN_ALERTS_PER_MINUTE = int(os.getenv("BUILTIN_ALERTS_PER_MINUTE", "30"))

    # Event forwarding to a SIEM / log pipeline (also editable in the
    # dashboard; values saved there override these).
    FORWARD_SYSLOG_HOST = os.getenv("FORWARD_SYSLOG_HOST", "")
    FORWARD_SYSLOG_PORT = int(os.getenv("FORWARD_SYSLOG_PORT", "514"))
    FORWARD_SYSLOG_PROTO = os.getenv("FORWARD_SYSLOG_PROTO", "udp").lower()      # udp | tcp | tls
    FORWARD_SYSLOG_FORMAT = os.getenv("FORWARD_SYSLOG_FORMAT", "rfc5424").lower()  # rfc5424 | cef
    FORWARD_SYSLOG_FACILITY = int(os.getenv("FORWARD_SYSLOG_FACILITY", "16"))  # 16 = local0
    FORWARD_SYSLOG_TLS_VERIFY = os.getenv("FORWARD_SYSLOG_TLS_VERIFY", "true").lower() in ("true", "1", "yes")
    FORWARD_SYSLOG_CA_CERT = os.getenv("FORWARD_SYSLOG_CA_CERT", "")
    FORWARD_HTTP_URL = os.getenv("FORWARD_HTTP_URL", "")
    # JSON object of extra request headers, e.g. {"Authorization": "Splunk <token>"}
    FORWARD_HTTP_HEADERS = os.getenv("FORWARD_HTTP_HEADERS", "")
    FORWARD_HTTP_VERIFY = os.getenv("FORWARD_HTTP_VERIFY", "true").lower() in ("true", "1", "yes")
    FORWARD_QUEUE_SIZE = int(os.getenv("FORWARD_QUEUE_SIZE", "10000"))
    FORWARD_BATCH_SIZE = int(os.getenv("FORWARD_BATCH_SIZE", "100"))

    # Multi-sensor: standalone (default), sensor (send every event to a
    # central instance) or central (accept events from sensors).
    SENSOR_MODE = os.getenv("SENSOR_MODE", "standalone").lower()
    SENSOR_NAME = os.getenv("SENSOR_NAME", "")
    CENTRAL_URL = os.getenv("CENTRAL_URL", "")
    SENSOR_KEY = os.getenv("SENSOR_KEY", "")
    CENTRAL_CA_CERT = os.getenv("CENTRAL_CA_CERT", "")
    CENTRAL_INSECURE_SKIP_VERIFY = os.getenv("CENTRAL_INSECURE_SKIP_VERIFY", "false").lower() in ("true", "1", "yes")
    SENSOR_HEARTBEAT_SECONDS = int(os.getenv("SENSOR_HEARTBEAT_SECONDS", "60"))
    SENSOR_QUEUE_SIZE = int(os.getenv("SENSOR_QUEUE_SIZE", "10000"))
    SENSOR_BATCH_SIZE = int(os.getenv("SENSOR_BATCH_SIZE", "200"))
    # Central side: per-sensor request budget for /api/sensors/ingest.
    SENSOR_INGEST_MAX_REQUESTS_PER_MINUTE = int(os.getenv("SENSOR_INGEST_MAX_REQUESTS_PER_MINUTE", "120"))

    # --- Platform: 2FA / backups / breadcrumbs ---
    # Scheduled SQLite backups (gzip) in BACKUP_DIR (default: "backups" next
    # to the database, /data/backups in Docker).  0 hours disables them;
    # BACKUP_KEEP scheduled backups are kept (manual ones are never pruned).
    BACKUP_INTERVAL_HOURS = float(os.getenv("BACKUP_INTERVAL_HOURS", "24"))
    BACKUP_KEEP = int(os.getenv("BACKUP_KEEP", "7"))
    BACKUP_DIR = os.getenv("BACKUP_DIR", "")
    # Address breadcrumbs (lure files) point at.  Empty = the address you
    # reach the dashboard on.  Set it when that differs from the address the
    # rest of the network sees.
    BREADCRUMB_HOST = os.getenv("BREADCRUMB_HOST", "")
    # --- end platform ---
