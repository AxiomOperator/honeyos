"""
Breadcrumbs: lure files to plant on real machines, pointing at this honeypot.

An attacker who compromises a workstation goes looking for saved
credentials.  A breadcrumb is one such file -- a passwords list, an SSH
config, a saved RDP connection, a mapped-drive script, database client
configs, a PuTTY session export, cloud storage credentials -- whose host is
this honeypot and whose username/secret are random and unique to that one
file.  Anyone using them walks into a honeypot, and because every
breadcrumb's credentials are unique the resulting critical alert says which
planted copy (and so which machine) leaked.

Detection is wired into the existing honeytoken path:
``services.deception.check_event_for_honeytoken`` calls :func:`match_event`
for every event, and a match is escalated to critical exactly like the
planted HTTP bait credentials.
"""

from __future__ import annotations

import json
import logging
import secrets
import socket
import string
import threading
import time
from datetime import datetime, timezone

from config import Config
from models import db
from models.platform import Breadcrumb

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Random, plausible, unique values
# ---------------------------------------------------------------------------

_USER_PREFIXES = (
    "svc_backup", "svc_sql", "svc_deploy", "adm_", "it.admin", "backup_",
    "veeam_svc", "scan_svc", "ops_", "sysadmin",
)
_SHARES = ("backups", "finance", "it$", "public", "scans", "archive")
_DB_NAMES = ("erp", "inventory", "billing", "crm_prod", "hr")
_DOMAIN = "CORP"


def _rand(n: int, alphabet: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _username() -> str:
    prefix = secrets.choice(_USER_PREFIXES)
    sep = "" if prefix.endswith(("_", ".")) else "_"
    return f"{prefix}{sep}{_rand(4)}"


def _password() -> str:
    # Looks human-chosen (Word + digits + symbol) but carries ~60 random bits.
    word = secrets.choice(("Summer", "Winter", "Backup", "Welcome", "Spring", "Server", "Admin"))
    return f"{word}{_rand(6, string.ascii_letters + string.digits)}{secrets.choice('!#$%*')}{_rand(4, string.digits)}"


def _access_key_id() -> str:
    # S3-compatible (MinIO-style) access key: 20 upper-case alphanumerics.
    # Deliberately NOT an AWS-format key (no AKIA/ASIA prefix), so it can't be
    # mistaken for, or collide with, a real AWS credential.
    first = secrets.choice("BCDFGHJKLMNPQRTVWXYZ")
    return first + _rand(19, string.ascii_uppercase + string.digits)


def _secret_access_key() -> str:
    return _rand(40, string.ascii_letters + string.digits + "+/")


# ---------------------------------------------------------------------------
# File templates
# ---------------------------------------------------------------------------


def _ports() -> dict:
    return dict(getattr(Config, "EXTERNAL_PORT", {}) or {})


def _port(proto: str, default: int) -> int:
    return int(_ports().get(proto, default))


def _credentials_txt(host: str, user: str, pw: str, _extra: dict) -> list[dict]:
    content = (
        "Server logins - DO NOT SHARE\r\n"
        "=============================\r\n\r\n"
        f"Backup server ({host})\r\n"
        f"  SSH:   {user} / {pw}\r\n"
        f"  Share: \\\\{host}\\{_extra['share']}\r\n\r\n"
        f"DB (mysql, port {_port('mysql', 3306)})\r\n"
        f"  {user} / {pw}\r\n"
    )
    return [{"filename": "server passwords.txt", "content": content}]


def _ssh_config(host: str, user: str, pw: str, extra: dict) -> list[dict]:
    key_name = f"id_ed25519_{extra['alias']}"
    config = (
        f"Host {extra['alias']}\n"
        f"    HostName {host}\n"
        f"    Port {_port('ssh', 22)}\n"
        f"    User {user}\n"
        f"    IdentityFile ~/.ssh/{key_name}\n"
        f"    # key passphrase / password fallback: {pw}\n"
    )
    # Non-functional key material: the right shape, random bytes inside.
    import base64
    body = base64.b64encode(secrets.token_bytes(300)).decode()
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    key = ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines)
           + "\n-----END OPENSSH PRIVATE KEY-----\n")
    return [{"filename": "config", "content": config},
            {"filename": key_name, "content": key}]


def _rdp(host: str, user: str, _pw: str, _extra: dict) -> list[dict]:
    port = _port("rdp", 3389)
    address = host if port == 3389 else f"{host}:{port}"
    content = "\r\n".join([
        "screen mode id:i:2",
        "desktopwidth:i:1920",
        "desktopheight:i:1080",
        "session bpp:i:32",
        f"full address:s:{address}",
        f"username:s:{_DOMAIN}\\{user}",
        "prompt for credentials:i:0",
        "authentication level:i:2",
        "redirectclipboard:i:1",
        "redirectdrives:i:0",
        "",
    ])
    return [{"filename": f"{host.replace(':', '_')}.rdp", "content": content}]


def _mapped_drive(host: str, user: str, pw: str, extra: dict) -> list[dict]:
    content = (
        "@echo off\r\n"
        "REM Map department drives at logon\r\n"
        f"net use Z: \\\\{host}\\{extra['share']} /user:{_DOMAIN}\\{user} {pw} /persistent:yes\r\n"
    )
    return [{"filename": "map_drives.bat", "content": content}]


def _pgpass(host: str, user: str, pw: str, extra: dict) -> list[dict]:
    content = f"{host}:{_port('postgresql', 5432)}:{extra['db']}:{user}:{pw}\n"
    return [{"filename": ".pgpass", "content": content}]


def _mycnf(host: str, user: str, pw: str, extra: dict) -> list[dict]:
    content = (
        "[client]\n"
        f"host={host}\n"
        f"port={_port('mysql', 3306)}\n"
        f"user={user}\n"
        f"password={pw}\n"
        f"database={extra['db']}\n"
    )
    return [{"filename": ".my.cnf", "content": content}]


def _putty_reg(host: str, user: str, _pw: str, extra: dict) -> list[dict]:
    session = f"{extra['alias']}%20({host})"
    content = "\r\n".join([
        "Windows Registry Editor Version 5.00",
        "",
        f"[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\{session}]",
        f'"HostName"="{host}"',
        f'"PortNumber"=dword:{_port("ssh", 22):08x}',
        f'"UserName"="{user}"',
        '"Protocol"="ssh"',
        "",
        f"[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\{extra['alias']}-telnet]",
        f'"HostName"="{host}"',
        f'"PortNumber"=dword:{_port("telnet", 23):08x}',
        f'"UserName"="{user}"',
        '"Protocol"="telnet"',
        "",
    ])
    return [{"filename": "putty-sessions.reg", "content": content}]


def _aws_credentials(host: str, _user: str, pw: str, extra: dict) -> list[dict]:
    profile = extra["alias"]
    credentials = (
        f"[{profile}]\n"
        f"aws_access_key_id = {extra['access_key_id']}\n"
        f"aws_secret_access_key = {pw}\n"
    )
    config = (
        f"[profile {profile}]\n"
        "region = us-east-1\n"
        f"endpoint_url = http://{host}"
        + ("" if _port("http", 80) == 80 else f":{_port('http', 80)}")
        + "\n"
    )
    return [{"filename": "credentials", "content": credentials},
            {"filename": "config", "content": config}]


TYPES: dict[str, dict] = {
    "credentials_txt": {"name": "Passwords text file", "render": _credentials_txt,
                        "plant": "Desktop or Documents of a user's PC"},
    "ssh_config": {"name": "SSH config + private key", "render": _ssh_config,
                   "plant": "~/.ssh/ on a Linux/macOS machine"},
    "rdp": {"name": "Saved RDP connection", "render": _rdp,
            "plant": "Documents or Desktop of a Windows PC"},
    "mapped_drive": {"name": "Mapped-drive logon script", "render": _mapped_drive,
                     "plant": "A Windows PC's startup folder or a scripts share"},
    "pgpass": {"name": "PostgreSQL .pgpass", "render": _pgpass,
               "plant": "Home directory of a Linux server or developer machine"},
    "mycnf": {"name": "MySQL .my.cnf", "render": _mycnf,
              "plant": "Home directory of a Linux server or developer machine"},
    "putty_reg": {"name": "PuTTY sessions export", "render": _putty_reg,
                  "plant": "Documents of an IT admin's Windows PC"},
    "aws_credentials": {"name": "Cloud storage credentials (S3-compatible)", "render": _aws_credentials,
                        "plant": "~/.aws/ on a server or developer machine"},
}


def list_types() -> list[dict]:
    return [{"type": key, "name": spec["name"], "plant": spec["plant"]} for key, spec in TYPES.items()]


# ---------------------------------------------------------------------------
# Host resolution
# ---------------------------------------------------------------------------


def _is_loopback(host: str) -> bool:
    return host in ("", "localhost") or host.startswith("127.") or host == "::1"


def _guess_lan_ip() -> str | None:
    """Outbound-interface address (no packet is sent for a UDP connect)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
        return None if _is_loopback(ip) else ip
    except OSError:
        return None


def resolve_host(explicit: str | None = None, request_host: str | None = None) -> str:
    """Pick the address lures point at.

    Explicit value > ``BREADCRUMB_HOST`` > the address the admin used to
    reach the dashboard (the LAN address, as seen from the LAN) > the
    outbound-interface address (inside Docker this is the container's own
    address, so it is only a last resort).
    """
    for candidate in (explicit, getattr(Config, "BREADCRUMB_HOST", "")):
        candidate = (candidate or "").strip()
        if candidate:
            return candidate
    if request_host:
        host = request_host.strip()
        if host.startswith("["):  # [v6]:port
            host = host[1:host.find("]")]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
        if not _is_loopback(host):
            return host
    return _guess_lan_ip() or "localhost"


# ---------------------------------------------------------------------------
# Create / delete
# ---------------------------------------------------------------------------


def create(type_: str, label: str, host: str) -> Breadcrumb:
    """Generate, persist and register a new breadcrumb.

    Commits, and drops the match cache, so the honeytoken check recognises
    the new credentials straight away.
    """
    spec = TYPES.get(type_)
    if spec is None:
        raise ValueError(f"Unknown breadcrumb type {type_!r}")
    user = _username()
    extra = {
        "alias": secrets.choice(("backup01", "nas02", "db-prod", "fileserver", "jump01")),
        "share": secrets.choice(_SHARES),
        "db": secrets.choice(_DB_NAMES),
    }
    tokens: list[str] = []
    if type_ == "aws_credentials":
        extra["access_key_id"] = _access_key_id()
        secret = _secret_access_key()
        tokens.append(extra["access_key_id"])
    else:
        secret = _password()
    files = spec["render"](host, user, secret, extra)
    crumb = Breadcrumb(
        type=type_, label=(label or "").strip()[:200], host=host,
        username=user, secret=secret,
        match_tokens=json.dumps(tokens), files=json.dumps(files),
    )
    db.session.add(crumb)
    db.session.commit()
    invalidate_cache()
    logger.info("Breadcrumb %s (%s) created for %r", crumb.id, type_, crumb.label)
    return crumb


def delete(crumb: Breadcrumb) -> None:
    db.session.delete(crumb)
    db.session.commit()
    invalidate_cache()


# ---------------------------------------------------------------------------
# Matching (called for every event -- keep it cheap)
# ---------------------------------------------------------------------------

_CACHE_TTL = 60.0
_cache_lock = threading.Lock()
_cache: dict | None = None  # {"at": t, "users": {u: id}, "secrets": {s: id}}


def invalidate_cache() -> None:
    global _cache
    with _cache_lock:
        _cache = None


def _load() -> dict:
    global _cache
    now = time.monotonic()
    with _cache_lock:
        if _cache is not None and now - _cache["at"] < _CACHE_TTL:
            return _cache
    users: dict[str, str] = {}
    secrets_: dict[str, str] = {}
    for crumb in Breadcrumb.query.all():
        users[crumb.username.lower()] = crumb.id
        secrets_[crumb.secret] = crumb.id
        for token in crumb.tokens():
            secrets_[token] = crumb.id
    fresh = {"at": now, "users": users, "secrets": secrets_}
    with _cache_lock:
        _cache = fresh
    return fresh


def _strings(value, key: str = "", depth: int = 0):
    """Yield (key, string) pairs from a nested details structure."""
    if depth > 5:
        return
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, str(k), depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v, key, depth + 1)


def _bare_user(value: str) -> str:
    """``CORP\\user`` / ``user@corp`` -> ``user`` (lower-cased)."""
    value = value.strip().lower()
    if "\\" in value:
        value = value.rsplit("\\", 1)[1]
    if "@" in value:
        value = value.split("@", 1)[0]
    return value


def match_event(details: dict | None, raw_payload: str | None = None) -> str | None:
    """Return the id of the breadcrumb this event's data came from, if any.

    Usernames match exactly in username-like fields; secrets and access keys
    (long and random) match as substrings anywhere in the event.
    """
    cache = _load()
    users, secrets_ = cache["users"], cache["secrets"]
    if not users and not secrets_:
        return None
    texts: list[str] = []
    for key, text in _strings(details or {}):
        if "user" in key.lower() and text:
            crumb_id = users.get(_bare_user(text))
            if crumb_id:
                return crumb_id
        texts.append(text)
    if raw_payload:
        texts.append(raw_payload)
    for secret, crumb_id in secrets_.items():
        for text in texts:
            if secret in text:
                return crumb_id
    return None


def record_trigger(crumb_id: str, details: dict | None) -> None:
    """Annotate the event's details and bump the breadcrumb's counters."""
    crumb = db.session.get(Breadcrumb, crumb_id)
    if crumb is None:
        return
    if isinstance(details, dict):
        details["breadcrumb_id"] = crumb.id
        details["breadcrumb_type"] = crumb.type
        details["breadcrumb_label"] = crumb.label
    try:
        db.session.execute(
            db.update(Breadcrumb)
            .where(Breadcrumb.id == crumb_id)
            .values(last_triggered_at=datetime.now(timezone.utc),
                    trigger_count=db.func.coalesce(Breadcrumb.trigger_count, 0) + 1)
            .execution_options(synchronize_session=False)
        )
        db.session.commit()
    except Exception:
        db.session.rollback()
        logger.exception("Could not record trigger for breadcrumb %s", crumb_id)
    logger.warning("BREADCRUMB TRIGGERED: %s (%s) planted at %r", crumb.id, crumb.type, crumb.label)
