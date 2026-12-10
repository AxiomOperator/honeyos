"""
Database backups.

Uses SQLite's online backup API, which copies a consistent snapshot even
while honeypot threads keep writing (WAL mode), then gzips it into the
backup directory with a timestamped name.  A daemon thread takes one every
``BACKUP_INTERVAL_HOURS`` (0 disables) and keeps the newest
``BACKUP_KEEP`` scheduled ones; manual and pre-update backups are never
pruned automatically.

Backups hold everything HoneyOS stores -- including the admin password hash
and alert secrets -- so the API only serves them to the signed-in admin,
never in read-only mode.
"""

from __future__ import annotations

import gzip
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timezone

from models import db

logger = logging.getLogger(__name__)

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.db(\.gz)?$")
_AUTO_PREFIX = "honeyos-auto-"
_lock = threading.Lock()


def _config(app, name: str, default):
    value = app.config.get(name) if app is not None else None
    return default if value in (None, "") else value


def backup_dir(app=None) -> str:
    """``BACKUP_DIR`` or ``<directory of the database>/backups``."""
    from flask import current_app

    app = app or current_app
    configured = _config(app, "BACKUP_DIR", "")
    if configured:
        return configured
    uri = str(app.config.get("SQLALCHEMY_DATABASE_URI", ""))
    if uri.startswith("sqlite:///") and len(uri) > len("sqlite:///"):
        path = uri[len("sqlite:///"):]
        return os.path.join(os.path.dirname(os.path.abspath(path)), "backups")
    data_dir = os.environ.get("HONEYOS_DATA_DIR", "/data")
    return os.path.join(data_dir, "backups")


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def create_backup(kind: str = "manual", app=None) -> dict:
    """Take a backup now; returns its metadata.  Requires an app context.

    ``kind`` is "auto" (scheduled, pruned), "manual" or "pre-update".
    """
    if kind not in ("auto", "manual", "pre-update"):
        raise ValueError(f"unknown backup kind {kind!r}")
    directory = backup_dir(app)
    os.makedirs(directory, exist_ok=True)
    name = f"honeyos-{kind}-{_timestamp()}.db.gz"
    final = os.path.join(directory, name)

    with _lock:
        fd, raw_path = tempfile.mkstemp(prefix=".backup-", suffix=".db", dir=directory)
        os.close(fd)
        gz_tmp = raw_path + ".gz"
        try:
            raw = db.engine.raw_connection()
            try:
                source = raw.driver_connection
                dest = sqlite3.connect(raw_path)
                try:
                    source.backup(dest)
                finally:
                    dest.close()
            finally:
                raw.close()
            with open(raw_path, "rb") as src, gzip.open(gz_tmp, "wb", compresslevel=6) as out:
                shutil.copyfileobj(src, out, 1024 * 1024)
            os.replace(gz_tmp, final)
        finally:
            for leftover in (raw_path, gz_tmp):
                try:
                    os.remove(leftover)
                except FileNotFoundError:
                    pass

    info = _describe(final)
    logger.info("Database backup written: %s (%d bytes)", name, info["size_bytes"])
    if kind == "auto":
        prune(int(_config(app or _current_app(), "BACKUP_KEEP", 7)), app=app)
    return info


def _current_app():
    from flask import current_app

    return current_app


def _describe(path: str) -> dict:
    stat = os.stat(path)
    name = os.path.basename(path)
    kind = "auto" if name.startswith(_AUTO_PREFIX) else (
        "pre-update" if "pre-update" in name else "manual")
    return {
        "name": name,
        "kind": kind,
        "size_bytes": stat.st_size,
        "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
    }


def list_backups(app=None) -> list[dict]:
    """All backups (any *.db / *.db.gz in the directory), newest first."""
    directory = backup_dir(app)
    if not os.path.isdir(directory):
        return []
    items = []
    for name in os.listdir(directory):
        if NAME_RE.match(name):
            path = os.path.join(directory, name)
            if os.path.isfile(path):
                items.append(_describe(path))
    items.sort(key=lambda b: b["created_at"], reverse=True)
    return items


def backup_path(name: str, app=None) -> str | None:
    """Absolute path of a listed backup, or None (also for unsafe names)."""
    if not NAME_RE.match(name or ""):
        return None
    path = os.path.join(backup_dir(app), name)
    return path if os.path.isfile(path) else None


def prune(keep: int, app=None) -> int:
    """Delete all but the newest ``keep`` scheduled backups; returns count removed."""
    autos = [b for b in list_backups(app) if b["kind"] == "auto"]
    removed = 0
    for old in autos[max(keep, 1):]:
        try:
            os.remove(os.path.join(backup_dir(app), old["name"]))
            removed += 1
        except OSError:
            logger.warning("Could not remove old backup %s", old["name"], exc_info=True)
    return removed


def _latest_auto_age_hours(app) -> float | None:
    autos = [b for b in list_backups(app) if b["kind"] == "auto"]
    if not autos:
        return None
    newest = datetime.fromisoformat(autos[0]["created_at"])
    return (datetime.now(timezone.utc) - newest).total_seconds() / 3600


def run_due_backup(app) -> dict | None:
    """Take a scheduled backup if one is due; returns it, or None."""
    interval = float(_config(app, "BACKUP_INTERVAL_HOURS", 24))
    if interval <= 0:
        return None
    with app.app_context():
        age = _latest_auto_age_hours(app)
        if age is not None and age < interval:
            return None
        return create_backup("auto", app=app)


def start_backup_scheduler(app, check_every_seconds: float = 3600.0) -> threading.Thread | None:
    """Start the daemon thread that keeps scheduled backups current."""
    if float(_config(app, "BACKUP_INTERVAL_HOURS", 24)) <= 0:
        logger.info("Scheduled backups disabled (BACKUP_INTERVAL_HOURS=0)")
        return None

    def _loop():
        # Let startup (migrations, honeypot binds) settle before the first copy.
        time.sleep(min(120.0, check_every_seconds))
        while True:
            try:
                run_due_backup(app)
            except Exception:
                logger.exception("Scheduled backup failed")
            time.sleep(check_every_seconds)

    thread = threading.Thread(target=_loop, daemon=True, name="backup-scheduler")
    thread.start()
    return thread
