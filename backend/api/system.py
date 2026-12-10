"""
System API: version / uptime / database size, backups, personas.

Backups contain the whole database (admin password hash, alert secrets),
so they are never listed or served in read-only (demo) mode.
"""

import logging
import os
import time
from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, send_file

from services import backup

logger = logging.getLogger(__name__)

system_bp = Blueprint("system", __name__)

_STARTED_MONOTONIC = time.monotonic()
_STARTED_AT = datetime.now(timezone.utc)
_VERSION_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                             "VERSION")


def _version() -> str:
    for path in (_VERSION_FILE, "/app/VERSION"):
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read().strip() or "unknown"
        except OSError:
            continue
    return os.environ.get("HONEYOS_VERSION", "unknown")


def _db_size_bytes() -> int | None:
    uri = str(current_app.config.get("SQLALCHEMY_DATABASE_URI", ""))
    if not uri.startswith("sqlite:///") or len(uri) <= len("sqlite:///"):
        return None
    path = uri[len("sqlite:///"):]
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            total += os.path.getsize(path + suffix)
        except OSError:
            continue
    return total


def _persona_module():
    """services.persona if another part of the app provides it, else None."""
    try:
        from services import persona  # type: ignore[attr-defined]
    except ImportError:
        return None
    return persona


def _jsonable(value):
    if value is None or isinstance(value, (str, int, float, bool, list, dict)):
        return value
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    return str(value)


def _read_only_refusal():
    return jsonify({"error": "read_only", "message": "Backups are unavailable in read-only mode"}), 403


@system_bp.route("/api/system/info", methods=["GET"])
def system_info():
    persona = None
    module = _persona_module()
    if module is not None and hasattr(module, "get_persona"):
        try:
            persona = _jsonable(module.get_persona())
        except Exception:
            logger.warning("get_persona() failed", exc_info=True)
    read_only = bool(current_app.config.get("READ_ONLY", False))
    backups = [] if read_only else backup.list_backups()
    return jsonify({
        "version": _version(),
        "started_at": _STARTED_AT.isoformat(),
        "uptime_seconds": int(time.monotonic() - _STARTED_MONOTONIC),
        "db_size_bytes": _db_size_bytes(),
        "backup_count": len(backups),
        "last_backup_at": backups[0]["created_at"] if backups else None,
        "backup_interval_hours": float(current_app.config.get("BACKUP_INTERVAL_HOURS", 24) or 0),
        "persona": persona,
    })


@system_bp.route("/api/system/personas", methods=["GET"])
def system_personas():
    module = _persona_module()
    if module is None or not hasattr(module, "list_personas"):
        return jsonify({"personas": []})
    try:
        personas = [_jsonable(p) for p in module.list_personas()]
    except Exception:
        logger.warning("list_personas() failed", exc_info=True)
        personas = []
    return jsonify({"personas": personas})


@system_bp.route("/api/system/backups", methods=["GET"])
def list_backups():
    if current_app.config.get("READ_ONLY", False):
        return _read_only_refusal()
    return jsonify({
        "backups": backup.list_backups(),
        "directory": backup.backup_dir(),
        "keep": int(current_app.config.get("BACKUP_KEEP", 7) or 7),
        "interval_hours": float(current_app.config.get("BACKUP_INTERVAL_HOURS", 24) or 0),
    })


@system_bp.route("/api/system/backups", methods=["POST"])
def create_backup():
    if current_app.config.get("READ_ONLY", False):
        return _read_only_refusal()
    try:
        info = backup.create_backup("manual")
    except Exception as exc:
        logger.exception("Manual backup failed")
        return jsonify({"error": "backup_failed", "message": f"Backup failed: {exc}"}), 500
    return jsonify(info), 201


@system_bp.route("/api/system/backups/<name>/download", methods=["GET"])
def download_backup(name: str):
    if current_app.config.get("READ_ONLY", False):
        return _read_only_refusal()
    path = backup.backup_path(name)
    if path is None:
        return jsonify({"error": "not_found", "message": "Backup not found"}), 404
    response = send_file(path, mimetype="application/gzip" if name.endswith(".gz") else "application/octet-stream",
                         as_attachment=True, download_name=name, max_age=0)
    response.headers["Cache-Control"] = "no-store"
    return response
