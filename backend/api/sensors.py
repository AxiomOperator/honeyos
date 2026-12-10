"""
Multi-sensor API.

Admin (cookie auth):
    GET    /api/sensors             this instance's mode + registered sensors
    POST   /api/sensors             register a sensor; returns its key ONCE
    DELETE /api/sensors/<id>        revoke a sensor's key (its events stay)

Sensor (``X-Sensor-Key`` auth, central mode only; exempt from cookie auth):
    POST   /api/sensors/ingest      batch of events
    POST   /api/sensors/heartbeat   version + queue stats

Keys are stored as SHA-256 hashes.  Ingest is size-capped and rate-limited
per sensor, and every event is validated field by field: a sensor's key may
leak, so its input is treated as untrusted.
"""

import collections
import hashlib
import ipaddress
import json
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, jsonify, request

from config import Config
from models import SEVERITY_ORDER, Event, Sensor, db
from services.sensor_link import KEY_HEADER, sensor_mode
from utils.helpers import generate_id

sensors_bp = Blueprint("sensors", __name__)

MAX_INGEST_BYTES = 5 * 1024 * 1024
MAX_EVENTS_PER_REQUEST = 500
MAX_DETAILS_BYTES = 64 * 1024
MAX_PAYLOAD_CHARS = 16 * 1024
MAX_STATS_BYTES = 4096
_ID_RE = re.compile(r"^[A-Za-z0-9-]{8,64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _error(status: int, code: str, message: str):
    return jsonify({"error": code, "message": message}), status


def _not_central():
    return _error(409, "not_central",
                  "This instance is not in central mode (set SENSOR_MODE=central).")


# ---------------------------------------------------------------------------
# Per-sensor rate limit
# ---------------------------------------------------------------------------

class _RateLimiter:
    def __init__(self):
        self._hits: dict[str, collections.deque] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float = 60.0) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(key, collections.deque())
            while hits and now - hits[0] >= window:
                hits.popleft()
            if len(hits) >= limit:
                return False, max(1, int(window - (now - hits[0])) + 1)
            hits.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


ingest_limiter = _RateLimiter()


def _authenticate_sensor() -> Sensor | None:
    key = request.headers.get(KEY_HEADER, "")
    if not key or len(key) > 256:
        return None
    sensor = Sensor.query.filter_by(key_hash=hash_key(key)).first()
    if sensor is None or sensor.revoked:
        return None
    return sensor


def _sensor_guard():
    """Common checks for sensor-authenticated endpoints.  Returns
    (sensor, None) or (None, error_response)."""
    if sensor_mode() != "central":
        return None, _not_central()
    if (request.content_length or 0) > MAX_INGEST_BYTES:
        return None, _error(413, "too_large", f"Request body over {MAX_INGEST_BYTES} bytes")
    sensor = _authenticate_sensor()
    if sensor is None:
        return None, _error(401, "unauthorized", "Missing, unknown or revoked sensor key")
    limit = int(getattr(Config, "SENSOR_INGEST_MAX_REQUESTS_PER_MINUTE", 120) or 120)
    ok, retry_after = ingest_limiter.allow(sensor.id, limit)
    if not ok:
        resp = jsonify({"error": "rate_limited", "message": "Too many requests from this sensor"})
        resp.status_code = 429
        resp.headers["Retry-After"] = str(retry_after)
        return None, resp
    return sensor, None


def _read_json_body():
    """Read at most MAX_INGEST_BYTES of JSON, even without Content-Length
    (chunked bodies).  Returns (data, None) or (None, error_response)."""
    raw = request.stream.read(MAX_INGEST_BYTES + 1)
    if len(raw) > MAX_INGEST_BYTES:
        return None, _error(413, "too_large", f"Request body over {MAX_INGEST_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8")) if raw else None, None
    except (UnicodeDecodeError, ValueError):
        return None, _error(400, "bad_request", "Body is not valid JSON")


def _touch(sensor: Sensor, info: dict | None) -> None:
    sensor.last_seen = datetime.now(timezone.utc)
    sensor.last_ip = (request.remote_addr or "")[:45] or None
    if isinstance(info, dict):
        for field, limit in (("version", 64), ("hostname", 255)):
            value = info.get(field)
            if isinstance(value, str) and value:
                setattr(sensor, field, value[:limit])


# ---------------------------------------------------------------------------
# Event validation
# ---------------------------------------------------------------------------

def _int_or_none(value, lo: int, hi: int):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise ValueError("port out of range")
    return value


def _clean_event(raw) -> dict:
    """Validate one event from a sensor.  Raises ValueError."""
    if not isinstance(raw, dict):
        raise ValueError("event must be an object")
    event_type, protocol = raw.get("event_type"), raw.get("protocol")
    if not isinstance(event_type, str) or not _TOKEN_RE.match(event_type):
        raise ValueError("bad event_type")
    if not isinstance(protocol, str) or not _TOKEN_RE.match(protocol) or len(protocol) > 32:
        raise ValueError("bad protocol")
    try:
        source_ip = str(ipaddress.ip_address(str(raw.get("source_ip", "")).strip()))
    except ValueError:
        raise ValueError("bad source_ip") from None

    now = datetime.now(timezone.utc)
    timestamp = now
    if raw.get("timestamp"):
        try:
            timestamp = datetime.fromisoformat(str(raw["timestamp"]).replace("Z", "+00:00"))
        except ValueError:
            raise ValueError("bad timestamp") from None
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        # A sensor clock running ahead must not create "future" events.
        timestamp = min(timestamp, now + timedelta(minutes=5))

    severity = raw.get("severity")
    if severity not in SEVERITY_ORDER:
        severity = "medium"

    details = raw.get("details")
    if details is not None:
        if not isinstance(details, dict) or len(json.dumps(details, default=str)) > MAX_DETAILS_BYTES:
            raise ValueError("bad details")

    geolocation = raw.get("geolocation")
    if geolocation is not None and (not isinstance(geolocation, dict)
                                    or len(json.dumps(geolocation, default=str)) > 4096):
        geolocation = None

    def _text(name: str, limit: int):
        value = raw.get(name)
        return value[:limit] if isinstance(value, str) else None

    event_id = raw.get("id")
    if not isinstance(event_id, str) or not _ID_RE.match(event_id):
        event_id = generate_id()

    if raw.get("session_id") and isinstance(details, dict):
        # Sessions stay on the sensor; keep the reference for the analyst.
        details = {**details, "sensor_session_id": str(raw["session_id"])[:64]}

    return {
        "id": event_id,
        "event_type": event_type,
        "protocol": protocol,
        "source_ip": source_ip,
        "source_port": _int_or_none(raw.get("source_port"), 0, 65535),
        "destination_port": _int_or_none(raw.get("destination_port"), 0, 65535),
        "timestamp": timestamp,
        "severity": severity,
        "details": details,
        "user_agent": _text("user_agent", 1024),
        "raw_payload": _text("raw_payload", MAX_PAYLOAD_CHARS),
        "geolocation": geolocation,
    }


# ---------------------------------------------------------------------------
# Sensor endpoints
# ---------------------------------------------------------------------------

@sensors_bp.route("/api/sensors/ingest", methods=["POST"])
def ingest():
    """
    Body: {"sensor": {"name", "hostname", "version"}, "events": [Event.to_dict(), ...]}
    Response: {"accepted": n, "duplicates": n, "rejected": n, "errors": [{"index", "error"}]}
    Re-sending a batch is safe: events are keyed by their id.
    """
    sensor, error = _sensor_guard()
    if error is not None:
        return error
    data, error = _read_json_body()
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        return _error(400, "bad_request", 'Expected {"events": [...]}')
    events = data["events"]
    if len(events) > MAX_EVENTS_PER_REQUEST:
        return _error(413, "too_many_events", f"At most {MAX_EVENTS_PER_REQUEST} events per request")

    from services.event_processor import EventProcessor

    processor = getattr(current_app, "event_processor", None) or EventProcessor()
    sensor_id = sensor.id
    accepted = duplicates = 0
    errors: list[dict] = []
    for index, raw in enumerate(events):
        try:
            clean = _clean_event(raw)
        except ValueError as exc:
            errors.append({"index": index, "error": str(exc)})
            continue
        if db.session.get(Event, clean["id"]) is not None:
            duplicates += 1
            continue
        try:
            if processor.process_event(clean, sensor_id=sensor_id) is not None:
                accepted += 1
        except Exception:
            db.session.rollback()
            errors.append({"index": index, "error": "store_failed"})

    sensor = db.session.get(Sensor, sensor_id)
    if sensor is not None:
        _touch(sensor, data.get("sensor"))
        sensor.event_count = (sensor.event_count or 0) + accepted
        db.session.commit()
    return jsonify({"accepted": accepted, "duplicates": duplicates,
                    "rejected": len(errors), "errors": errors[:50]})


MAX_SESSIONS_PER_REQUEST = 10


def _iso_or_none(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("bad timestamp") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return min(dt, datetime.now(timezone.utc) + timedelta(minutes=5))


def _str(value, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _clean_session(raw) -> dict:
    """Validate one finished session recording from a sensor.  Every entry is
    rebuilt from known fields with the recorder's own caps.  Raises ValueError."""
    from services import session_recorder as rec

    if not isinstance(raw, dict):
        raise ValueError("session must be an object")
    session_id = raw.get("id")
    if not isinstance(session_id, str) or not _ID_RE.match(session_id):
        raise ValueError("bad id")
    protocol = raw.get("protocol")
    if not isinstance(protocol, str) or not _TOKEN_RE.match(protocol) or len(protocol) > 32:
        raise ValueError("bad protocol")
    try:
        source_ip = str(ipaddress.ip_address(str(raw.get("source_ip", "")).strip()))
    except ValueError:
        raise ValueError("bad source_ip") from None

    def _list(name: str, cap: int) -> list:
        value = raw.get(name) or []
        if not isinstance(value, list):
            raise ValueError(f"bad {name}")
        return value[:cap]

    keystrokes = [
        {"key": _str(k.get("key"), rec.MAX_KEY_CHARS), "timestamp": _str(k.get("timestamp"), 40)}
        for k in _list("keystrokes", rec.MAX_KEYSTROKES_PER_SESSION) if isinstance(k, dict)
    ]
    commands = []
    for c in _list("commands", rec.MAX_COMMANDS_PER_SESSION):
        if not isinstance(c, dict):
            continue
        entry = {"command": _str(c.get("command"), rec.MAX_COMMAND_CHARS),
                 "timestamp": _str(c.get("timestamp"), 40)}
        if isinstance(c.get("output"), str):
            entry["output"] = c["output"][:rec.MAX_OUTPUT_CHARS]
        commands.append(entry)
    transfers = []
    for t in _list("file_transfers", rec.MAX_FILE_TRANSFERS_PER_SESSION):
        if not isinstance(t, dict):
            continue
        entry = {k: _str(t.get(k), rec.MAX_COMMAND_CHARS if k == "filename" else 64)
                 for k in ("filename", "direction", "timestamp")}
        if isinstance(t.get("size"), int) and not isinstance(t.get("size"), bool):
            entry["size"] = max(0, t["size"])
        transfers.append(entry)

    start = _iso_or_none(raw.get("start_time")) or datetime.now(timezone.utc)
    end = _iso_or_none(raw.get("end_time"))
    duration = raw.get("duration_seconds")
    if not isinstance(duration, (int, float)) or isinstance(duration, bool) or duration < 0:
        duration = (end - start).total_seconds() if end else None
    return {
        "id": session_id, "protocol": protocol, "source_ip": source_ip,
        "start_time": start, "end_time": end, "last_activity": end or start,
        "duration_seconds": duration, "commands_count": len(commands),
        "keystrokes": keystrokes, "commands": commands, "file_transfers": transfers,
    }


@sensors_bp.route("/api/sensors/sessions", methods=["POST"])
def ingest_sessions():
    """
    Body: {"sensor": {...}, "sessions": [Session.to_dict(), ...]} (at most 10)
    Response: {"accepted": n, "rejected": n, "errors": [{"index", "error"}]}
    Stores each finished recording with the sensor's id and links the
    sensor's events for it (they carry details.sensor_session_id).
    Re-sending a session replaces it; a sensor can never overwrite a session
    that belongs to another sensor or to this instance.
    """
    from models import Session

    sensor, error = _sensor_guard()
    if error is not None:
        return error
    data, error = _read_json_body()
    if error is not None:
        return error
    if not isinstance(data, dict) or not isinstance(data.get("sessions"), list):
        return _error(400, "bad_request", 'Expected {"sessions": [...]}')
    sessions = data["sessions"]
    if len(sessions) > MAX_SESSIONS_PER_REQUEST:
        return _error(413, "too_many_sessions",
                      f"At most {MAX_SESSIONS_PER_REQUEST} sessions per request")

    sensor_id = sensor.id
    accepted = 0
    errors: list[dict] = []
    for index, raw in enumerate(sessions):
        try:
            clean = _clean_session(raw)
        except ValueError as exc:
            errors.append({"index": index, "error": str(exc)})
            continue
        try:
            row = db.session.get(Session, clean["id"])
            if row is not None and row.sensor_id != sensor_id:
                errors.append({"index": index, "error": "id_conflict"})
                continue
            if row is None:
                row = Session(id=clean["id"], sensor_id=sensor_id)
                db.session.add(row)
            for field in ("protocol", "source_ip", "start_time", "end_time", "last_activity",
                          "duration_seconds", "commands_count"):
                setattr(row, field, clean[field])
            for field in ("keystrokes", "commands", "file_transfers"):
                setattr(row, field, json.dumps(clean[field]))
            row.status = "completed"
            db.session.flush()
            db.session.execute(
                db.text(
                    "UPDATE events SET session_id = :sid WHERE sensor_id = :sensor "
                    "AND session_id IS NULL "
                    "AND json_extract(details, '$.sensor_session_id') = :sid"
                ),
                {"sid": clean["id"], "sensor": sensor_id},
            )
            db.session.commit()
            accepted += 1
        except Exception:
            db.session.rollback()
            errors.append({"index": index, "error": "store_failed"})

    sensor = db.session.get(Sensor, sensor_id)
    if sensor is not None:
        _touch(sensor, data.get("sensor"))
        db.session.commit()
    return jsonify({"accepted": accepted, "rejected": len(errors), "errors": errors[:50]})


@sensors_bp.route("/api/sensors/heartbeat", methods=["POST"])
def heartbeat():
    """Body: {"name", "hostname", "version", "stats": {...}} -> {"status": "ok"}"""
    sensor, error = _sensor_guard()
    if error is not None:
        return error
    data, error = _read_json_body()
    if error is not None:
        return error
    data = data if isinstance(data, dict) else {}
    _touch(sensor, data)
    stats = data.get("stats")
    if isinstance(stats, dict):
        encoded = json.dumps(stats, default=str)
        sensor.stats = encoded if len(encoded) <= MAX_STATS_BYTES else None
    db.session.commit()
    return jsonify({"status": "ok", "server_time": datetime.now(timezone.utc).isoformat()})


# ---------------------------------------------------------------------------
# Admin endpoints
# ---------------------------------------------------------------------------

def _online_after() -> datetime:
    beat = int(getattr(Config, "SENSOR_HEARTBEAT_SECONDS", 60) or 60)
    return datetime.now(timezone.utc) - timedelta(seconds=max(180, 3 * beat))


@sensors_bp.route("/api/sensors", methods=["GET"])
def list_sensors():
    """{"mode": "standalone|sensor|central", "items": [sensor...], "link": {...}|null}"""
    from services import sensor_link as link_module

    mode = sensor_mode()
    items = []
    if mode == "central":
        cutoff = _online_after()
        items = [s.to_dict(cutoff) for s in Sensor.query.order_by(Sensor.name).all()]
    link = link_module.sensor_link.stats() if (mode == "sensor" and link_module.sensor_link) else None
    return jsonify({"mode": mode, "items": items, "link": link})


@sensors_bp.route("/api/sensors", methods=["POST"])
def create_sensor():
    """Body: {"name": str} -> 201 {"sensor": {...}, "api_key": "hsk_..."} (key shown once)."""
    if sensor_mode() != "central":
        return _not_central()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _error(400, "bad_request", "Expected a JSON object body")
    name = data.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 128:
        return _error(400, "bad_request", "name is required (1-128 characters)")
    key = "hsk_" + secrets.token_urlsafe(32)
    sensor = Sensor(id=generate_id(), name=name.strip(), key_hash=hash_key(key),
                    created_at=datetime.now(timezone.utc), event_count=0, revoked=False)
    db.session.add(sensor)
    db.session.commit()
    return jsonify({"sensor": sensor.to_dict(_online_after()), "api_key": key}), 201


@sensors_bp.route("/api/sensors/<sensor_id>", methods=["DELETE"])
def revoke_sensor(sensor_id: str):
    """Revoke the sensor's key.  Its events and incidents are kept."""
    sensor = db.session.get(Sensor, sensor_id)
    if sensor is None:
        return _error(404, "not_found", "Sensor not found")
    sensor.revoked = True
    db.session.commit()
    return jsonify({"status": "revoked", "sensor": sensor.to_dict(_online_after())})
