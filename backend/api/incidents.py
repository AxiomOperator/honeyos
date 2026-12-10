"""
Incidents API: events from one source grouped into one attack.

    GET    /api/incidents                 list (filters, paging)
    GET    /api/incidents/<id>            incident + timeline + sessions + credentials
    PATCH  /api/incidents/<id>            status / notes
    POST   /api/incidents/acknowledge     bulk acknowledge
"""

import json
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from models import INCIDENT_STATUSES, SEVERITY_ORDER, Event, Incident, Session, db
from utils.pagination import BadRequest, page_count, parse_pagination

incidents_bp = Blueprint("incidents", __name__)

# Events returned in one incident's timeline; older ones are summarised.
MAX_TIMELINE_EVENTS = 1000
MAX_NOTES = 10_000
MAX_BULK_IDS = 500


def _apply_filters(query):
    status = request.args.get("status")
    if status:
        wanted = [s.strip() for s in status.split(",") if s.strip()]
        bad = [s for s in wanted if s not in INCIDENT_STATUSES]
        if bad:
            raise BadRequest(f"status must be one of {', '.join(INCIDENT_STATUSES)}")
        query = query.filter(Incident.status.in_(wanted))

    severity = request.args.get("severity")
    if severity:
        wanted = [s.strip() for s in severity.split(",") if s.strip()]
        if any(s not in SEVERITY_ORDER for s in wanted):
            raise BadRequest(f"severity must be one of {', '.join(SEVERITY_ORDER)}")
        query = query.filter(Incident.severity.in_(wanted))

    ip = request.args.get("ip") or request.args.get("source_ip")
    if ip:
        query = query.filter(Incident.source_ip == ip.strip())

    sensor_id = request.args.get("sensor_id")
    if sensor_id:
        query = query.filter(Incident.sensor_id.is_(None) if sensor_id == "local"
                             else Incident.sensor_id == sensor_id)

    internal = request.args.get("is_internal")
    if internal not in (None, ""):
        if internal.lower() not in ("true", "false", "1", "0"):
            raise BadRequest("is_internal must be true or false")
        query = query.filter(Incident.is_internal.is_(internal.lower() in ("true", "1")))
    return query


@incidents_bp.route("/api/incidents", methods=["GET"])
def list_incidents():
    """
    Query params: status (open|acknowledged|closed, comma-separated),
    severity (comma-separated), ip, sensor_id ("local" = this instance),
    is_internal, page, per_page (max 200).  Newest activity first.
    """
    try:
        page, per_page = parse_pagination(request.args)
        query = _apply_filters(Incident.query)
        count = _apply_filters(db.session.query(db.func.count()).select_from(Incident)).scalar()
    except BadRequest as exc:
        return exc.response()

    items = (
        query.order_by(Incident.last_seen.desc(), Incident.id.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )
    return jsonify({
        "items": [i.to_dict() for i in items],
        "total": count,
        "page": page,
        "per_page": per_page,
        "pages": page_count(count, per_page),
    })


def _credentials(events: list[Event]) -> list[dict]:
    """Distinct username/password pairs tried, with counts."""
    seen: dict[tuple, dict] = {}
    for e in events:
        if e.event_type != "authentication" or not e.details:
            continue
        try:
            details = json.loads(e.details)
        except (TypeError, ValueError):
            continue
        if not isinstance(details, dict):
            continue
        username, password = details.get("username"), details.get("password")
        if username is None and password is None:
            continue
        key = (e.protocol, username, password)
        entry = seen.get(key)
        if entry is None:
            seen[key] = {
                "protocol": e.protocol, "username": username, "password": password,
                "count": 1, "first_seen": e.to_dict()["timestamp"],
            }
        else:
            entry["count"] += 1
    return sorted(seen.values(), key=lambda c: (-c["count"], c["first_seen"] or ""))


@incidents_bp.route("/api/incidents/<incident_id>", methods=["GET"])
def get_incident(incident_id: str):
    incident = db.session.get(Incident, incident_id)
    if incident is None:
        return jsonify({"error": "not_found", "message": "Incident not found"}), 404

    total = Event.query.filter(Event.incident_id == incident.id).count()
    events = (
        Event.query.filter(Event.incident_id == incident.id)
        .order_by(Event.timestamp.asc(), Event.id.asc())
        .limit(MAX_TIMELINE_EVENTS)
        .all()
    )
    session_ids = sorted({e.session_id for e in events if e.session_id})
    sessions = (
        Session.query.filter(Session.id.in_(session_ids)).order_by(Session.start_time).all()
        if session_ids else []
    )
    return jsonify({
        "incident": incident.to_dict(),
        "events": [e.to_dict() for e in events],
        "events_total": total,
        "events_truncated": total > len(events),
        "sessions": [s.to_summary_dict() for s in sessions],
        "credentials": _credentials(events),
    })


def _set_status(incident: Incident, status: str, now: datetime) -> None:
    incident.status = status
    if status == "acknowledged":
        incident.acknowledged_at = now
        incident.acknowledged_by = "admin"
    elif status == "open":
        incident.acknowledged_at = None
        incident.acknowledged_by = None


@incidents_bp.route("/api/incidents/<incident_id>", methods=["PATCH"])
def update_incident(incident_id: str):
    """Body: {"status": "open"|"acknowledged"|"closed", "notes": str} (either)."""
    incident = db.session.get(Incident, incident_id)
    if incident is None:
        return jsonify({"error": "not_found", "message": "Incident not found"}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "bad_request", "message": "Expected a JSON object body"}), 400
    if "status" not in data and "notes" not in data:
        return jsonify({"error": "bad_request", "message": "Nothing to update (status, notes)"}), 400

    if "status" in data:
        if data["status"] not in INCIDENT_STATUSES:
            return jsonify({"error": "bad_request",
                            "message": f"status must be one of {', '.join(INCIDENT_STATUSES)}"}), 400
        _set_status(incident, data["status"], datetime.now(timezone.utc))
    if "notes" in data:
        notes = data["notes"]
        if notes is not None and not isinstance(notes, str):
            return jsonify({"error": "bad_request", "message": "notes must be a string"}), 400
        if notes and len(notes) > MAX_NOTES:
            return jsonify({"error": "bad_request",
                            "message": f"notes must be at most {MAX_NOTES} characters"}), 400
        incident.notes = notes or None
    db.session.commit()
    return jsonify(incident.to_dict())


@incidents_bp.route("/api/incidents/acknowledge", methods=["POST"])
def acknowledge_incidents():
    """Body: {"ids": [...]} or {"all_open": true}.  Returns {"updated": n}."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "bad_request", "message": "Expected a JSON object body"}), 400

    query = Incident.query.filter(Incident.status == "open")
    if data.get("all_open") is True:
        pass
    else:
        ids = data.get("ids")
        if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
            return jsonify({"error": "bad_request",
                            "message": "Provide ids (non-empty list of strings) or all_open: true"}), 400
        if len(ids) > MAX_BULK_IDS:
            return jsonify({"error": "bad_request",
                            "message": f"At most {MAX_BULK_IDS} ids per request"}), 400
        query = query.filter(Incident.id.in_(ids))

    now = datetime.now(timezone.utc)
    updated = query.update(
        {Incident.status: "acknowledged", Incident.acknowledged_at: now,
         Incident.acknowledged_by: "admin"},
        synchronize_session=False,
    )
    db.session.commit()
    return jsonify({"updated": updated or 0})
