"""
Events API blueprint.
"""

import csv
import io
from datetime import datetime, timezone

from flask import Blueprint, Response, current_app, jsonify, request, stream_with_context

from models import Event, db
from services.event_processor import EventProcessor
from utils.pagination import BadRequest, page_count, parse_pagination, parse_utc_datetime

events_bp = Blueprint("events", __name__)

# Rows fetched per database round-trip while streaming an export.
EXPORT_BATCH_SIZE = 1000

# A spreadsheet treats a cell starting with one of these as a formula.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    """Render *value* for CSV so spreadsheets will not evaluate it.

    Attacker-controlled text such as ``=HYPERLINK(...)`` would otherwise
    run when the export is opened in Excel or LibreOffice.  Quoting and
    embedded quotes are handled by :mod:`csv`.
    """
    if value is None:
        return ""
    text = str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def _apply_event_filters(query):
    """Apply standard event filters from request.args to a query.

    Raises :class:`BadRequest` for malformed dates.
    """
    event_type = request.args.get("event_type")
    if event_type:
        query = query.filter(Event.event_type == event_type)

    source_ip = request.args.get("source_ip")
    if source_ip:
        query = query.filter(Event.source_ip == source_ip)

    protocol = request.args.get("protocol")
    if protocol:
        query = query.filter(Event.protocol == protocol)

    severity = request.args.get("severity")
    if severity:
        query = query.filter(Event.severity == severity)

    start_date = request.args.get("start_date")
    if start_date:
        query = query.filter(Event.timestamp >= parse_utc_datetime(start_date, "start_date"))

    end_date = request.args.get("end_date")
    if end_date:
        query = query.filter(Event.timestamp <= parse_utc_datetime(end_date, "end_date"))

    sensor_id = request.args.get("sensor_id")
    if sensor_id:
        # "local" = events captured by this instance itself
        query = query.filter(Event.sensor_id.is_(None) if sensor_id == "local"
                             else Event.sensor_id == sensor_id)

    incident_id = request.args.get("incident_id")
    if incident_id:
        query = query.filter(Event.incident_id == incident_id)

    is_internal = request.args.get("is_internal")
    if is_internal not in (None, ""):
        if is_internal.lower() not in ("true", "false", "1", "0"):
            raise BadRequest("is_internal must be true or false")
        query = query.filter(Event.is_internal.is_(is_internal.lower() in ("true", "1")))

    return query


@events_bp.route("/api/events", methods=["GET"])
def list_events():
    """
    List events with pagination and optional filters.

    Query params:
        page       (int)  default 1
        per_page   (int)  default 50, max 200 (``limit`` accepted as alias)
        event_type (str)
        source_ip  (str)
        protocol   (str)
        severity   (str)
        start_date (ISO-8601; offsets are converted to UTC)
        end_date   (ISO-8601)
        sensor_id  (str; "local" = this instance)
        incident_id (str)
        is_internal (true|false)
    """
    try:
        page, per_page = parse_pagination(request.args)
        base_query = _apply_event_filters(Event.query)
        # Use count(*) so SQLite can scan the smallest secondary index rather
        # than the main table B-tree (which is bloated by large TEXT columns).
        count_query = _apply_event_filters(
            db.session.query(db.func.count()).select_from(Event)
        )
    except BadRequest as exc:
        return exc.response()

    total = count_query.scalar()
    events = (
        base_query
        .order_by(Event.timestamp.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )

    return jsonify({
        "items": [e.to_dict() for e in events],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": page_count(total, per_page),
    })


_EXPORT_HEADER = [
    "ID", "Timestamp", "Event Type", "Protocol", "Source IP",
    "Source Port", "Destination Port", "Severity", "Details",
    "Session ID", "User Agent", "Internal Source", "Incident ID", "Sensor ID",
]


@events_bp.route("/api/events/export", methods=["GET"])
def export_events():
    """Stream all matching events as a CSV file.

    Rows are read in keyset-paginated batches and written as they are
    produced, so memory use does not grow with the number of events.
    """
    try:
        _apply_event_filters(Event.query)  # validate before streaming starts
    except BadRequest as exc:
        return exc.response()

    def generate():
        buf = io.StringIO()
        writer = csv.writer(buf)

        def flush() -> str:
            data = buf.getvalue()
            buf.seek(0)
            buf.truncate(0)
            return data

        writer.writerow(_EXPORT_HEADER)
        yield flush()

        last_key = None
        while True:
            query = _apply_event_filters(Event.query)
            if last_key is not None:
                ts, eid = last_key
                query = query.filter(db.or_(
                    Event.timestamp < ts,
                    db.and_(Event.timestamp == ts, Event.id < eid),
                ))
            batch = (
                query.order_by(Event.timestamp.desc(), Event.id.desc())
                .limit(EXPORT_BATCH_SIZE)
                .all()
            )
            if not batch:
                break
            for e in batch:
                writer.writerow([csv_safe(v) for v in (
                    e.id,
                    e.timestamp.isoformat() + "Z" if e.timestamp else "",
                    e.event_type,
                    e.protocol,
                    e.source_ip,
                    e.source_port if e.source_port is not None else "",
                    e.destination_port if e.destination_port is not None else "",
                    e.severity,
                    e.details or "",
                    e.session_id or "",
                    e.user_agent or "",
                    "true" if e.is_internal else "false",
                    e.incident_id or "",
                    e.sensor_id or "",
                )])
            yield flush()
            last = batch[-1]
            last_key = (last.timestamp, last.id)
            db.session.expunge_all()
            if len(batch) < EXPORT_BATCH_SIZE:
                break

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return Response(
        stream_with_context(generate()),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="honeyos-events-{today}.csv"',
        },
    )


@events_bp.route("/api/events", methods=["POST"])
def create_event():
    """Create a new event."""
    data = request.get_json(force=True)

    processor = EventProcessor(
        connection_throttler=getattr(current_app, "connection_throttler", None),
    )
    event = processor.process_event(data)
    if event is None:
        return jsonify({"status": "dropped", "reason": "ip_blocked"}), 202

    return jsonify(event.to_dict()), 201


@events_bp.route("/api/events/<event_id>", methods=["GET"])
def get_event(event_id: str):
    """Get a single event by ID, including its related session."""
    event = db.session.get(Event, event_id)
    if event is None:
        return jsonify({"error": "Event not found"}), 404

    result = event.to_dict()
    if event.session:
        result["session"] = event.session.to_dict()

    return jsonify(result)
