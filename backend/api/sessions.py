"""
Sessions API blueprint.
"""

import json
import threading
import time
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from config import Config
from models import Session, db
from services.session_recorder import SessionRecorder
from services.threatfox import MAX_IOCS, ThreatFoxService, extract_iocs
from services.urlhaus import UrlhausService
from utils.pagination import BadRequest, page_count, parse_pagination

sessions_bp = Blueprint("sessions", __name__)

# Wall-clock budget for one identify-malware request.  No new lookup starts
# after it is spent, so a request holds a worker thread for at most about
# this long plus one request timeout.
ANALYSIS_BUDGET_SECONDS = 45

_analysis_lock = threading.Lock()
_analysis_in_flight: set[str] = set()


@sessions_bp.route("/api/features", methods=["GET"])
def get_features():
    """Return feature flags based on available configuration."""
    return jsonify({
        "threatfox": bool(Config.ABUSECH_API_KEY),
    })


@sessions_bp.route("/api/sessions", methods=["GET"])
def list_sessions():
    """
    List sessions with pagination and filters.

    Items are session summaries: the keystroke, command and file-transfer
    recordings are only returned by ``GET /api/sessions/<id>``.

    Query params:
        page        (int)  default 1
        per_page    (int)  default 50, max 200 (``limit`` accepted as alias)
        protocol    (str)
        status      (str)
        active_only (bool) default false
    """
    try:
        page, per_page = parse_pagination(request.args)
    except BadRequest as exc:
        return exc.response()

    base_query = Session.query
    count_query = db.session.query(db.func.count()).select_from(Session)

    protocol = request.args.get("protocol")
    if protocol:
        base_query = base_query.filter(Session.protocol == protocol)
        count_query = count_query.filter(Session.protocol == protocol)

    status = request.args.get("status")
    if status:
        base_query = base_query.filter(Session.status == status)
        count_query = count_query.filter(Session.status == status)

    sensor_id = request.args.get("sensor_id")
    if sensor_id:
        # "local" = recorded by this instance (sensor_id NULL)
        cond = Session.sensor_id.is_(None) if sensor_id == "local" else Session.sensor_id == sensor_id
        base_query = base_query.filter(cond)
        count_query = count_query.filter(cond)

    active_only = request.args.get("active_only", "false").lower() in ("true", "1", "yes")
    if active_only and not status:
        base_query = base_query.filter(Session.status == "active")
        count_query = count_query.filter(Session.status == "active")

    # Use count(*) so SQLite scans a small secondary index, not the full
    # table B-tree (which is bloated by large JSON TEXT columns).
    total = count_query.scalar()
    sessions = (
        base_query
        .options(db.load_only(
            Session.id, Session.source_ip, Session.protocol, Session.start_time,
            Session.end_time, Session.last_activity, Session.duration_seconds,
            Session.commands_count, Session.status, Session.sensor_id,
        ))
        .order_by(Session.start_time.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )

    return jsonify({
        "items": [s.to_summary_dict() for s in sessions],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": page_count(total, per_page),
    })


@sessions_bp.route("/api/sessions/<session_id>", methods=["GET"])
def get_session(session_id: str):
    """Get a session with full data."""
    session = db.session.get(Session, session_id)
    if session is None:
        return jsonify({"error": "Session not found"}), 404

    result = session.to_dict()
    # Include related events
    result["events"] = [e.to_dict() for e in session.events.order_by("timestamp").all()]
    return jsonify(result)


@sessions_bp.route("/api/sessions/<session_id>/replay", methods=["GET"])
def replay_session(session_id: str):
    """
    Get formatted replay data with timestamped entries for the
    frontend replay player.
    """
    recorder = SessionRecorder()
    replay = recorder.get_replay_data(session_id)
    if replay is None:
        return jsonify({"error": "Session not found"}), 404

    return jsonify(replay)


@sessions_bp.route("/api/sessions/<session_id>/identify-malware", methods=["POST"])
def identify_malware(session_id: str):
    """Query ThreatFox and URLhaus for IOCs extracted from the session.

    At most ``MAX_IOCS`` IOCs are looked up, within
    ``ANALYSIS_BUDGET_SECONDS``; ``truncated`` in the result says whether
    either limit cut the analysis short.  One analysis per session runs at
    a time (409 otherwise).
    """
    session = db.session.get(Session, session_id)
    if not session:
        return jsonify({"error": "Session not found"}), 404

    if not Config.ABUSECH_API_KEY:
        return jsonify({"error": "abuse.ch API key not configured"}), 503

    with _analysis_lock:
        if session_id in _analysis_in_flight:
            return jsonify({
                "error": "conflict",
                "message": "Analysis already running for this session",
            }), 409
        _analysis_in_flight.add(session_id)

    try:
        candidates = extract_iocs(session, limit=MAX_IOCS + 1)
        truncated = len(candidates) > MAX_IOCS
        iocs = candidates[:MAX_IOCS]
        deadline = time.monotonic() + ANALYSIS_BUDGET_SECONDS

        threatfox = ThreatFoxService(Config.ABUSECH_API_KEY)
        urlhaus = UrlhausService(Config.ABUSECH_API_KEY)

        all_matches: list[dict] = []
        searched: list[str] = []
        for ioc in iocs:
            if time.monotonic() >= deadline:
                truncated = True
                break
            all_matches.extend(threatfox.search_ioc(ioc))
            searched.append(ioc)
        if time.monotonic() < deadline:
            all_matches.extend(urlhaus.analyze_iocs(searched, deadline=deadline))
        if time.monotonic() >= deadline:
            truncated = True

        result = {
            "iocs_searched": searched,
            "matches": all_matches,
            "truncated": truncated,
            "analyzed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }

        session.threat_intel = json.dumps(result)
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        return jsonify(result)
    finally:
        with _analysis_lock:
            _analysis_in_flight.discard(session_id)
