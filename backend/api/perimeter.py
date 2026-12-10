"""
Perimeter API blueprint.

Provides endpoints for declared port management, drift detection,
Censys exposure lookups, and banner comparison.
"""

import logging

from flask import Blueprint, current_app, jsonify, request

from models import DeclaredPort, PerimeterScan, CensysSnapshot, db
from models import _iso_utc
from utils.pagination import BadRequest, page_count, parse_pagination

logger = logging.getLogger(__name__)

perimeter_bp = Blueprint("perimeter", __name__)


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

@perimeter_bp.route("/api/perimeter/status", methods=["GET"])
def perimeter_status():
    """Summary of current perimeter state."""
    from config import Config

    svc = current_app.perimeter_service
    ip = svc.detect_public_ip()

    last_scan = PerimeterScan.query.order_by(PerimeterScan.timestamp.desc()).first()
    declared_count = DeclaredPort.query.count()

    snapshot = CensysSnapshot.query.filter_by(ip=ip).first() if ip else None

    return jsonify({
        "public_ip": ip,
        "censys_configured": bool(Config.CENSYS_API_TOKEN),
        "drift_detected": last_scan.drift_detected if last_scan else False,
        "honeypot_flagged": snapshot.honeypot_flagged if snapshot else False,
        "last_scan": _iso_utc(last_scan.timestamp) if last_scan else None,
        "declared_count": declared_count,
        "unexpected_count": len(last_scan.to_dict().get("unexpected_ports") or []) if last_scan else 0,
        "missing_count": len(last_scan.to_dict().get("missing_ports") or []) if last_scan else 0,
    })


# ---------------------------------------------------------------------------
# Declared Ports
# ---------------------------------------------------------------------------

@perimeter_bp.route("/api/perimeter/declared-ports", methods=["GET"])
def list_declared_ports():
    """List all declared ports."""
    ports = DeclaredPort.query.order_by(DeclaredPort.port).all()
    return jsonify({"items": [p.to_dict() for p in ports]})


@perimeter_bp.route("/api/perimeter/declared-ports", methods=["POST"])
def add_declared_port():
    """Add a user-declared port."""
    data = request.get_json(force=True, silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "validation", "message": "JSON object body required"}), 400
    port = data.get("port")
    label = data.get("label", "")
    transport = data.get("transport", "tcp")

    if not port or not label:
        return jsonify({"error": "validation", "message": "port and label are required"}), 400
    if isinstance(port, bool):
        port = None
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = None
    if port is None or not 1 <= port <= 65535:
        return jsonify({"error": "validation", "message": "port must be an integer 1-65535"}), 400
    if transport not in ("tcp", "udp"):
        return jsonify({"error": "validation", "message": "transport must be 'tcp' or 'udp'"}), 400
    if not isinstance(label, str) or len(label) > 128:
        return jsonify({"error": "validation", "message": "label must be a string of at most 128 characters"}), 400

    existing = DeclaredPort.query.filter_by(port=port, transport=transport).first()
    if existing:
        return jsonify({"error": "conflict", "message": f"Port {port}/{transport} already declared"}), 409

    dp = DeclaredPort(port=port, transport=transport, label=label, source="user")
    db.session.add(dp)
    db.session.commit()
    return jsonify(dp.to_dict()), 201


@perimeter_bp.route("/api/perimeter/declared-ports/<int:port_id>", methods=["DELETE"])
def remove_declared_port(port_id: int):
    """Remove a user-declared port. Rejects honeypot-sourced entries."""
    dp = db.session.get(DeclaredPort, port_id)
    if not dp:
        return jsonify({"error": "not_found", "message": "Declared port not found"}), 404
    if dp.source == "honeypot":
        return jsonify({"error": "forbidden", "message": "Cannot remove honeypot-managed port. Disable the honeypot instead."}), 403

    db.session.delete(dp)
    db.session.commit()
    return "", 204


@perimeter_bp.route("/api/perimeter/declared-ports/sync", methods=["POST"])
def sync_declared_ports():
    """Re-sync declared ports from enabled honeypots."""
    svc = current_app.perimeter_service
    svc.sync_honeypot_ports()
    ports = DeclaredPort.query.order_by(DeclaredPort.port).all()
    return jsonify({"items": [p.to_dict() for p in ports]})


# ---------------------------------------------------------------------------
# Drift Scans
# ---------------------------------------------------------------------------

@perimeter_bp.route("/api/perimeter/scans", methods=["GET"])
def list_scans():
    """Paginated list of drift scan results (per_page default 20, max 200)."""
    try:
        page, per_page = parse_pagination(request.args, default_per_page=20)
    except BadRequest as exc:
        return exc.response()

    total = PerimeterScan.query.count()
    scans = (
        PerimeterScan.query.order_by(PerimeterScan.timestamp.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )

    return jsonify({
        "items": [s.to_dict() for s in scans],
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": page_count(total, per_page),
    })


@perimeter_bp.route("/api/perimeter/scan", methods=["POST"])
def trigger_scan():
    """Trigger a drift check and return the result."""
    svc = current_app.perimeter_service
    try:
        result = svc.run_drift_check()
    except PermissionError as exc:
        return jsonify({"error": "forbidden", "message": str(exc)}), 403
    if not result:
        return jsonify({"error": "failed", "message": "Could not detect public IP"}), 500
    return jsonify(result), 201


# ---------------------------------------------------------------------------
# Censys
# ---------------------------------------------------------------------------

@perimeter_bp.route("/api/perimeter/censys", methods=["GET"])
def get_censys():
    """Latest CensysSnapshot for our public IP."""
    svc = current_app.perimeter_service
    ip = svc.detect_public_ip()
    if not ip:
        return jsonify(None)

    snapshot = CensysSnapshot.query.filter_by(ip=ip).first()
    return jsonify(snapshot.to_dict() if snapshot else None)


@perimeter_bp.route("/api/perimeter/censys/refresh", methods=["POST"])
def refresh_censys():
    """Trigger a fresh Censys lookup."""
    from config import Config

    if not Config.CENSYS_API_TOKEN:
        logger.warning("Censys refresh requested but CENSYS_API_TOKEN not set")
        return jsonify({"error": "not_configured", "message": "CENSYS_API_TOKEN not set"}), 400

    svc = current_app.perimeter_service
    ip = svc.detect_public_ip()
    if not ip:
        logger.warning("Censys refresh: could not detect public IP")
        return jsonify({"error": "failed", "message": "Could not detect public IP"}), 500

    logger.info("Refreshing Censys snapshot for %s", ip)
    try:
        snapshot = svc.lookup_censys(ip)
    except PermissionError as exc:
        logger.warning("Censys API rejected: %s", exc)
        return jsonify({"error": "forbidden", "message": str(exc)}), 403
    if not snapshot:
        return jsonify({"error": "failed", "message": "Censys lookup returned no data"}), 404
    logger.info("Censys snapshot refreshed: %d services found", len(snapshot.to_dict().get("ports_data") or []))
    return jsonify(snapshot.to_dict())


# ---------------------------------------------------------------------------
# Banner Comparison
# ---------------------------------------------------------------------------

@perimeter_bp.route("/api/perimeter/banners", methods=["GET"])
def banner_comparison():
    """Compare configured honeypot banners against Censys-captured banners."""
    svc = current_app.perimeter_service
    results = svc.get_banner_comparison()
    return jsonify({"items": results})
