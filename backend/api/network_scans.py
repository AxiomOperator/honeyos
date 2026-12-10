"""
Network Scans API blueprint.
"""

import logging
import threading

from flask import Blueprint, current_app, jsonify, request

from models import NetworkScan, db
from services.network_scanner import MAX_PORTS_PER_SCAN, NetworkScanner
from utils.helpers import parse_json_field
from utils.pagination import BadRequest, page_count, parse_pagination

logger = logging.getLogger(__name__)

network_scans_bp = Blueprint("network_scans", __name__)

# One scan at a time: each POST used to start its own unbounded thread.
_scan_lock = threading.Lock()
_scan_running = threading.Event()


@network_scans_bp.route("/api/network-scans", methods=["GET"])
def list_scans():
    """
    List network scans with pagination.

    Query params:
        page     (int) default 1
        per_page (int) default 50, max 200 (``limit`` accepted as alias)
    """
    try:
        page, per_page = parse_pagination(request.args)
    except BadRequest as exc:
        return exc.response()

    total = NetworkScan.query.count()
    scans = (
        NetworkScan.query
        .order_by(NetworkScan.timestamp.desc())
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


def _validated_scan_request(data) -> tuple[str, int, int, str]:
    if not isinstance(data, dict):
        raise BadRequest("JSON object body required")
    target_host = data.get("target_host")
    if not isinstance(target_host, str) or not target_host.strip():
        raise BadRequest("target_host is required")
    target_host = target_host.strip()
    if len(target_host) > 253:
        raise BadRequest("target_host is too long")
    try:
        port_start = int(data.get("port_start", 1))
        port_end = int(data.get("port_end", 1024))
    except (TypeError, ValueError):
        raise BadRequest("port_start and port_end must be integers") from None
    if not (1 <= port_start <= port_end <= 65535):
        raise BadRequest("ports must satisfy 1 <= port_start <= port_end <= 65535")
    if port_end - port_start + 1 > MAX_PORTS_PER_SCAN:
        raise BadRequest(f"at most {MAX_PORTS_PER_SCAN} ports per scan")
    scan_type = data.get("scan_type", "tcp")
    if scan_type != "tcp":
        raise BadRequest("scan_type must be 'tcp'")
    return target_host, port_start, port_end, scan_type


@network_scans_bp.route("/api/network-scans", methods=["POST"])
def initiate_scan():
    """
    Initiate a network scan.  Runs in a background thread; only one scan
    runs at a time (409 while one is in progress).

    Body (JSON):
        target_host   (str)  required
        port_start    (int)  default 1
        port_end      (int)  default 1024
        scan_type     (str)  default "tcp" (only "tcp" is supported)
    """
    try:
        target_host, port_start, port_end, scan_type = _validated_scan_request(
            request.get_json(force=True, silent=True))
    except BadRequest as exc:
        return exc.response()

    with _scan_lock:
        if _scan_running.is_set():
            return jsonify({"error": "conflict", "message": "A scan is already running"}), 409
        _scan_running.set()

    # Capture a reference to the app for background thread context
    app = current_app._get_current_object()

    def _run_scan():
        try:
            with app.app_context():
                try:
                    scanner = NetworkScanner()
                    result = scanner.scan_ports(target_host, (port_start, port_end))
                    result["scan_type"] = scan_type
                    scanner.save_scan_result(result)
                finally:
                    db.session.remove()
        except Exception:
            logger.exception("Network scan of %s (%d-%d) failed",
                             target_host, port_start, port_end)
        finally:
            _scan_running.clear()

    try:
        threading.Thread(target=_run_scan, daemon=True, name="network-scan").start()
    except Exception:
        _scan_running.clear()
        raise

    return jsonify({
        "message": "Scan initiated",
        "target_host": target_host,
        "port_range": [port_start, port_end],
        "scan_type": scan_type,
    }), 202


@network_scans_bp.route("/api/network-scans/<scan_id>/changes", methods=["GET"])
def get_scan_changes(scan_id: str):
    """Compare a scan with its predecessor and return changes."""
    scan = db.session.get(NetworkScan, scan_id)
    if scan is None:
        return jsonify({"error": "Scan not found"}), 404

    current_ports = parse_json_field(scan.discovered_ports) or []

    if not scan.previous_scan_id:
        return jsonify({
            "scan_id": scan_id,
            "previous_scan_id": None,
            "changes_detected": False,
            "new_ports": current_ports,
            "closed_ports": [],
            "unchanged_ports": [],
            "message": "No previous scan to compare against",
        })

    previous = db.session.get(NetworkScan, scan.previous_scan_id)
    previous_ports = parse_json_field(previous.discovered_ports) if previous else []

    scanner = NetworkScanner()
    changes = scanner.detect_changes(current_ports, previous_ports or [])

    return jsonify({
        "scan_id": scan_id,
        "previous_scan_id": scan.previous_scan_id,
        **changes,
    })
