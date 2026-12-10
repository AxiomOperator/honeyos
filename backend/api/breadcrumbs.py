"""
Breadcrumbs API: create, list, download and delete plantable lure files.

Importing ``models.platform`` here registers the breadcrumbs table before
``create_app`` runs ``db.create_all()``.

In read-only (demo) mode file contents and downloads are withheld: a
visitor who learned a lure's credentials could fire false alerts.
"""

import json
import logging

from flask import Blueprint, Response, current_app, jsonify, request

from models import Event, db
from models.platform import Breadcrumb
from services import breadcrumbs as svc

logger = logging.getLogger(__name__)

breadcrumbs_bp = Blueprint("breadcrumbs", __name__)

_MAX_LABEL = 200
_MAX_HOST = 255


def _read_only() -> bool:
    return bool(current_app.config.get("READ_ONLY", False))


def _last_trigger_event(crumb_id: str) -> dict | None:
    """Source IP and protocol of the newest event this breadcrumb fired."""
    needle = f'"breadcrumb_id": {json.dumps(crumb_id)}'
    event = (Event.query.filter(Event.details.contains(needle))
             .order_by(Event.timestamp.desc()).first())
    if event is None:
        return None
    return {
        "event_id": event.id,
        "source_ip": event.source_ip,
        "protocol": event.protocol,
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
    }


def _serialize(crumb: Breadcrumb, with_content: bool) -> dict:
    data = crumb.to_dict(include_content=with_content and not _read_only())
    data["last_trigger"] = _last_trigger_event(crumb.id) if crumb.trigger_count else None
    return data


@breadcrumbs_bp.route("/api/breadcrumbs/types", methods=["GET"])
def list_breadcrumb_types():
    """The lure types that can be generated, with where to plant each."""
    return jsonify({"types": svc.list_types()})


@breadcrumbs_bp.route("/api/breadcrumbs", methods=["GET"])
def list_breadcrumbs():
    crumbs = Breadcrumb.query.order_by(Breadcrumb.created_at.desc()).all()
    return jsonify({
        "breadcrumbs": [_serialize(c, with_content=False) for c in crumbs],
        "default_host": svc.resolve_host(request_host=request.host),
    })


@breadcrumbs_bp.route("/api/breadcrumbs", methods=["POST"])
def create_breadcrumb():
    """Body: {type, label, host?}.  Returns the breadcrumb with its files."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "validation", "message": "Expected a JSON object body"}), 400
    type_ = str(data.get("type") or "")
    if type_ not in svc.TYPES:
        return jsonify({
            "error": "validation",
            "message": f"type must be one of: {', '.join(svc.TYPES)}",
        }), 400
    label = str(data.get("label") or "").strip()
    if not label:
        return jsonify({"error": "validation",
                        "message": "label is required: say where this will be planted"}), 400
    if len(label) > _MAX_LABEL:
        return jsonify({"error": "validation", "message": f"label is limited to {_MAX_LABEL} characters"}), 400
    host = str(data.get("host") or "").strip()
    if len(host) > _MAX_HOST or any(ch.isspace() or ch in "\\/'\"" for ch in host):
        return jsonify({"error": "validation", "message": "host must be a hostname or IP address"}), 400

    crumb = svc.create(type_, label, svc.resolve_host(host, request.host))
    return jsonify(_serialize(crumb, with_content=True)), 201


@breadcrumbs_bp.route("/api/breadcrumbs/<crumb_id>", methods=["GET"])
def get_breadcrumb(crumb_id: str):
    crumb = db.session.get(Breadcrumb, crumb_id)
    if crumb is None:
        return jsonify({"error": "not_found", "message": "Breadcrumb not found"}), 404
    return jsonify(_serialize(crumb, with_content=True))


@breadcrumbs_bp.route("/api/breadcrumbs/<crumb_id>/download", methods=["GET"])
def download_breadcrumb(crumb_id: str):
    """The primary file, or ``?file=<filename>`` for another of its files."""
    if _read_only():
        return jsonify({"error": "read_only", "message": "Downloads are disabled in read-only mode"}), 403
    crumb = db.session.get(Breadcrumb, crumb_id)
    if crumb is None:
        return jsonify({"error": "not_found", "message": "Breadcrumb not found"}), 404
    files = crumb.file_list()
    wanted = request.args.get("file")
    chosen = next((f for f in files if f.get("filename") == wanted), None) if wanted else (files[0] if files else None)
    if chosen is None:
        return jsonify({"error": "not_found", "message": "File not found"}), 404
    filename = str(chosen.get("filename") or "breadcrumb.txt").replace('"', "")
    return Response(
        str(chosen.get("content") or ""),
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@breadcrumbs_bp.route("/api/breadcrumbs/<crumb_id>", methods=["DELETE"])
def delete_breadcrumb(crumb_id: str):
    crumb = db.session.get(Breadcrumb, crumb_id)
    if crumb is None:
        return jsonify({"error": "not_found", "message": "Breadcrumb not found"}), 404
    svc.delete(crumb)
    return jsonify({"message": "Breadcrumb deleted; its credentials no longer raise alerts"})
