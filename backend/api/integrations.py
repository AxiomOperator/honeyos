"""
Integrations API: event forwarding (syslog / CEF / HTTP JSON lines) and the
multi-sensor status.

    GET  /api/integrations                    overview
    GET  /api/integrations/forwarding         effective config (secrets masked) + stats
    PUT  /api/integrations/forwarding         save config (masked values keep the stored secret)
    POST /api/integrations/forwarding/test    send one test event now

Forwarding settings start from the ``FORWARD_*`` environment variables;
what is saved here overrides them and takes effect immediately.
"""

from flask import Blueprint, jsonify, request

from api.alerts import MASK, _mask_url, merge_config as merge_secret_config
from services import forwarder as fwd
from services import sensor_link as link_module

integrations_bp = Blueprint("integrations", __name__)


def _mask(cfg: dict) -> dict:
    out = {
        "syslog": dict(cfg.get("syslog") or {}),
        "http": dict(cfg.get("http") or {}),
        "queue_size": cfg.get("queue_size"),
        "batch_size": cfg.get("batch_size"),
    }
    http = out["http"]
    if http.get("url"):
        http["url"] = _mask_url(http["url"])
    http["headers"] = {k: MASK if v else v for k, v in (http.get("headers") or {}).items()}
    return out


def _forwarding_view() -> dict:
    cfg = fwd.effective_config()
    return {
        "config": _mask(cfg),
        "saved_in_dashboard": bool(fwd.stored_config()),
        "active_outputs": sorted(fwd.forwarder.outputs),
        "stats": fwd.forwarder.stats(),
        "options": {"syslog_protocols": list(fwd.SYSLOG_PROTOCOLS),
                    "syslog_formats": list(fwd.SYSLOG_FORMATS)},
    }


def _merge_incoming(incoming: dict) -> dict:
    """Apply a (possibly partial, possibly masked) update to the effective config."""
    current = fwd.effective_config()
    merged = {
        "syslog": dict(current.get("syslog") or {}),
        "http": dict(current.get("http") or {}),
        "queue_size": current.get("queue_size"),
        "batch_size": current.get("batch_size"),
    }
    for section in ("syslog", "http"):
        if section in incoming:
            if not isinstance(incoming[section], dict):
                raise fwd.ConfigError(f"{section} must be an object")
            merged[section].update(merge_secret_config(current.get(section) or {}, incoming[section]))
    for key in ("queue_size", "batch_size"):
        if key in incoming:
            merged[key] = incoming[key]
    return merged


@integrations_bp.route("/api/integrations", methods=["GET"])
def overview():
    """{"forwarding": {...}, "sensor": {"mode", "link"}}"""
    link = link_module.sensor_link
    return jsonify({
        "forwarding": _forwarding_view(),
        "sensor": {
            "mode": link_module.sensor_mode(),
            "version": link_module.honeyos_version(),
            "link": link.stats() if link else None,
        },
    })


@integrations_bp.route("/api/integrations/forwarding", methods=["GET"])
def get_forwarding():
    return jsonify(_forwarding_view())


@integrations_bp.route("/api/integrations/forwarding", methods=["PUT"])
def put_forwarding():
    """Body: {"syslog": {...}, "http": {...}, "queue_size": n, "batch_size": n}
    (any subset).  Returns the same shape as GET."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "bad_request", "message": "Expected a JSON object body"}), 400
    try:
        cfg = fwd.validate_config(_merge_incoming(data))
    except fwd.ConfigError as exc:
        return jsonify({"error": "bad_request", "message": str(exc)}), 400
    fwd.save_config(cfg)
    fwd.forwarder.configure(cfg)
    return jsonify(_forwarding_view())


@integrations_bp.route("/api/integrations/forwarding/test", methods=["POST"])
def test_forwarding():
    """Body (optional): {"output": "syslog"|"http", "config": {...unsaved changes}}.
    Response: {"results": {"syslog": {"ok": bool, "error": str|null}, ...}}"""
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    only = data.get("output")
    if only is not None and only not in ("syslog", "http"):
        return jsonify({"error": "bad_request", "message": "output must be syslog or http"}), 400
    try:
        cfg = fwd.validate_config(_merge_incoming(data.get("config") or {}))
    except fwd.ConfigError as exc:
        return jsonify({"error": "bad_request", "message": str(exc)}), 400
    results = fwd.EventForwarder.test(cfg, only)
    if not results:
        return jsonify({"error": "bad_request",
                        "message": "No forwarding output is enabled"}), 400
    return jsonify({"results": results})
