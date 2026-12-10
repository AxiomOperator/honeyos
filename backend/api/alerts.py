"""
Alerts API blueprint.

Alert configs hold credentials (SMTP passwords, webhook auth headers, Slack
webhook URLs).  They are never returned in clear: GET responses mask them,
and an update that sends a masked value back keeps the stored secret.
"""

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import urlsplit, urlunsplit

from flask import Blueprint, current_app, jsonify, request

from models import Alert, Event, db
from services.alert_service import ALERT_TYPES, AlertService
from utils.helpers import generate_id

alerts_bp = Blueprint("alerts", __name__)

MASK = "•" * 8  # ••••••••

# Config keys whose whole value is a secret.  An ntfy topic is one too:
# anyone who knows it can read (and post to) the channel.
SECRET_KEYS = frozenset({
    "smtp_password", "password", "secret", "token", "api_key", "webhook_url",
    "topic", "user_key", "app_token", "access_token",
})

# Config fields per channel type, for the dashboard's form.
CHANNEL_FIELDS = {
    "email": {"required": ["to_addresses"],
              "optional": ["smtp_host", "smtp_port", "smtp_username", "smtp_password",
                           "smtp_use_tls", "from_address", "subject_prefix"]},
    "webhook": {"required": ["url"], "optional": ["headers"]},
    "slack": {"required": ["webhook_url"], "optional": []},
    "ntfy": {"required": ["topic"], "optional": ["server", "token", "priority"]},
    "teams": {"required": ["webhook_url"], "optional": []},
    "discord": {"required": ["webhook_url"], "optional": ["username"]},
    "pushover": {"required": ["user_key", "app_token"], "optional": ["device", "sound", "priority"]},
}


def _mask_url(url: str) -> str:
    """Keep scheme and host of a webhook URL; hide credentials, path and query,
    which often carry the token (e.g. Discord/Teams webhook URLs)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return MASK
    if not parts.scheme or not parts.hostname:
        return MASK
    host = parts.hostname
    if parts.port:
        host = f"{host}:{parts.port}"
    if parts.username or parts.path not in ("", "/") or parts.query or parts.fragment:
        return urlunsplit((parts.scheme, host, "/" + MASK, "", ""))
    return url


def mask_config(config: dict) -> dict:
    """Return a copy of an alert config with secrets replaced by MASK."""
    masked: dict = {}
    for key, value in config.items():
        if key in SECRET_KEYS and value:
            masked[key] = MASK
        elif key == "headers" and isinstance(value, dict):
            masked[key] = {h: MASK if v else v for h, v in value.items()}
        elif key == "url" and isinstance(value, str) and value:
            masked[key] = _mask_url(value)
        else:
            masked[key] = value
    return masked


def _is_masked(value) -> bool:
    return isinstance(value, str) and MASK in value


def merge_config(stored: dict, incoming: dict) -> dict:
    """Apply an incoming config, keeping stored secrets the client echoed
    back in masked form."""
    merged: dict = {}
    for key, value in incoming.items():
        if key == "headers" and isinstance(value, dict):
            old_headers = stored.get("headers") if isinstance(stored.get("headers"), dict) else {}
            merged[key] = {
                h: old_headers.get(h, "") if _is_masked(v) else v
                for h, v in value.items()
            }
        elif _is_masked(value):
            merged[key] = stored.get(key, "")
        else:
            merged[key] = value
    return merged


def alert_to_public_dict(alert: Alert) -> dict:
    data = alert.to_dict()
    if isinstance(data.get("config"), dict):
        data["config"] = mask_config(data["config"])
    return data


def _json_body() -> dict | None:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _bad_body():
    return jsonify({
        "error": "Expected a JSON object body (Content-Type: application/json)",
    }), 400


def _stored_config(alert: Alert) -> dict:
    try:
        value = json.loads(alert.config) if isinstance(alert.config, str) else (alert.config or {})
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


@alerts_bp.route("/api/alerts/channels", methods=["GET"])
def list_channel_types():
    """Supported channel types with their config fields and secret keys."""
    return jsonify({
        "types": [
            {"type": t, **CHANNEL_FIELDS[t],
             "secret_fields": sorted(k for k in CHANNEL_FIELDS[t]["required"] + CHANNEL_FIELDS[t]["optional"]
                                     if k in SECRET_KEYS)}
            for t in ALERT_TYPES
        ],
        "builtin_notifications": ["internal_contact", "incident_opened", "incident_escalated"],
    })


def _bad_type(alert_type):
    return jsonify({
        "error": f"alert_type must be one of: {', '.join(ALERT_TYPES)}",
    }), 400


@alerts_bp.route("/api/alerts", methods=["GET"])
def list_alerts():
    """List all alert rules (secrets masked)."""
    alerts = Alert.query.order_by(Alert.name).all()
    return jsonify([alert_to_public_dict(a) for a in alerts])


@alerts_bp.route("/api/alerts", methods=["POST"])
def create_alert():
    """Create a new alert rule."""
    data = _json_body()
    if data is None:
        return _bad_body()

    for field in ("name", "alert_type"):
        if field not in data:
            return jsonify({"error": f"Missing required field: {field}"}), 400

    config = data.get("config", {})
    if not isinstance(config, dict):
        return jsonify({"error": "config must be an object"}), 400
    if data["alert_type"] not in ALERT_TYPES:
        return _bad_type(data["alert_type"])

    alert = Alert(
        id=generate_id(),
        name=data["name"],
        enabled=data.get("enabled", True),
        alert_type=data["alert_type"],
        config=json.dumps(config),
        conditions=json.dumps(data.get("conditions", {})),
        send_count=0,
    )
    db.session.add(alert)
    db.session.commit()

    return jsonify(alert_to_public_dict(alert)), 201


@alerts_bp.route("/api/alerts/<alert_id>", methods=["PUT"])
def update_alert(alert_id: str):
    """Update an existing alert rule."""
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found"}), 404

    data = _json_body()
    if data is None:
        return _bad_body()

    if "name" in data:
        alert.name = data["name"]
    if "enabled" in data:
        alert.enabled = bool(data["enabled"])
    if "alert_type" in data:
        if data["alert_type"] not in ALERT_TYPES:
            return _bad_type(data["alert_type"])
        alert.alert_type = data["alert_type"]
    if "config" in data:
        if not isinstance(data["config"], dict):
            return jsonify({"error": "config must be an object"}), 400
        alert.config = json.dumps(merge_config(_stored_config(alert), data["config"]))
    if "conditions" in data:
        alert.conditions = json.dumps(data["conditions"])

    db.session.commit()
    return jsonify(alert_to_public_dict(alert))


@alerts_bp.route("/api/alerts/<alert_id>", methods=["DELETE"])
def delete_alert(alert_id: str):
    """Delete an alert rule / channel."""
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found"}), 404
    db.session.delete(alert)
    db.session.commit()
    return jsonify({"status": "deleted", "id": alert_id})


@alerts_bp.route("/api/alerts/<alert_id>/test", methods=["POST"])
def test_alert(alert_id: str):
    """Send a test notification for an alert rule."""
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found"}), 404

    # Create a synthetic event for testing
    test_event = Event(
        id="test-" + generate_id(),
        event_type="test",
        protocol="test",
        source_ip="127.0.0.1",
        source_port=0,
        destination_port=0,
        timestamp=datetime.now(timezone.utc),
        severity="medium",
    )

    # AlertService reads settings as attributes (it is normally given the
    # Config class); app.config is a dict, so expose its keys as attributes
    # or the .env SMTP/Slack defaults would be silently ignored.
    service = AlertService(config=SimpleNamespace(**current_app.config))
    success = service.send_alert(alert, test_event)

    if success:
        return jsonify({"message": "Test alert sent successfully"})
    else:
        return jsonify({"error": "Failed to send test alert"}), 500
