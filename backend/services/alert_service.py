"""
AlertService -- evaluates alert conditions, dispatches notifications.

Matching runs on the caller's thread (it is a cheap DB read), but sending
does not: notifications go through SMTP or HTTP with multi-second timeouts,
and the caller is usually a honeypot handler thread.  Matched alerts are
queued to a single background worker.  The cooldown is claimed atomically
in the database before queueing, so concurrent events cannot both pass the
cooldown check and send duplicates.

Besides per-rule alerts (matched against every event, with a cooldown) the
service sends *built-in notifications*: first internal contact, new
incident, incident escalation.  Those are already de-duplicated by the
incident tracker, so they bypass rule conditions and cooldowns and go to
every enabled channel, except channels whose conditions say
``{"builtin_notifications": false}``.  A global per-minute budget stops a
flood of (possibly spoofed) sources from spamming every channel.
"""

import logging
import queue
import smtplib
import threading
import time
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from types import SimpleNamespace

import requests

from models import Alert, db
from utils.helpers import parse_json_field

logger = logging.getLogger(__name__)

# Pending notifications beyond this are dropped (and logged) rather than
# letting an event flood grow memory without bound.
MAX_QUEUED_ALERTS = 1000

# Every request a channel makes uses this timeout (seconds).
SEND_TIMEOUT = 10

ALERT_TYPES = ("email", "webhook", "slack", "ntfy", "teams", "discord", "pushover")

# ntfy priorities (1 min .. 5 max) and Pushover priorities (-2 .. 2).
_NTFY_PRIORITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_PUSHOVER_PRIORITY = {"critical": 1, "high": 0, "medium": 0, "low": -1, "info": -1}
# Discord embed colours.
_DISCORD_COLOR = {"critical": 0xD32F2F, "high": 0xF57C00, "medium": 0xFBC02D,
                  "low": 0x1976D2, "info": 0x757575}


def _truncate(text, limit: int) -> str:
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "\u2026"


def payload_fields(payload: dict) -> list[tuple[str, str]]:
    """Human-readable (name, value) pairs for card-style channels."""
    pairs = (
        ("Source IP", payload.get("source_ip")),
        ("Protocol", payload.get("protocol")),
        ("Event", payload.get("event_type")),
        ("Severity", payload.get("severity")),
        ("Incident", payload.get("incident_id")),
        ("Sensor", payload.get("sensor_id")),
        ("Time", payload.get("timestamp")),
    )
    return [(name, str(value)) for name, value in pairs if value not in (None, "")]


def _snapshot_event(event) -> SimpleNamespace:
    """Copy the fields a payload needs, detached from the ORM session."""
    return SimpleNamespace(
        id=event.id,
        event_type=event.event_type,
        protocol=event.protocol,
        source_ip=event.source_ip,
        destination_port=event.destination_port,
        severity=event.severity,
        timestamp=event.timestamp,
        incident_id=getattr(event, "incident_id", None),
        sensor_id=getattr(event, "sensor_id", None),
    )


class AlertService:
    """Evaluate alert rules and dispatch notifications."""

    def __init__(self, config=None, async_send: bool = True):
        """*config* may be a config class/object (attribute access) or a
        mapping such as ``flask.current_app.config``.  With *async_send*
        False, matched alerts are sent on the calling thread."""
        self.config = config or {}
        self.async_send = async_send
        self.cooldown_seconds = int(self._cfg("ALERT_COOLDOWN_SECONDS", 300))
        self._queue: queue.Queue = queue.Queue(maxsize=MAX_QUEUED_ALERTS)
        self._worker: threading.Thread | None = None
        self._worker_lock = threading.Lock()
        # Built-in notification budget (sliding one-minute window).
        self.builtin_per_minute = int(self._cfg("BUILTIN_ALERTS_PER_MINUTE", 30))
        self._builtin_times: list[float] = []
        self._builtin_lock = threading.Lock()
        self.builtin_dropped = 0

    def _cfg(self, key: str, default=None):
        """Read a setting from either a mapping or an attribute-style config."""
        if isinstance(self.config, Mapping):
            value = self.config.get(key, default)
        else:
            value = getattr(self.config, key, default)
        return default if value is None else value

    # ------------------------------------------------------------------
    # Condition evaluation
    # ------------------------------------------------------------------

    def check_conditions(self, event) -> None:
        """
        Iterate over all enabled alerts and evaluate their conditions
        against *event*.  Each match whose cooldown can be claimed is sent
        (in the background unless ``async_send`` is False).
        """
        alerts = Alert.query.filter_by(enabled=True).all()

        for alert in alerts:
            conditions = parse_json_field(alert.conditions) or {}
            if not self._matches(conditions, event):
                continue
            if not self._claim_cooldown(alert):
                continue
            if self.async_send:
                self._enqueue(alert.id, ("event", _snapshot_event(event)))
            else:
                self.send_alert(alert, event)

    # ------------------------------------------------------------------
    # Built-in notifications (internal contact, incidents)
    # ------------------------------------------------------------------

    def _take_builtin_budget(self) -> bool:
        if self.builtin_per_minute <= 0:
            return True
        now = time.monotonic()
        with self._builtin_lock:
            self._builtin_times = [t for t in self._builtin_times if now - t < 60]
            if len(self._builtin_times) >= self.builtin_per_minute:
                self.builtin_dropped += 1
                return False
            self._builtin_times.append(now)
            return True

    @staticmethod
    def _accepts_builtin(alert: Alert) -> bool:
        conditions = parse_json_field(alert.conditions) or {}
        return conditions.get("builtin_notifications", True) is not False

    def notify(self, notification: dict) -> int:
        """Send a built-in notification to every enabled channel.

        *notification* carries ``kind``, ``subject``, ``body``, ``severity``
        and event context (see :func:`services.incidents.incident_notification`).
        Returns the number of channels it was queued (or sent) to.
        """
        if not self._take_builtin_budget():
            logger.warning(
                "Built-in notification budget (%d/min) exhausted; dropped %s for %s",
                self.builtin_per_minute, notification.get("kind"), notification.get("source_ip"))
            return 0
        try:
            alerts = [a for a in Alert.query.filter_by(enabled=True).all()
                      if self._accepts_builtin(a)]
        except Exception:
            db.session.rollback()
            logger.exception("Could not load alert channels for %s", notification.get("kind"))
            return 0
        if not alerts:
            logger.warning("%s: %s (no alert channel configured)",
                           notification.get("kind"), notification.get("subject"))
            return 0
        for alert in alerts:
            if self.async_send:
                self._enqueue(alert.id, ("notification", dict(notification)))
            else:
                self.send_notification(alert, notification)
        return len(alerts)

    def _matches(self, conditions: dict, event) -> bool:
        """
        Return True if the event satisfies every condition key.

        Supported condition keys:
        - event_type : exact match
        - protocol   : exact match (case-insensitive)
        - severity   : list of acceptable severities
        - source_ip  : exact match
        """
        if not conditions:
            return True  # no conditions = always fire

        if "event_type" in conditions:
            if event.event_type != conditions["event_type"]:
                return False

        if "protocol" in conditions:
            if (event.protocol or "").lower() != str(conditions["protocol"]).lower():
                return False

        if "severity" in conditions:
            allowed = conditions["severity"]
            if isinstance(allowed, str):
                allowed = [allowed]
            if event.severity not in allowed:
                return False

        if "source_ip" in conditions:
            if event.source_ip != conditions["source_ip"]:
                return False

        return True

    def _claim_cooldown(self, alert: Alert) -> bool:
        """Atomically take the alert's cooldown slot.

        A single UPDATE sets ``last_sent`` only if the cooldown has expired,
        so of several concurrent events exactly one wins.  Returns True if
        this caller may send.  The slot is kept even if the send then fails,
        which stops a broken endpoint from being retried on every event.
        """
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.cooldown_seconds)
        try:
            result = db.session.execute(
                db.update(Alert)
                .where(
                    Alert.id == alert.id,
                    db.or_(Alert.last_sent.is_(None), Alert.last_sent <= cutoff),
                )
                .values(last_sent=now)
                .execution_options(synchronize_session=False)
            )
            db.session.commit()
        except Exception:
            db.session.rollback()
            logger.exception("Failed to claim cooldown for alert %s", alert.id)
            return False
        return result.rowcount == 1

    # ------------------------------------------------------------------
    # Background worker
    # ------------------------------------------------------------------

    def _enqueue(self, alert_id: str, item: tuple) -> None:
        """Queue ``("event", snapshot)`` or ``("notification", payload)``."""
        from flask import current_app

        try:
            app = current_app._get_current_object()
        except RuntimeError:
            logger.warning("Alert %s not queued: no application context", alert_id)
            return
        self._ensure_worker()
        try:
            self._queue.put_nowait((app, alert_id, item))
        except queue.Full:
            logger.warning("Alert queue full; dropping alert %s (%s)", alert_id, item[0])

    def _ensure_worker(self) -> None:
        with self._worker_lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._worker_loop, daemon=True, name="alert-sender")
                self._worker.start()

    def _worker_loop(self) -> None:
        while True:
            app, alert_id, (kind, data) = self._queue.get()
            try:
                with app.app_context():
                    try:
                        alert = db.session.get(Alert, alert_id)
                        if alert is not None and alert.enabled:
                            if kind == "notification":
                                self.send_notification(alert, data)
                            else:
                                self.send_alert(alert, data)
                    finally:
                        db.session.remove()
            except Exception:
                logger.exception("Alert worker failed for alert %s", alert_id)
            finally:
                self._queue.task_done()

    def wait_for_pending(self, timeout: float = 5.0) -> bool:
        """Block until queued alerts have been processed (tests, shutdown)."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        return True

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------

    def send_alert(self, alert: Alert, event) -> bool:
        """Send a per-rule alert for *event* and update bookkeeping."""
        return self.deliver(alert, self._build_payload(alert, event))

    def send_notification(self, alert: Alert, notification: dict) -> bool:
        """Send a built-in notification through *alert*'s channel."""
        payload = dict(notification)
        payload["alert_id"] = alert.id
        payload["alert_name"] = alert.name
        return self.deliver(alert, payload)

    def deliver(self, alert: Alert, payload: dict) -> bool:
        """Route *payload* to the alert's channel and update bookkeeping."""
        alert_config = parse_json_field(alert.config) or {}
        success = False

        try:
            if alert.alert_type == "email":
                success = self.send_email(alert_config, payload["subject"], payload["body"])
            elif alert.alert_type == "webhook":
                success = self.send_webhook(alert_config, payload)
            elif alert.alert_type == "slack":
                success = self.send_slack(alert_config, payload)
            elif alert.alert_type == "ntfy":
                success = self.send_ntfy(alert_config, payload)
            elif alert.alert_type == "teams":
                success = self.send_teams(alert_config, payload)
            elif alert.alert_type == "discord":
                success = self.send_discord(alert_config, payload)
            elif alert.alert_type == "pushover":
                success = self.send_pushover(alert_config, payload)
            else:
                logger.warning("Unknown alert type: %s", alert.alert_type)
        except Exception:
            logger.exception("Failed to send alert %s", alert.id)

        if success:
            try:
                db.session.execute(
                    db.update(Alert)
                    .where(Alert.id == alert.id)
                    .values(
                        last_sent=datetime.now(timezone.utc),
                        send_count=db.func.coalesce(Alert.send_count, 0) + 1,
                    )
                    .execution_options(synchronize_session=False)
                )
                db.session.commit()
                db.session.refresh(alert)
            except Exception:
                db.session.rollback()
                logger.exception("Failed to record send for alert %s", alert.id)
            logger.info("Alert %s (%s) sent successfully", alert.name, alert.alert_type)

        return success

    # ------------------------------------------------------------------
    # Channel implementations
    # ------------------------------------------------------------------

    def send_email(self, config: dict, subject: str, body: str) -> bool:
        """Send an alert email via SMTP."""
        smtp_host = config.get("smtp_host") or self._cfg("SMTP_HOST", "")
        smtp_port = int(config.get("smtp_port") or self._cfg("SMTP_PORT", 587))
        smtp_user = config.get("smtp_username") or self._cfg("SMTP_USERNAME", "")
        smtp_pass = config.get("smtp_password") or self._cfg("SMTP_PASSWORD", "")
        use_tls = config.get("smtp_use_tls", self._cfg("SMTP_USE_TLS", True))
        from_addr = config.get("from_address") or self._cfg("SMTP_FROM_ADDRESS", "honeyos@localhost")
        to_addrs = config.get("to_addresses") or config.get("to_address") or []
        if isinstance(to_addrs, str):
            # Older dashboards saved a single "to_address" string; accept a
            # comma-separated string either way.
            to_addrs = [a.strip() for a in to_addrs.split(",") if a.strip()]
        prefix = config.get("subject_prefix")
        if isinstance(prefix, str) and prefix.strip():
            subject = f"{prefix.strip()} {subject}"

        if not smtp_host or not to_addrs:
            logger.warning("Email alert skipped -- SMTP not configured")
            return False

        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs) if isinstance(to_addrs, list) else to_addrs

        try:
            # The context manager closes the connection even when a step
            # fails, so a bad password or TLS error does not leak a socket.
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                if use_tls:
                    server.starttls()
                if smtp_user:
                    server.login(smtp_user, smtp_pass)
                server.sendmail(from_addr, to_addrs, msg.as_string())
            return True
        except Exception:
            logger.exception("SMTP send failed")
            return False

    def send_webhook(self, config: dict, payload: dict) -> bool:
        """POST a JSON payload to the configured webhook URL."""
        url = config.get("url", "")
        if not url:
            logger.warning("Webhook alert skipped -- no URL configured")
            return False

        headers = config.get("headers", {"Content-Type": "application/json"})
        try:
            resp = requests.post(url, json=payload, headers=headers, timeout=SEND_TIMEOUT)
            resp.raise_for_status()
            return True
        except Exception:
            logger.exception("Webhook send failed")
            return False

    def send_slack(self, config: dict, payload: dict) -> bool:
        """Send a message to Slack via incoming webhook."""
        url = config.get("webhook_url") or self._cfg("SLACK_WEBHOOK_URL", "")
        if not url:
            logger.warning("Slack alert skipped -- no webhook URL configured")
            return False

        slack_payload = {
            "text": payload.get("subject", "HoneyOS Alert"),
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*{payload.get('subject', 'Alert')}*\n"
                            f"{payload.get('body', '')}"
                        ),
                    },
                }
            ],
        }

        try:
            resp = requests.post(url, json=slack_payload, timeout=SEND_TIMEOUT)
            resp.raise_for_status()
            return True
        except Exception:
            logger.exception("Slack send failed")
            return False

    def send_ntfy(self, config: dict, payload: dict) -> bool:
        """Publish to an ntfy topic (JSON publishing, so any title works).

        Config: ``server`` (default https://ntfy.sh), ``topic``, optional
        ``token`` (access token) and ``priority`` (1-5, overrides severity).
        """
        topic = (config.get("topic") or "").strip()
        if not topic:
            logger.warning("ntfy alert skipped -- no topic configured")
            return False
        server = (config.get("server") or "https://ntfy.sh").rstrip("/")
        severity = payload.get("severity") or "medium"
        try:
            priority = int(config.get("priority") or _NTFY_PRIORITY.get(severity, 3))
        except (TypeError, ValueError):
            priority = _NTFY_PRIORITY.get(severity, 3)
        body = {
            "topic": topic,
            "title": _truncate(payload.get("subject", "HoneyOS alert"), 250),
            "message": _truncate(payload.get("body", ""), 4000),
            "priority": max(1, min(priority, 5)),
            "tags": ["rotating_light"] if severity in ("critical", "high") else ["warning"],
        }
        headers = {}
        if config.get("token"):
            headers["Authorization"] = f"Bearer {config['token']}"
        try:
            resp = requests.post(server, json=body, headers=headers, timeout=SEND_TIMEOUT)
            resp.raise_for_status()
            return True
        except Exception:
            logger.exception("ntfy send failed")
            return False

    def send_teams(self, config: dict, payload: dict) -> bool:
        """Post an Adaptive Card to a Teams Workflows / incoming webhook URL."""
        url = config.get("webhook_url", "")
        if not url:
            logger.warning("Teams alert skipped -- no webhook URL configured")
            return False
        severity = payload.get("severity") or "medium"
        card = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "body": [
                {
                    "type": "TextBlock",
                    "text": _truncate(payload.get("subject", "HoneyOS alert"), 300),
                    "weight": "Bolder",
                    "size": "Medium",
                    "wrap": True,
                    "color": "Attention" if severity in ("critical", "high") else "Default",
                },
                {"type": "TextBlock", "text": _truncate(payload.get("body", ""), 3000), "wrap": True},
                {
                    "type": "FactSet",
                    "facts": [{"title": n, "value": _truncate(v, 200)} for n, v in payload_fields(payload)],
                },
            ],
        }
        message = {
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }],
        }
        try:
            resp = requests.post(url, json=message, timeout=SEND_TIMEOUT)
            resp.raise_for_status()
            return True
        except Exception:
            logger.exception("Teams send failed")
            return False

    def send_discord(self, config: dict, payload: dict) -> bool:
        """Post an embed to a Discord channel webhook."""
        url = config.get("webhook_url", "")
        if not url:
            logger.warning("Discord alert skipped -- no webhook URL configured")
            return False
        severity = payload.get("severity") or "medium"
        embed = {
            "title": _truncate(payload.get("subject", "HoneyOS alert"), 256),
            "description": _truncate(payload.get("body", ""), 4000),
            "color": _DISCORD_COLOR.get(severity, _DISCORD_COLOR["medium"]),
            "fields": [{"name": n, "value": _truncate(v, 1024), "inline": True}
                       for n, v in payload_fields(payload)][:25],
        }
        message = {"embeds": [embed], "allowed_mentions": {"parse": []}}
        if config.get("username"):
            message["username"] = _truncate(config["username"], 80)
        try:
            resp = requests.post(url, json=message, timeout=SEND_TIMEOUT)
            resp.raise_for_status()
            return True
        except Exception:
            logger.exception("Discord send failed")
            return False

    def send_pushover(self, config: dict, payload: dict) -> bool:
        """Send a Pushover message.  Config: ``user_key``, ``app_token``,
        optional ``device``, ``sound`` and ``priority`` (-2..1)."""
        user = config.get("user_key", "")
        token = config.get("app_token", "")
        if not user or not token:
            logger.warning("Pushover alert skipped -- user key or app token missing")
            return False
        severity = payload.get("severity") or "medium"
        try:
            priority = int(config["priority"]) if config.get("priority") not in (None, "") \
                else _PUSHOVER_PRIORITY.get(severity, 0)
        except (TypeError, ValueError):
            priority = _PUSHOVER_PRIORITY.get(severity, 0)
        # Priority 2 (emergency) needs retry/expire parameters; cap at 1.
        data = {
            "token": token,
            "user": user,
            "title": _truncate(payload.get("subject", "HoneyOS alert"), 250),
            "message": _truncate(payload.get("body", "") or payload.get("subject", ""), 1024),
            "priority": max(-2, min(priority, 1)),
        }
        for key in ("device", "sound"):
            if config.get(key):
                data[key] = config[key]
        try:
            resp = requests.post("https://api.pushover.net/1/messages.json",
                                 data=data, timeout=SEND_TIMEOUT)
            resp.raise_for_status()
            return True
        except Exception:
            logger.exception("Pushover send failed")
            return False

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _build_payload(alert: Alert, event) -> dict:
        """Create a unified alert payload dict."""
        return {
            "kind": "event",
            "subject": f"[HoneyOS] {alert.name} - {event.event_type} from {event.source_ip}",
            "body": (
                f"Alert: {alert.name}\n"
                f"Event Type: {event.event_type}\n"
                f"Protocol: {event.protocol}\n"
                f"Source IP: {event.source_ip}\n"
                f"Destination Port: {event.destination_port}\n"
                f"Severity: {event.severity}\n"
                f"Timestamp: {event.timestamp}\n"
            ),
            "alert_id": alert.id,
            "alert_name": alert.name,
            "event_id": event.id,
            "event_type": event.event_type,
            "source_ip": event.source_ip,
            "protocol": event.protocol,
            "severity": event.severity,
            "timestamp": event.timestamp.isoformat() if event.timestamp else None,
            "incident_id": getattr(event, "incident_id", None),
            "sensor_id": getattr(event, "sensor_id", None),
        }
