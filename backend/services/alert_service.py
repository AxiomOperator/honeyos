"""
AlertService -- evaluates alert conditions, dispatches notifications.

Matching runs on the caller's thread (it is a cheap DB read), but sending
does not: notifications go through SMTP or HTTP with multi-second timeouts,
and the caller is usually a honeypot handler thread.  Matched alerts are
queued to a single background worker.  The cooldown is claimed atomically
in the database before queueing, so concurrent events cannot both pass the
cooldown check and send duplicates.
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
                self._enqueue(alert.id, _snapshot_event(event))
            else:
                self.send_alert(alert, event)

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

    def _enqueue(self, alert_id: str, event) -> None:
        from flask import current_app

        try:
            app = current_app._get_current_object()
        except RuntimeError:
            logger.warning("Alert %s not queued: no application context", alert_id)
            return
        self._ensure_worker()
        try:
            self._queue.put_nowait((app, alert_id, event))
        except queue.Full:
            logger.warning("Alert queue full; dropping alert %s for event %s",
                           alert_id, getattr(event, "id", "?"))

    def _ensure_worker(self) -> None:
        with self._worker_lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._worker_loop, daemon=True, name="alert-sender")
                self._worker.start()

    def _worker_loop(self) -> None:
        while True:
            app, alert_id, event = self._queue.get()
            try:
                with app.app_context():
                    try:
                        alert = db.session.get(Alert, alert_id)
                        if alert is not None and alert.enabled:
                            self.send_alert(alert, event)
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
        """Route the alert to the correct channel and update bookkeeping."""
        alert_config = parse_json_field(alert.config) or {}
        payload = self._build_payload(alert, event)
        success = False

        try:
            if alert.alert_type == "email":
                success = self.send_email(alert_config, payload["subject"], payload["body"])
            elif alert.alert_type == "webhook":
                success = self.send_webhook(alert_config, payload)
            elif alert.alert_type == "slack":
                success = self.send_slack(alert_config, payload)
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
        to_addrs = config.get("to_addresses", [])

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
            resp = requests.post(url, json=payload, headers=headers, timeout=10)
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
            resp = requests.post(url, json=slack_payload, timeout=10)
            resp.raise_for_status()
            return True
        except Exception:
            logger.exception("Slack send failed")
            return False

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _build_payload(alert: Alert, event) -> dict:
        """Create a unified alert payload dict."""
        return {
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
        }
