"""Alert delete, legacy email fields, and sensor filters on sessions/attackers."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from models import Alert, Event, Session, db
from services.alert_service import AlertService
from tests.test_api_alerts import _seed_alert
from utils.helpers import generate_id


class TestDeleteAlert:
    def test_deletes(self, client, app):
        alert_id = _seed_alert(app)
        resp = client.delete(f"/api/alerts/{alert_id}")
        assert resp.status_code == 200 and resp.get_json()["id"] == alert_id
        with app.app_context():
            assert db.session.get(Alert, alert_id) is None

    def test_not_found(self, client):
        assert client.delete("/api/alerts/nope").status_code == 404

    def test_needs_login(self, anon_client, app):
        alert_id = _seed_alert(app)
        assert anon_client.delete(f"/api/alerts/{alert_id}").status_code == 401


class TestLegacyEmailFields:
    def _send(self, config):
        service = AlertService(config={"SMTP_HOST": "mail.example"}, async_send=False)
        smtp = MagicMock()
        smtp.__enter__.return_value = smtp
        with patch("smtplib.SMTP", return_value=smtp):
            ok = service.send_email(config, "Subject", "Body")
        return ok, smtp

    def test_old_to_address_string_still_sends(self):
        ok, smtp = self._send({"to_address": "a@example.com, b@example.com"})
        assert ok
        args = smtp.sendmail.call_args[0]
        assert args[1] == ["a@example.com", "b@example.com"]

    def test_subject_prefix(self):
        ok, smtp = self._send({"to_addresses": ["a@example.com"], "subject_prefix": "[LAB]"})
        assert ok
        assert "Subject: [LAB] Subject" in smtp.sendmail.call_args[0][2]

    def test_channel_lists_subject_prefix(self, client):
        types = {t["type"]: t for t in client.get("/api/alerts/channels").get_json()["types"]}
        assert "subject_prefix" in types["email"]["optional"]


def _seed_sensor_data(app):
    now = datetime.now(timezone.utc)
    with app.app_context():
        for sensor_id, ip in ((None, "10.0.0.1"), ("sensor-a", "10.0.0.2")):
            db.session.add(Session(id=generate_id(), source_ip=ip, protocol="ssh",
                                   start_time=now, status="completed", sensor_id=sensor_id))
            db.session.add(Event(id=generate_id(), event_type="connection", protocol="ssh",
                                 source_ip=ip, timestamp=now, severity="low", sensor_id=sensor_id))
        db.session.commit()


class TestSensorFilters:
    def test_sessions(self, client, app):
        _seed_sensor_data(app)
        local = client.get("/api/sessions?sensor_id=local").get_json()
        remote = client.get("/api/sessions?sensor_id=sensor-a").get_json()
        assert {s["source_ip"] for s in local["items"]} == {"10.0.0.1"}
        assert {s["source_ip"] for s in remote["items"]} == {"10.0.0.2"}
        assert local["total"] == 1 and remote["total"] == 1

    def test_attackers(self, client, app):
        _seed_sensor_data(app)
        local = client.get("/api/attackers?sensor_id=local").get_json()
        remote = client.get("/api/attackers?sensor_id=sensor-a").get_json()
        key = "attackers" if "attackers" in local else "items"
        assert {a["ip"] for a in local[key]} == {"10.0.0.1"}
        assert {a["ip"] for a in remote[key]} == {"10.0.0.2"}
