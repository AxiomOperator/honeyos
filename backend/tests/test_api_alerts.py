"""Tests for backend/api/alerts.py"""

import json

from models import Alert, db
from utils.helpers import generate_id


def _seed_alert(app, **overrides):
    with app.app_context():
        defaults = {
            "id": generate_id(),
            "name": "SSH Alert",
            "enabled": True,
            "alert_type": "webhook",
            "config": json.dumps({"url": "http://example.com/hook"}),
            "conditions": json.dumps({"protocol": "ssh"}),
            "send_count": 0,
        }
        defaults.update(overrides)
        alert = Alert(**defaults)
        db.session.add(alert)
        db.session.commit()
        return alert.id


class TestListAlerts:
    def test_empty_list(self, client):
        resp = client.get("/api/alerts")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data == []

    def test_populated_list(self, client, app):
        _seed_alert(app, name="Alert A")
        _seed_alert(app, name="Alert B")
        resp = client.get("/api/alerts")
        data = resp.get_json()
        assert len(data) == 2


class TestCreateAlert:
    def test_creates_alert(self, client):
        resp = client.post(
            "/api/alerts",
            data=json.dumps({
                "name": "New Alert",
                "alert_type": "webhook",
                "config": {"url": "http://hook.example.com"},
                "conditions": {"protocol": "ssh"},
            }),
            content_type="application/json",
        )
        assert resp.status_code == 201
        data = resp.get_json()
        assert data["name"] == "New Alert"
        assert data["alert_type"] == "webhook"
        assert data["send_count"] == 0

    def test_missing_name_returns_400(self, client):
        resp = client.post(
            "/api/alerts",
            data=json.dumps({"alert_type": "webhook"}),
            content_type="application/json",
        )
        assert resp.status_code == 400
        assert "name" in resp.get_json()["error"]

    def test_missing_alert_type_returns_400(self, client):
        resp = client.post(
            "/api/alerts",
            data=json.dumps({"name": "Test"}),
            content_type="application/json",
        )
        assert resp.status_code == 400
        assert "alert_type" in resp.get_json()["error"]


class TestUpdateAlert:
    def test_updates_name(self, client, app):
        aid = _seed_alert(app)
        resp = client.put(
            f"/api/alerts/{aid}",
            data=json.dumps({"name": "Updated Name"}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        assert resp.get_json()["name"] == "Updated Name"

    def test_updates_enabled(self, client, app):
        aid = _seed_alert(app)
        resp = client.put(
            f"/api/alerts/{aid}",
            data=json.dumps({"enabled": False}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        assert resp.get_json()["enabled"] is False

    def test_updates_conditions(self, client, app):
        aid = _seed_alert(app)
        resp = client.put(
            f"/api/alerts/{aid}",
            data=json.dumps({"conditions": {"protocol": "ftp"}}),
            content_type="application/json",
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["conditions"]["protocol"] == "ftp"

    def test_not_found(self, client):
        resp = client.put(
            "/api/alerts/nonexistent",
            data=json.dumps({"name": "X"}),
            content_type="application/json",
        )
        assert resp.status_code == 404


class TestSecretMasking:
    SECRET_CONFIG = {
        "smtp_password": "hunter2",
        "webhook_url": "https://hooks.slack.com/services/T0/B0/XYZ",
        "url": "https://user:pw@hooks.example.com/api/token123?key=abc",
        "headers": {"Authorization": "Bearer s3cr3t", "Content-Type": "application/json"},
        "to_addresses": ["soc@example.com"],
    }

    def test_list_masks_secrets(self, client, app):
        _seed_alert(app, config=json.dumps(self.SECRET_CONFIG))
        body = client.get("/api/alerts").get_data(as_text=True)
        for secret in ("hunter2", "XYZ", "token123", "abc", "Bearer s3cr3t", "pw@"):
            assert secret not in body
        cfg = client.get("/api/alerts").get_json()[0]["config"]
        assert cfg["url"].startswith("https://hooks.example.com/")
        assert cfg["to_addresses"] == ["soc@example.com"]

    def test_create_response_masks_secrets(self, client):
        resp = client.post("/api/alerts", json={
            "name": "A", "alert_type": "email", "config": {"smtp_password": "hunter2"},
        })
        assert resp.status_code == 201
        assert "hunter2" not in resp.get_data(as_text=True)

    def test_echoed_mask_keeps_stored_secret(self, client, app):
        aid = _seed_alert(app, config=json.dumps(self.SECRET_CONFIG))
        masked = client.get("/api/alerts").get_json()[0]["config"]
        masked["to_addresses"] = ["new@example.com"]
        resp = client.put(f"/api/alerts/{aid}", json={"config": masked})
        assert resp.status_code == 200
        with app.app_context():
            stored = json.loads(db.session.get(Alert, aid).config)
        assert stored["smtp_password"] == "hunter2"
        assert stored["webhook_url"] == self.SECRET_CONFIG["webhook_url"]
        assert stored["url"] == self.SECRET_CONFIG["url"]
        assert stored["headers"]["Authorization"] == "Bearer s3cr3t"
        assert stored["to_addresses"] == ["new@example.com"]

    def test_new_secret_replaces_stored(self, client, app):
        aid = _seed_alert(app, config=json.dumps(self.SECRET_CONFIG))
        client.put(f"/api/alerts/{aid}", json={"config": {"smtp_password": "new-pass"}})
        with app.app_context():
            stored = json.loads(db.session.get(Alert, aid).config)
        assert stored["smtp_password"] == "new-pass"

    def test_plain_url_left_visible(self):
        from api.alerts import mask_config

        assert mask_config({"url": "https://hooks.example.com"})["url"] == "https://hooks.example.com"

    def test_rejects_non_object_config(self, client):
        resp = client.post("/api/alerts", json={"name": "A", "alert_type": "x", "config": "nope"})
        assert resp.status_code == 400


class TestTestAlert:
    def test_uses_app_settings_as_attributes(self, client, app, monkeypatch):
        """The .env SMTP/Slack defaults must reach AlertService."""
        seen = {}

        def fake_send(self, alert, event):
            seen["slack"] = getattr(self.config, "SLACK_WEBHOOK_URL", None)
            return True

        monkeypatch.setattr("services.alert_service.AlertService.send_alert", fake_send)
        app.config["SLACK_WEBHOOK_URL"] = "https://hooks.slack.com/services/env"
        aid = _seed_alert(app, alert_type="slack", config=json.dumps({}))
        resp = client.post(f"/api/alerts/{aid}/test")
        assert resp.status_code == 200
        assert seen["slack"] == "https://hooks.slack.com/services/env"
