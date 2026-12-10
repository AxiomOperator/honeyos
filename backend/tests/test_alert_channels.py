"""Tests for the ntfy / Teams / Discord / Pushover channels and built-in
notifications in AlertService, and the alerts API changes."""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from models import Alert, db
from services.alert_service import AlertService, payload_fields
from utils.helpers import generate_id

PAYLOAD = {
    "kind": "incident_opened",
    "subject": "[HoneyOS] New incident (high): 10.0.0.5",
    "body": "Internal host 10.0.0.5 touched SSH, SMB (3 events)",
    "severity": "high",
    "source_ip": "10.0.0.5",
    "protocol": "smb",
    "event_type": "authentication",
    "incident_id": "inc-1",
    "sensor_id": None,
    "timestamp": "2026-12-10T10:00:00Z",
}


def _ok():
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    return resp


class TestChannels:
    @patch("services.alert_service.requests.post")
    def test_ntfy(self, post):
        post.return_value = _ok()
        ok = AlertService().send_ntfy({"topic": "secret-topic", "token": "tk"}, PAYLOAD)
        assert ok
        url = post.call_args.args[0]
        body = post.call_args.kwargs["json"]
        assert url == "https://ntfy.sh"
        assert body["topic"] == "secret-topic"
        assert body["priority"] == 4  # high
        assert body["title"] == PAYLOAD["subject"]
        assert post.call_args.kwargs["headers"]["Authorization"] == "Bearer tk"
        assert post.call_args.kwargs["timeout"] == 10

    @patch("services.alert_service.requests.post")
    def test_ntfy_custom_server_and_priority(self, post):
        post.return_value = _ok()
        AlertService().send_ntfy({"topic": "t", "server": "https://ntfy.lan/", "priority": "9"}, PAYLOAD)
        assert post.call_args.args[0] == "https://ntfy.lan"
        assert post.call_args.kwargs["json"]["priority"] == 5  # clamped
        assert "Authorization" not in post.call_args.kwargs["headers"]

    def test_ntfy_requires_topic(self):
        assert AlertService().send_ntfy({}, PAYLOAD) is False

    @patch("services.alert_service.requests.post")
    def test_teams_adaptive_card(self, post):
        post.return_value = _ok()
        assert AlertService().send_teams({"webhook_url": "https://x.logic.azure.com/wf"}, PAYLOAD)
        msg = post.call_args.kwargs["json"]
        att = msg["attachments"][0]
        assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
        card = att["content"]
        assert card["type"] == "AdaptiveCard"
        assert card["body"][0]["text"] == PAYLOAD["subject"]
        facts = {f["title"]: f["value"] for f in card["body"][2]["facts"]}
        assert facts["Source IP"] == "10.0.0.5" and "Sensor" not in facts

    @patch("services.alert_service.requests.post")
    def test_discord_embed_limits(self, post):
        post.return_value = _ok()
        long = dict(PAYLOAD, subject="S" * 500, body="B" * 5000, severity="critical")
        assert AlertService().send_discord({"webhook_url": "https://discord.com/api/webhooks/1/x"}, long)
        msg = post.call_args.kwargs["json"]
        embed = msg["embeds"][0]
        assert len(embed["title"]) <= 256 and len(embed["description"]) <= 4096
        assert embed["color"] == 0xD32F2F
        assert msg["allowed_mentions"] == {"parse": []}

    @patch("services.alert_service.requests.post")
    def test_pushover(self, post):
        post.return_value = _ok()
        assert AlertService().send_pushover({"user_key": "u", "app_token": "a", "sound": "siren"},
                                            dict(PAYLOAD, severity="critical"))
        assert post.call_args.args[0] == "https://api.pushover.net/1/messages.json"
        data = post.call_args.kwargs["data"]
        assert data["user"] == "u" and data["token"] == "a"
        assert data["priority"] == 1 and data["sound"] == "siren"
        assert len(data["message"]) <= 1024

    def test_pushover_requires_keys(self):
        assert AlertService().send_pushover({"user_key": "u"}, PAYLOAD) is False

    @patch("services.alert_service.requests.post", side_effect=OSError("down"))
    def test_failures_return_false(self, post):
        s = AlertService()
        assert s.send_ntfy({"topic": "t"}, PAYLOAD) is False
        assert s.send_teams({"webhook_url": "https://t"}, PAYLOAD) is False
        assert s.send_discord({"webhook_url": "https://d"}, PAYLOAD) is False
        assert s.send_pushover({"user_key": "u", "app_token": "a"}, PAYLOAD) is False

    def test_payload_fields_skip_empty(self):
        names = [n for n, _ in payload_fields(PAYLOAD)]
        assert names == ["Source IP", "Protocol", "Event", "Severity", "Incident", "Time"]


def _alert(app, alert_type="ntfy", config=None, conditions=None, enabled=True):
    with app.app_context():
        a = Alert(id=generate_id(), name=f"{alert_type} channel", enabled=enabled,
                  alert_type=alert_type, config=json.dumps(config or {"topic": "t"}),
                  conditions=json.dumps(conditions or {}), send_count=0)
        db.session.add(a)
        db.session.commit()
        return a.id


class TestBuiltinNotifications:
    def test_goes_to_every_enabled_channel_ignoring_rule_conditions(self, app):
        _alert(app, conditions={"protocol": "ftp"})  # rule conditions don't apply
        _alert(app, alert_type="discord", config={"webhook_url": "https://d"})
        _alert(app, conditions={"builtin_notifications": False})
        _alert(app, enabled=False)
        with app.app_context():
            s = AlertService(async_send=False)
            with patch.object(s, "deliver", return_value=True) as deliver:
                assert s.notify(PAYLOAD) == 2
            sent = [c.args[1] for c in deliver.call_args_list]
            assert all(p["kind"] == "incident_opened" and p["alert_name"] for p in sent)

    def test_budget_limits_floods(self, app):
        _alert(app)
        with app.app_context():
            s = AlertService(config=SimpleNamespace(BUILTIN_ALERTS_PER_MINUTE=3), async_send=False)
            with patch.object(s, "deliver", return_value=True):
                results = [s.notify(PAYLOAD) for _ in range(5)]
            assert results == [1, 1, 1, 0, 0]
            assert s.builtin_dropped == 2

    def test_no_channel_configured_is_harmless(self, app):
        with app.app_context():
            assert AlertService(async_send=False).notify(PAYLOAD) == 0

    def test_async_worker_delivers(self, app):
        _alert(app)
        with app.app_context():
            s = AlertService()
            with patch("services.alert_service.requests.post", return_value=_ok()) as post:
                assert s.notify(PAYLOAD) == 1
                assert s.wait_for_pending(5)
            assert post.call_args.kwargs["json"]["topic"] == "t"
            assert db.session.get(Alert, Alert.query.first().id).send_count == 1


class TestAlertsApi:
    def test_new_types_accepted_and_secrets_masked(self, client):
        resp = client.post("/api/alerts", json={
            "name": "Phone", "alert_type": "pushover",
            "config": {"user_key": "ukey", "app_token": "atok", "sound": "siren"}})
        assert resp.status_code == 201
        cfg = resp.get_json()["config"]
        assert cfg["user_key"] != "ukey" and cfg["app_token"] != "atok" and cfg["sound"] == "siren"

        resp = client.post("/api/alerts", json={
            "name": "ntfy", "alert_type": "ntfy", "config": {"topic": "hidden", "server": "https://ntfy.sh"}})
        cfg = resp.get_json()["config"]
        assert cfg["topic"] != "hidden" and cfg["server"] == "https://ntfy.sh"

    def test_masked_secret_echo_keeps_value(self, client, app):
        aid = client.post("/api/alerts", json={
            "name": "ntfy", "alert_type": "ntfy", "config": {"topic": "hidden"}}).get_json()["id"]
        masked = client.get("/api/alerts").get_json()[0]["config"]
        client.put(f"/api/alerts/{aid}", json={"config": {**masked, "priority": 5}})
        with app.app_context():
            stored = json.loads(db.session.get(Alert, aid).config)
        assert stored == {"topic": "hidden", "priority": 5}

    def test_unknown_type_rejected(self, client):
        resp = client.post("/api/alerts", json={"name": "x", "alert_type": "carrier-pigeon"})
        assert resp.status_code == 400
        aid = client.post("/api/alerts", json={"name": "x", "alert_type": "teams"}).get_json()["id"]
        assert client.put(f"/api/alerts/{aid}", json={"alert_type": "bogus"}).status_code == 400

    def test_channel_types_endpoint(self, client):
        data = client.get("/api/alerts/channels").get_json()
        types = {t["type"]: t for t in data["types"]}
        assert set(types) == {"email", "webhook", "slack", "ntfy", "teams", "discord", "pushover"}
        assert types["pushover"]["secret_fields"] == ["app_token", "user_key"]
        assert "internal_contact" in data["builtin_notifications"]
