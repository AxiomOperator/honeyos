"""Tests for breadcrumbs: generation, API, and honeytoken detection."""

import json

import pytest

from models import Event, db
from models.platform import Breadcrumb
from services import breadcrumbs, deception
from services.event_processor import EventProcessor

LAN_IP = "192.168.1.50"


@pytest.fixture(autouse=True)
def _fresh_caches():
    breadcrumbs.invalidate_cache()
    deception.reset_cache()
    yield
    breadcrumbs.invalidate_cache()
    deception.reset_cache()


def _create(client, type_="credentials_txt", label="Finance PC desktop", **extra):
    body = {"type": type_, "label": label, "host": LAN_IP, **extra}
    resp = client.post("/api/breadcrumbs", json=body)
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()


class TestGeneration:
    def test_types_endpoint(self, client):
        types = client.get("/api/breadcrumbs/types").get_json()["types"]
        assert {t["type"] for t in types} == set(breadcrumbs.TYPES)
        assert all(t["name"] and t["plant"] for t in types)

    @pytest.mark.parametrize("type_", sorted(breadcrumbs.TYPES))
    def test_every_type_points_at_the_host(self, client, type_):
        data = _create(client, type_)
        assert data["host"] == "192.168.1.50"
        assert data["filename"] and data["files"]
        text = "".join(f["content"] for f in data["files"])
        assert "192.168.1.50" in text
        if type_ != "aws_credentials":
            assert data["username"] in text

    def test_credentials_are_unique_per_breadcrumb(self, client, app):
        a, b = _create(client), _create(client)
        assert a["username"] != b["username"]
        with app.app_context():
            sa = db.session.get(Breadcrumb, a["id"]).secret
            sb = db.session.get(Breadcrumb, b["id"]).secret
        assert sa != sb and len(sa) >= 14

    def test_explicit_host_wins(self, client):
        assert _create(client, host="10.20.0.9")["host"] == "10.20.0.9"

    def test_aws_style_key_is_not_aws_format(self, client, app):
        data = _create(client, "aws_credentials")
        with app.app_context():
            key_id = db.session.get(Breadcrumb, data["id"]).tokens()[0]
        assert len(key_id) == 20 and key_id.isalnum() and key_id == key_id.upper()
        assert not key_id.startswith(("AKIA", "ASIA", "AIDA", "AROA", "A3T"))
        assert "endpoint_url = http://192.168.1.50" in data["files"][1]["content"]

    def test_ssh_config_has_key_stub(self, client):
        data = _create(client, "ssh_config")
        names = [f["filename"] for f in data["files"]]
        assert names[0] == "config" and names[1].startswith("id_ed25519_")
        assert "BEGIN OPENSSH PRIVATE KEY" in data["files"][1]["content"]


class TestApi:
    def test_validation(self, client):
        assert client.post("/api/breadcrumbs", json={"type": "nope", "label": "x"}).status_code == 400
        assert client.post("/api/breadcrumbs", json={"type": "rdp"}).status_code == 400
        assert client.post("/api/breadcrumbs", json={
            "type": "rdp", "label": "x", "host": "evil host"}).status_code == 400
        assert client.post("/api/breadcrumbs", data="x").status_code == 400

    def test_list_hides_content(self, client):
        _create(client)
        data = client.get("/api/breadcrumbs").get_json()
        assert data["default_host"]
        assert len(data["breadcrumbs"]) == 1
        assert "content" not in data["breadcrumbs"][0]

    def test_get_and_download(self, client):
        crumb = _create(client, "ssh_config")
        assert client.get(f"/api/breadcrumbs/{crumb['id']}").get_json()["files"]
        primary = client.get(f"/api/breadcrumbs/{crumb['id']}/download")
        assert primary.status_code == 200
        assert 'filename="config"' in primary.headers["Content-Disposition"]
        assert crumb["username"].encode() in primary.data
        key = client.get(f"/api/breadcrumbs/{crumb['id']}/download?file={crumb['filenames'][1]}")
        assert b"OPENSSH PRIVATE KEY" in key.data
        assert client.get(f"/api/breadcrumbs/{crumb['id']}/download?file=nope").status_code == 404
        assert client.get("/api/breadcrumbs/missing/download").status_code == 404

    def test_read_only_withholds_contents(self, client, app):
        crumb = _create(client)
        app.config["READ_ONLY"] = True
        assert "files" not in client.get(f"/api/breadcrumbs/{crumb['id']}").get_json()
        assert client.get(f"/api/breadcrumbs/{crumb['id']}/download").status_code == 403

    def test_requires_login(self, app, client):
        assert app.test_client().get("/api/breadcrumbs").status_code == 401


def _event(details=None, raw_payload=None, protocol="ssh", source_ip="10.0.0.66"):
    data = {
        "event_type": "authentication", "protocol": protocol, "source_ip": source_ip,
        "destination_port": 22, "severity": "medium",
    }
    if details is not None:
        data["details"] = details
    if raw_payload is not None:
        data["raw_payload"] = raw_payload
    return EventProcessor().process_event(data)


class TestDetection:
    def test_password_use_is_critical_and_names_the_breadcrumb(self, client, app):
        crumb = _create(client, "credentials_txt", label="Reception PC")
        with app.app_context():
            secret = db.session.get(Breadcrumb, crumb["id"]).secret
            event = _event({"username": "root", "password": secret})
            assert event.severity == "critical"
            details = json.loads(event.details)
            assert details["honeytoken"] is True
            assert details["breadcrumb_id"] == crumb["id"]
            assert details["breadcrumb_label"] == "Reception PC"
            row = db.session.get(Breadcrumb, crumb["id"])
            db.session.refresh(row)
            assert row.trigger_count == 1 and row.last_triggered_at is not None

        listed = client.get("/api/breadcrumbs").get_json()["breadcrumbs"][0]
        assert listed["trigger_count"] == 1
        assert listed["last_trigger"]["source_ip"] == "10.0.0.66"
        assert listed["last_trigger"]["protocol"] == "ssh"

    def test_username_alone_matches_with_domain_prefix(self, client, app):
        crumb = _create(client, "rdp")
        with app.app_context():
            event = _event({"username": f"CORP\\{crumb['username'].upper()}"}, protocol="rdp")
            assert event.severity == "critical"
            assert json.loads(event.details)["breadcrumb_id"] == crumb["id"]

    def test_access_key_in_http_headers_matches(self, client, app):
        crumb = _create(client, "aws_credentials")
        with app.app_context():
            key_id = db.session.get(Breadcrumb, crumb["id"]).tokens()[0]
            event = _event({"headers": {
                "Authorization": f"AWS4-HMAC-SHA256 Credential={key_id}/20261210/us-east-1/s3/aws4_request"}},
                protocol="http")
            assert event.severity == "critical"
            assert json.loads(event.details)["breadcrumb_type"] == "aws_credentials"

    def test_secret_in_raw_payload_matches(self, client, app):
        crumb = _create(client, "mycnf")
        with app.app_context():
            secret = db.session.get(Breadcrumb, crumb["id"]).secret
            event = _event({"note": "x"}, raw_payload=f"login {secret} please", protocol="mysql")
            assert event.severity == "critical"

    def test_unrelated_event_is_not_escalated(self, client, app):
        _create(client)
        with app.app_context():
            event = _event({"username": "admin", "password": "123456"})
            assert event.severity == "medium"
            assert "breadcrumb_id" not in json.loads(event.details)

    def test_deleted_breadcrumb_no_longer_matches(self, client, app):
        crumb = _create(client)
        with app.app_context():
            secret = db.session.get(Breadcrumb, crumb["id"]).secret
        assert client.delete(f"/api/breadcrumbs/{crumb['id']}").status_code == 200
        assert client.delete(f"/api/breadcrumbs/{crumb['id']}").status_code == 404
        with app.app_context():
            assert _event({"password": secret}).severity == "medium"

    def test_planted_http_bait_still_detected(self, client, app):
        with app.app_context():
            planted = deception.get_secrets()["db_password"]
            assert _event({"password": planted}).severity == "critical"


class TestHostResolution:
    def test_order(self, monkeypatch):
        monkeypatch.setattr(breadcrumbs.Config, "BREADCRUMB_HOST", "", raising=False)
        assert breadcrumbs.resolve_host("1.2.3.4", "5.6.7.8:7777") == "1.2.3.4"
        assert breadcrumbs.resolve_host(None, "5.6.7.8:7777") == "5.6.7.8"
        assert breadcrumbs.resolve_host(None, "[fd00::5]:7777") == "fd00::5"
        monkeypatch.setattr(breadcrumbs.Config, "BREADCRUMB_HOST", "nas01.lan", raising=False)
        assert breadcrumbs.resolve_host(None, "5.6.7.8:7777") == "nas01.lan"

    def test_loopback_request_host_is_skipped(self, monkeypatch):
        monkeypatch.setattr(breadcrumbs.Config, "BREADCRUMB_HOST", "", raising=False)
        monkeypatch.setattr(breadcrumbs, "_guess_lan_ip", lambda: "192.168.9.9")
        assert breadcrumbs.resolve_host(None, "localhost:7777") == "192.168.9.9"
        assert breadcrumbs.resolve_host(None, "127.0.0.1:7777") == "192.168.9.9"


def test_event_table_untouched_without_breadcrumbs(app):
    with app.app_context():
        assert breadcrumbs.match_event({"username": "x", "password": "y"}) is None
        assert Event.query.count() == 0
