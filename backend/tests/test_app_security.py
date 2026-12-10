"""Tests for the request guards registered by app.create_app:
CORS allow-list, cross-origin write refusal and read-only mode."""

import pytest

from app import origin_allowed

API_HOST = "honeyos.lan:7778"


class TestOriginAllowed:
    @pytest.mark.parametrize("origin", [
        "https://honeyos.lan:7777",       # dashboard on the same host
        "http://honeyos.lan:7777",
        "https://honeyos.lan:7778",       # the API's own origin
        "https://partner.example",        # explicitly listed
    ])
    def test_allowed(self, origin):
        assert origin_allowed(origin, API_HOST, {"https://partner.example"}, {7777})

    @pytest.mark.parametrize("origin", [
        "https://evil.example",
        "https://honeyos.lan:8080",       # other service on the same host
        "https://honeyos.lan",            # default port, not the dashboard
        "https://honeyos.lan.evil.example:7777",
        "null",
        "",
        "file://",
        "javascript:alert(1)",
        "https://[::1",                   # malformed
    ])
    def test_refused(self, origin):
        assert not origin_allowed(origin, API_HOST, {"https://partner.example"}, {7777})

    def test_ipv6_host(self):
        assert origin_allowed("https://[fd00::5]:7777", "[fd00::5]:7778", set(), {7777})
        assert not origin_allowed("https://[fd00::6]:7777", "[fd00::5]:7778", set(), {7777})


class TestCorsHeaders:
    def test_dashboard_origin_gets_credentials(self, client):
        resp = client.get("/api/events", headers={"Origin": "http://localhost:7777"})
        assert resp.headers["Access-Control-Allow-Origin"] == "http://localhost:7777"
        assert resp.headers["Access-Control-Allow-Credentials"] == "true"
        assert "Origin" in resp.headers.get("Vary", "")

    def test_foreign_origin_gets_no_cors_headers(self, client):
        resp = client.get("/api/events", headers={"Origin": "https://evil.example"})
        assert "Access-Control-Allow-Origin" not in resp.headers
        assert "Access-Control-Allow-Credentials" not in resp.headers

    def test_preflight_from_dashboard(self, anon_client):
        resp = anon_client.options("/api/alerts", headers={
            "Origin": "http://localhost:7777",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        })
        assert resp.status_code == 200
        assert resp.headers["Access-Control-Allow-Origin"] == "http://localhost:7777"
        assert "POST" in resp.headers["Access-Control-Allow-Methods"]
        assert "Content-Type" in resp.headers["Access-Control-Allow-Headers"]

    def test_configured_extra_origin(self, client, app):
        # CORS_ORIGINS is read when the app is built, so build one.
        from app import create_app
        from tests.conftest import TestConfig

        class Extra(TestConfig):
            CORS_ORIGINS = "https://ops.example, https://other.example/"

        extra_app = create_app(Extra, start_services=False)
        resp = extra_app.test_client().get("/health", headers={"Origin": "https://ops.example"})
        assert resp.status_code == 200
        resp = extra_app.test_client().get("/api/auth/status", headers={"Origin": "https://other.example"})
        assert resp.headers["Access-Control-Allow-Origin"] == "https://other.example"


class TestCrossOriginWrites:
    def test_foreign_origin_write_refused(self, client):
        resp = client.post("/api/alerts", json={"name": "x", "alert_type": "webhook"},
                           headers={"Origin": "https://evil.example"})
        assert resp.status_code == 403
        assert resp.get_json()["error"] == "forbidden_origin"

    def test_foreign_origin_cannot_claim_instance(self, anon_client):
        from tests.conftest import TEST_SETUP_TOKEN

        resp = anon_client.post(
            "/api/auth/setup",
            json={"password": "whatever-long", "setup_token": TEST_SETUP_TOKEN},
            headers={"Origin": "https://evil.example"},
        )
        assert resp.status_code == 403
        assert anon_client.get("/api/auth/status").get_json()["has_admin"] is False

    def test_dashboard_origin_write_allowed(self, client):
        resp = client.post("/api/alerts", json={"name": "x", "alert_type": "webhook"},
                           headers={"Origin": "http://localhost:7777"})
        assert resp.status_code == 201

    def test_no_origin_write_allowed(self, client):
        """Non-browser clients send no Origin; auth alone decides."""
        resp = client.post("/api/alerts", json={"name": "x", "alert_type": "webhook"})
        assert resp.status_code == 201

    def test_plain_text_body_refused(self, client):
        """A text/plain 'simple request' cannot smuggle a JSON body in."""
        resp = client.post("/api/alerts", data='{"name": "x", "alert_type": "webhook"}',
                           content_type="text/plain")
        assert resp.status_code == 400


class TestReadOnlyMode:
    def test_writes_refused(self, client, app):
        app.config["READ_ONLY"] = True
        resp = client.post("/api/alerts", json={"name": "x", "alert_type": "webhook"})
        assert resp.status_code == 403
        assert resp.get_json()["error"] == "read_only"

    def test_identify_malware_refused(self, client, app):
        """It calls abuse.ch with the operator's key and writes to the DB."""
        app.config["READ_ONLY"] = True
        resp = client.post("/api/sessions/some-id/identify-malware")
        assert resp.status_code == 403

    def test_reads_allowed(self, client, app):
        app.config["READ_ONLY"] = True
        assert client.get("/api/events").status_code == 200

    def test_login_allowed(self, client, app):
        from tests.conftest import ADMIN_PASSWORD

        app.config["READ_ONLY"] = True
        resp = client.post("/api/auth/login", json={"password": ADMIN_PASSWORD})
        assert resp.status_code == 200


class TestAppFactory:
    def test_import_has_no_side_effects(self):
        import app as app_module

        # Built lazily by the module __getattr__, never at import time.
        assert "app" not in vars(app_module)
        assert app_module._app is None

    def test_seed_defaults_creates_honeypots(self, app):
        from app import _seed_defaults
        from models import Honeypot

        with app.app_context():
            _seed_defaults()
            protocols = {h.protocol for h in Honeypot.query.all()}
        assert {"ssh", "http", "dns", "smb", "rdp"} <= protocols
