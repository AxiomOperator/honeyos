"""Tests for backend/api/auth.py and the auth middleware in app.py."""

import json
import threading

import pytest

from api.auth import LoginThrottle, hash_token, login_throttle
from models import AuthSession, SystemConfig, db
from tests.conftest import ADMIN_PASSWORD, TEST_SETUP_TOKEN

PASSWORD = "securepass123"


def _post(client, path, body, **kwargs):
    return client.post(path, data=json.dumps(body), content_type="application/json", **kwargs)


def _setup(client, password=PASSWORD, token=TEST_SETUP_TOKEN):
    return _post(client, "/api/auth/setup", {"password": password, "setup_token": token})


def _token_from(resp) -> str:
    cookie = resp.headers["Set-Cookie"].split(";")[0].strip()
    name, _, value = cookie.partition("=")
    assert name == "honeyos_session"
    return value


class TestAuthStatus:
    def test_no_admin_configured(self, anon_client):
        resp = anon_client.get("/api/auth/status")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["has_admin"] is False
        assert data["authenticated"] is False
        assert data["setup_token_required"] is True

    def test_has_admin_after_setup(self, anon_client):
        _setup(anon_client)
        data = anon_client.get("/api/auth/status").get_json()
        assert data["has_admin"] is True
        assert data["authenticated"] is True
        assert data["setup_token_required"] is False

    def test_never_returns_setup_token(self, anon_client):
        body = anon_client.get("/api/auth/status").get_data(as_text=True)
        assert TEST_SETUP_TOKEN not in body

    def test_readonly_password_only_in_read_only_mode(self, anon_client, app):
        app.config["READ_ONLY_PASSWORD"] = "demo-password"
        assert "readonly_password" not in anon_client.get("/api/auth/status").get_json()
        app.config["READ_ONLY"] = True
        data = anon_client.get("/api/auth/status").get_json()
        assert data["readonly_password"] == "demo-password"


class TestAuthSetup:
    def test_setup_creates_admin(self, anon_client):
        resp = _setup(anon_client)
        assert resp.status_code == 201
        assert resp.get_json()["message"] == "Admin account created"
        assert "honeyos_session" in resp.headers.get("Set-Cookie", "")

    def test_setup_requires_token(self, anon_client):
        resp = _post(anon_client, "/api/auth/setup", {"password": PASSWORD})
        assert resp.status_code == 403
        assert resp.get_json()["error"] == "invalid_setup_token"
        assert anon_client.get("/api/auth/status").get_json()["has_admin"] is False

    def test_setup_rejects_wrong_token(self, anon_client):
        resp = _setup(anon_client, token="not-the-token")
        assert resp.status_code == 403
        assert anon_client.get("/api/auth/status").get_json()["has_admin"] is False

    def test_setup_token_accepted_from_header(self, anon_client):
        resp = anon_client.post(
            "/api/auth/setup", data=json.dumps({"password": PASSWORD}),
            content_type="application/json", headers={"X-Setup-Token": TEST_SETUP_TOKEN},
        )
        assert resp.status_code == 201

    def test_generated_token_used_when_none_configured(self, anon_client, app):
        from api.auth import get_setup_token

        app.config["SETUP_TOKEN"] = ""
        with app.app_context():
            token = get_setup_token()
            assert token and token == get_setup_token()  # stable across calls
        assert _setup(anon_client, token="wrong").status_code == 403
        assert _setup(anon_client, token=token).status_code == 201
        with app.app_context():
            # Retired once used
            assert db.session.get(SystemConfig, "setup_token") is None
            assert get_setup_token() is None

    def test_duplicate_setup_returns_403(self, anon_client):
        _setup(anon_client)
        resp = _setup(anon_client, password="anotherpass123")
        assert resp.status_code == 403

    def test_short_password_returns_400(self, anon_client):
        resp = _setup(anon_client, password="short")
        assert resp.status_code == 400
        assert "8 characters" in resp.get_json()["message"]

    def test_requires_json_content_type(self, anon_client):
        resp = anon_client.post(
            "/api/auth/setup",
            data=json.dumps({"password": PASSWORD, "setup_token": TEST_SETUP_TOKEN}),
            content_type="text/plain",
        )
        assert resp.status_code == 400

    def test_concurrent_setup_only_one_wins(self, tmp_path):
        """Simultaneous setups must not both succeed (or overwrite).

        Uses its own file-backed app: the shared in-memory test database is a
        single connection, which threads cannot use concurrently.
        """
        from sqlalchemy.pool import NullPool

        from app import create_app
        from tests.conftest import TestConfig

        url = f"sqlite:///{(tmp_path / 'race.db').as_posix()}"

        class FileConfig(TestConfig):
            DATABASE_URL = url
            SQLALCHEMY_DATABASE_URI = url
            SQLALCHEMY_ENGINE_OPTIONS = {"poolclass": NullPool, "connect_args": {"timeout": 10}}

        race_app = create_app(FileConfig, start_services=False)
        results: list[int] = []
        barrier = threading.Barrier(4)

        def worker(i):
            c = race_app.test_client()
            barrier.wait()
            results.append(_setup(c, password=f"password-{i}-long").status_code)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert results.count(201) == 1
        assert all(code in (201, 403) for code in results)
        with race_app.app_context():
            db.engine.dispose()


class TestAuthLogin:
    def test_successful_login(self, anon_client):
        _setup(anon_client)
        resp = _post(anon_client, "/api/auth/login", {"password": PASSWORD})
        assert resp.status_code == 200
        assert "honeyos_session" in resp.headers.get("Set-Cookie", "")

    def test_wrong_password_returns_401(self, anon_client):
        _setup(anon_client)
        resp = _post(anon_client, "/api/auth/login", {"password": "wrongpassword"})
        assert resp.status_code == 401

    def test_no_admin_returns_401(self, anon_client):
        resp = _post(anon_client, "/api/auth/login", {"password": "anything"})
        assert resp.status_code == 401

    def test_token_stored_hashed(self, anon_client, app):
        _setup(anon_client)
        token = _token_from(_post(anon_client, "/api/auth/login", {"password": PASSWORD}))
        with app.app_context():
            assert db.session.get(AuthSession, token) is None
            assert db.session.get(AuthSession, hash_token(token)) is not None

    def test_repeated_failures_are_throttled(self, anon_client):
        _setup(anon_client)
        for _ in range(login_throttle.free_attempts):
            assert _post(anon_client, "/api/auth/login", {"password": "nope-nope"}).status_code == 401
        resp = _post(anon_client, "/api/auth/login", {"password": PASSWORD})
        assert resp.status_code == 429
        assert int(resp.headers["Retry-After"]) >= 1

    def test_throttle_is_per_ip(self, anon_client):
        _setup(anon_client)
        for _ in range(login_throttle.free_attempts):
            _post(anon_client, "/api/auth/login", {"password": "nope-nope"},
                  environ_base={"REMOTE_ADDR": "10.0.0.66"})
        resp = _post(anon_client, "/api/auth/login", {"password": PASSWORD},
                     environ_base={"REMOTE_ADDR": "10.0.0.5"})
        assert resp.status_code == 200


class TestLoginThrottle:
    def test_backoff_grows_and_caps(self):
        t = LoginThrottle(free_attempts=2, base_delay=1, max_delay=8)
        for _ in range(2):
            t.record_failure("1.1.1.1", now=0)
        assert t.retry_after("1.1.1.1", now=0) == 1
        for _ in range(10):
            t.record_failure("1.1.1.1", now=100)
        assert t.retry_after("1.1.1.1", now=100) == 8
        assert t.retry_after("1.1.1.1", now=109) == 0

    def test_success_clears(self):
        t = LoginThrottle(free_attempts=1)
        t.record_failure("1.1.1.1", now=0)
        assert t.retry_after("1.1.1.1", now=0) > 0
        t.record_success("1.1.1.1")
        assert t.retry_after("1.1.1.1", now=0) == 0

    def test_tracked_ips_are_bounded(self):
        t = LoginThrottle(max_tracked=100)
        for i in range(1000):
            t.record_failure(f"10.0.{i // 256}.{i % 256}", now=float(i))
        assert len(t._failures) <= 100


class TestAuthLogout:
    def test_logout(self, client):
        resp = client.post("/api/auth/logout")
        assert resp.status_code == 200
        assert resp.get_json()["message"] == "Logged out"

    def test_logout_invalidates_session(self, client):
        assert client.get("/api/auth/status").get_json()["authenticated"] is True
        client.post("/api/auth/logout")
        assert client.get("/api/auth/status").get_json()["authenticated"] is False


class TestConcurrentSessions:
    def test_concurrent_sessions(self, anon_client):
        """Two logins should both remain valid."""
        _setup(anon_client)
        token1 = _token_from(_post(anon_client, "/api/auth/login", {"password": PASSWORD}))
        token2 = _token_from(_post(anon_client, "/api/auth/login", {"password": PASSWORD}))
        assert token1 != token2

        for token in (token1, token2):
            anon_client.set_cookie("honeyos_session", token)
            assert anon_client.get("/api/auth/status").get_json()["authenticated"] is True


class TestChangePassword:
    def test_change_password(self, client):
        resp = _post(client, "/api/auth/change-password", {
            "current_password": ADMIN_PASSWORD, "new_password": "newsecurepass123",
        })
        assert resp.status_code == 200
        assert _post(client, "/api/auth/login", {"password": "newsecurepass123"}).status_code == 200
        assert _post(client, "/api/auth/login", {"password": ADMIN_PASSWORD}).status_code == 401

    def test_change_password_signs_out_other_sessions(self, client, app):
        other = app.test_client()
        other_token = _token_from(_post(other, "/api/auth/login", {"password": ADMIN_PASSWORD}))
        resp = _post(client, "/api/auth/change-password", {
            "current_password": ADMIN_PASSWORD, "new_password": "newsecurepass123",
        })
        assert resp.status_code == 200
        other.set_cookie("honeyos_session", other_token)
        assert other.get("/api/events").status_code == 401
        # The caller got a fresh, working session
        client.set_cookie("honeyos_session", _token_from(resp))
        assert client.get("/api/events").status_code == 200

    def test_wrong_current_password_returns_401(self, client):
        resp = _post(client, "/api/auth/change-password", {
            "current_password": "wrongpass", "new_password": "newsecurepass123",
        })
        assert resp.status_code == 401

    def test_short_new_password_returns_400(self, client):
        resp = _post(client, "/api/auth/change-password", {
            "current_password": ADMIN_PASSWORD, "new_password": "short",
        })
        assert resp.status_code == 400

    def test_requires_session(self, anon_client):
        _setup(anon_client)
        anon_client.delete_cookie("honeyos_session")
        resp = _post(anon_client, "/api/auth/change-password", {
            "current_password": PASSWORD, "new_password": "newsecurepass123",
        })
        assert resp.status_code == 401


class TestAuthMiddleware:
    PROTECTED = [
        ("get", "/api/events"),
        ("get", "/api/alerts"),
        ("get", "/api/settings"),
        ("get", "/api/webhooks/canarytokens"),
        ("get", "/api/dashboard/summary"),
        ("post", "/api/network-scans"),
    ]

    @pytest.mark.parametrize("method,path", PROTECTED)
    def test_unclaimed_instance_refuses_api(self, anon_client, method, path):
        """Before setup, nothing but the auth endpoints is reachable."""
        resp = getattr(anon_client, method)(path, json={})
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "setup_required"

    @pytest.mark.parametrize("method,path", PROTECTED)
    def test_protected_routes_need_session(self, anon_client, method, path):
        _setup(anon_client)
        anon_client.delete_cookie("honeyos_session")
        resp = getattr(anon_client, method)(path, json={})
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "unauthorized"

    def test_forged_cookie_refused(self, anon_client):
        _setup(anon_client)
        anon_client.set_cookie("honeyos_session", "f" * 64)
        assert anon_client.get("/api/events").status_code == 401

    def test_stored_hash_is_not_a_valid_cookie(self, client, app):
        """Someone who can read the DB must not be able to reuse the rows."""
        with app.app_context():
            stored = AuthSession.query.first().token
        c = app.test_client()
        c.set_cookie("honeyos_session", stored)
        assert c.get("/api/events").status_code == 401

    def test_authenticated_request_passes(self, client):
        assert client.get("/api/events").status_code == 200

    def test_health_is_public(self, anon_client):
        assert anon_client.get("/health").status_code == 200
