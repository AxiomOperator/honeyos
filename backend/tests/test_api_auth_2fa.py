"""End-to-end tests for TOTP two-factor login (api/auth.py)."""

import pytest

from api.auth import SESSION_COOKIE_NAME, login_challenges, twofa_throttle
from models import AuthSession, SystemConfig, db
from services import totp
from tests.conftest import ADMIN_PASSWORD

JSON = {"Content-Type": "application/json"}


class Clock:
    """Controls services.totp.current_step so codes can be computed exactly."""

    def __init__(self, step: int) -> None:
        self.step = step

    def __call__(self, now=None) -> int:
        return self.step


@pytest.fixture()
def clock(monkeypatch):
    c = Clock(56_000_000)
    monkeypatch.setattr(totp, "current_step", c)
    return c


@pytest.fixture(autouse=True)
def _reset_challenges():
    login_challenges.reset()
    twofa_throttle.reset()
    yield
    login_challenges.reset()
    twofa_throttle.reset()


def _enable(client, clock) -> tuple[str, list[str]]:
    """Enrol two-factor through the API; returns (secret, recovery codes)."""
    resp = client.post("/api/auth/2fa/setup", json={})
    assert resp.status_code == 200, resp.get_json()
    secret = resp.get_json()["secret"]
    resp = client.post("/api/auth/2fa/enable", json={"code": totp.hotp(secret, clock.step)})
    assert resp.status_code == 200, resp.get_json()
    return secret, resp.get_json()["recovery_codes"]


def _password_step(app) -> tuple:
    anon = app.test_client()
    resp = anon.post("/api/auth/login", json={"password": ADMIN_PASSWORD})
    return anon, resp


def _cookie(resp) -> str | None:
    for header in resp.headers.getlist("Set-Cookie"):
        if header.startswith(f"{SESSION_COOKIE_NAME}=") and not header.startswith(f"{SESSION_COOKIE_NAME}=;"):
            return header
    return None


class TestEnrolment:
    def test_status_reports_disabled_by_default(self, client):
        assert client.get("/api/auth/status").get_json()["twofa_enabled"] is False
        assert client.get("/api/auth/2fa").get_json() == {
            "enabled": False, "pending": False, "recovery_codes_remaining": 0}

    def test_setup_requires_a_session(self, app, admin_password_hash, client):
        anon = app.test_client()
        assert anon.post("/api/auth/2fa/setup", json={}).status_code == 401

    def test_setup_returns_secret_uri_and_qr(self, client):
        data = client.post("/api/auth/2fa/setup", json={}).get_json()
        assert len(data["secret"]) == 32
        assert data["otpauth_uri"].startswith("otpauth://totp/") and data["secret"] in data["otpauth_uri"]
        assert data["qr_svg"].startswith("<svg")
        assert client.get("/api/auth/2fa").get_json()["pending"] is True
        # Not enabled until a code confirms it.
        assert client.get("/api/auth/status").get_json()["twofa_enabled"] is False

    def test_enable_rejects_wrong_code(self, client, clock):
        secret = client.post("/api/auth/2fa/setup", json={}).get_json()["secret"]
        wrong = totp.hotp(secret, clock.step + 5)
        resp = client.post("/api/auth/2fa/enable", json={"code": wrong})
        assert resp.status_code == 401
        assert client.get("/api/auth/status").get_json()["twofa_enabled"] is False

    def test_enable_without_setup(self, client):
        assert client.post("/api/auth/2fa/enable", json={"code": "123456"}).status_code == 400

    def test_enable_returns_ten_recovery_codes(self, client, clock):
        _, codes = _enable(client, clock)
        assert len(codes) == 10
        assert client.get("/api/auth/status").get_json()["twofa_enabled"] is True
        info = client.get("/api/auth/2fa").get_json()
        assert info == {"enabled": True, "pending": False, "recovery_codes_remaining": 10}

    def test_secret_is_encrypted_at_rest(self, client, clock, app):
        secret, codes = _enable(client, clock)
        with app.app_context():
            stored = db.session.get(SystemConfig, "totp_secret").value
            hashes = db.session.get(SystemConfig, "totp_recovery_hashes").value
        assert secret not in stored
        assert all(code not in hashes for code in codes)

    def test_cannot_set_up_twice(self, client, clock):
        _enable(client, clock)
        assert client.post("/api/auth/2fa/setup", json={}).status_code == 409
        assert client.post("/api/auth/2fa/enable", json={"code": "000000"}).status_code == 409

    def test_enabling_signs_out_other_sessions(self, client, clock, app):
        other = app.test_client()
        assert other.post("/api/auth/login", json={"password": ADMIN_PASSWORD}).status_code == 200
        assert other.get("/api/auth/2fa").status_code == 200
        _enable(client, clock)
        assert other.get("/api/auth/2fa").status_code == 401
        assert client.get("/api/auth/2fa").status_code == 200


class TestTwoStepLogin:
    def test_password_alone_gives_a_challenge_not_a_session(self, client, clock, app):
        _enable(client, clock)
        anon, resp = _password_step(app)
        data = resp.get_json()
        assert resp.status_code == 200
        assert data["twofa_required"] is True and data["challenge"]
        assert _cookie(resp) is None
        assert anon.get("/api/auth/2fa").status_code == 401

    def test_valid_code_completes_login(self, client, clock, app):
        secret, _ = _enable(client, clock)
        anon, resp = _password_step(app)
        clock.step += 1
        resp = anon.post("/api/auth/login/2fa", json={
            "challenge": resp.get_json()["challenge"], "code": totp.hotp(secret, clock.step)})
        assert resp.status_code == 200, resp.get_json()
        assert _cookie(resp) is not None
        assert anon.get("/api/auth/2fa").status_code == 200

    def test_code_used_for_enrolment_cannot_be_replayed(self, client, clock, app):
        secret, _ = _enable(client, clock)
        anon, resp = _password_step(app)
        resp = anon.post("/api/auth/login/2fa", json={
            "challenge": resp.get_json()["challenge"], "code": totp.hotp(secret, clock.step)})
        assert resp.status_code == 401

    def test_each_code_works_once(self, client, clock, app):
        secret, _ = _enable(client, clock)
        clock.step += 1
        code = totp.hotp(secret, clock.step)
        anon, resp = _password_step(app)
        assert anon.post("/api/auth/login/2fa", json={
            "challenge": resp.get_json()["challenge"], "code": code}).status_code == 200
        anon2, resp2 = _password_step(app)
        assert anon2.post("/api/auth/login/2fa", json={
            "challenge": resp2.get_json()["challenge"], "code": code}).status_code == 401

    def test_recovery_code_works_once(self, client, clock, app):
        _, codes = _enable(client, clock)
        anon, resp = _password_step(app)
        ok = anon.post("/api/auth/login/2fa", json={
            "challenge": resp.get_json()["challenge"], "recovery_code": codes[0].upper()})
        assert ok.status_code == 200
        assert ok.get_json()["recovery_codes_remaining"] == 9
        anon2, resp2 = _password_step(app)
        again = anon2.post("/api/auth/login/2fa", json={
            "challenge": resp2.get_json()["challenge"], "recovery_code": codes[0]})
        assert again.status_code == 401

    def test_unknown_challenge(self, client, clock, app):
        secret, _ = _enable(client, clock)
        anon = app.test_client()
        resp = anon.post("/api/auth/login/2fa", json={
            "challenge": "made-up", "code": totp.hotp(secret, clock.step + 1)})
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "challenge_expired"

    def test_challenge_dies_after_too_many_wrong_codes(self, client, clock, app):
        secret, _ = _enable(client, clock)
        anon, resp = _password_step(app)
        challenge = resp.get_json()["challenge"]
        for _ in range(login_challenges.max_attempts):
            assert anon.post("/api/auth/login/2fa", json={
                "challenge": challenge, "code": "000000"}).status_code == 401
            twofa_throttle.reset()  # isolate the per-challenge limit
        resp = anon.post("/api/auth/login/2fa", json={
            "challenge": challenge, "code": totp.hotp(secret, clock.step + 1)})
        assert resp.get_json()["error"] == "challenge_expired"

    def test_wrong_codes_are_rate_limited_per_ip(self, client, clock, app):
        _enable(client, clock)
        anon = app.test_client()
        statuses = []
        for _ in range(12):
            resp = anon.post("/api/auth/login", json={"password": ADMIN_PASSWORD})
            if resp.status_code != 200:
                statuses.append(resp.status_code)
                continue
            statuses.append(anon.post("/api/auth/login/2fa", json={
                "challenge": resp.get_json()["challenge"], "code": "000000"}).status_code)
        assert 429 in statuses

    def test_correct_password_does_not_reset_code_failures(self, client, clock, app):
        secret, _ = _enable(client, clock)
        anon = app.test_client()
        for _ in range(twofa_throttle.free_attempts):
            resp = anon.post("/api/auth/login", json={"password": ADMIN_PASSWORD})
            anon.post("/api/auth/login/2fa", json={
                "challenge": resp.get_json()["challenge"], "code": "000000"})
        # The password is still right, but no new challenge is handed out.
        resp = anon.post("/api/auth/login", json={"password": ADMIN_PASSWORD})
        assert resp.status_code == 429

    def test_second_step_allowed_in_read_only_mode(self, client, clock, app):
        secret, _ = _enable(client, clock)
        app.config["READ_ONLY"] = True
        anon, resp = _password_step(app)
        clock.step += 1
        resp = anon.post("/api/auth/login/2fa", json={
            "challenge": resp.get_json()["challenge"], "code": totp.hotp(secret, clock.step)})
        assert resp.status_code == 200

    def test_login_without_2fa_unchanged(self, client, app):
        anon, resp = _password_step(app)
        assert resp.status_code == 200
        assert "twofa_required" not in resp.get_json()
        assert _cookie(resp) is not None


class TestManagement:
    def test_disable_needs_password_and_code(self, client, clock):
        secret, _ = _enable(client, clock)
        clock.step += 1
        code = totp.hotp(secret, clock.step)
        assert client.post("/api/auth/2fa/disable", json={
            "password": "wrong-password", "code": code}).status_code == 401
        assert client.post("/api/auth/2fa/disable", json={
            "password": ADMIN_PASSWORD, "code": "000000"}).status_code == 401
        assert client.post("/api/auth/2fa/disable", json={
            "password": ADMIN_PASSWORD, "code": code}).status_code == 200
        assert client.get("/api/auth/status").get_json()["twofa_enabled"] is False

    def test_disable_with_recovery_code(self, client, clock):
        _, codes = _enable(client, clock)
        assert client.post("/api/auth/2fa/disable", json={
            "password": ADMIN_PASSWORD, "recovery_code": codes[3]}).status_code == 200

    def test_disable_when_not_enabled(self, client):
        assert client.post("/api/auth/2fa/disable", json={
            "password": ADMIN_PASSWORD, "code": "000000"}).status_code == 409

    def test_regenerate_recovery_codes(self, client, clock):
        secret, old = _enable(client, clock)
        clock.step += 1
        resp = client.post("/api/auth/2fa/recovery-codes", json={
            "password": ADMIN_PASSWORD, "code": totp.hotp(secret, clock.step)})
        assert resp.status_code == 200
        new = resp.get_json()["recovery_codes"]
        assert len(new) == 10 and not set(new) & set(old)
        clock.step += 1
        # An old code no longer disables two-factor.
        assert client.post("/api/auth/2fa/disable", json={
            "password": ADMIN_PASSWORD, "recovery_code": old[0]}).status_code == 401

    def test_change_password_needs_code_when_enabled(self, client, clock):
        secret, _ = _enable(client, clock)
        resp = client.post("/api/auth/change-password", json={
            "current_password": ADMIN_PASSWORD, "new_password": "brand-new-password"})
        assert resp.status_code == 401 and resp.get_json()["error"] == "twofa_required"
        clock.step += 1
        resp = client.post("/api/auth/change-password", json={
            "current_password": ADMIN_PASSWORD, "new_password": "brand-new-password",
            "code": totp.hotp(secret, clock.step)})
        assert resp.status_code == 200

    def test_changed_secret_key_falls_back_to_recovery_codes(self, client, clock, app):
        secret, codes = _enable(client, clock)
        app.config["SECRET_KEY"] = "a-different-key"
        anon, resp = _password_step(app)
        clock.step += 1
        bad = anon.post("/api/auth/login/2fa", json={
            "challenge": resp.get_json()["challenge"], "code": totp.hotp(secret, clock.step)})
        assert bad.status_code == 401
        good = anon.post("/api/auth/login/2fa", json={
            "challenge": resp.get_json()["challenge"], "recovery_code": codes[0]})
        assert good.status_code == 200
        with app.app_context():
            assert AuthSession.query.count() >= 1
