"""
Authentication API blueprint.

Provides Pi-hole-style single-admin authentication:
- First-run setup (create password), gated by a one-time setup token
- Login / logout
- Change password

Supports multiple concurrent sessions (e.g. phone + laptop) by storing
each session as a row in the AuthSession table.  Only the SHA-256 of a
session token is stored, so read access to the database is not enough to
hijack a session.

Until an admin password exists every API route except the ones in the
auth allowlist is refused (see ``app.py``), so the dashboard cannot be
used, or claimed, by whoever reaches it first: claiming it needs the setup
token, which is printed to the server log on startup (or taken from the
``SETUP_TOKEN`` environment variable).
"""

import hashlib
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, jsonify, make_response, request
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from models import AuthSession, SystemConfig, db

logger = logging.getLogger(__name__)

auth_bp = Blueprint("auth", __name__)

# Key stored in SystemConfig for the admin password hash
_KEY_PASSWORD_HASH = "admin_password_hash"
# Key stored in SystemConfig for the generated one-time setup token
_KEY_SETUP_TOKEN = "setup_token"

SESSION_COOKIE_NAME = "honeyos_session"

_MIN_PASSWORD_LENGTH = 8


# ---------------------------------------------------------------------------
# Login throttling
# ---------------------------------------------------------------------------


class LoginThrottle:
    """Per-IP exponential backoff for failed password checks.

    After ``free_attempts`` consecutive failures from one IP, further
    attempts are refused for ``base_delay * 2**(n - free_attempts)`` seconds,
    capped at ``max_delay``.  A success clears the IP's record.  This bounds
    both password guessing and the CPU spent on password hashing.
    """

    def __init__(self, free_attempts: int = 5, base_delay: float = 2.0,
                 max_delay: float = 900.0, max_tracked: int = 10_000) -> None:
        self.free_attempts = free_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.max_tracked = max_tracked
        self._lock = threading.Lock()
        # ip -> (consecutive failures, time of last failure)
        self._failures: dict[str, tuple[int, float]] = {}

    def _delay_for(self, failures: int) -> float:
        if failures < self.free_attempts:
            return 0.0
        return min(self.base_delay * 2 ** (failures - self.free_attempts), self.max_delay)

    def retry_after(self, ip: str, now: float | None = None) -> int:
        """Seconds the IP must wait before its next attempt (0 = allowed)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            record = self._failures.get(ip)
            if record is None:
                return 0
            failures, last = record
            remaining = last + self._delay_for(failures) - now
            return max(0, int(remaining + 0.999))

    def record_failure(self, ip: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            failures, _ = self._failures.get(ip, (0, now))
            self._failures[ip] = (failures + 1, now)
            if len(self._failures) > self.max_tracked:
                self._prune(now)

    def record_success(self, ip: str) -> None:
        with self._lock:
            self._failures.pop(ip, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()

    def _prune(self, now: float) -> None:
        """Drop records whose backoff has long expired (lock held)."""
        horizon = self.max_delay * 2
        stale = [ip for ip, (_, last) in self._failures.items() if now - last > horizon]
        for ip in stale:
            del self._failures[ip]
        if len(self._failures) > self.max_tracked:
            # Still too many (e.g. a flood of distinct sources): keep the newest.
            newest = sorted(self._failures.items(), key=lambda kv: kv[1][1], reverse=True)
            self._failures = dict(newest[: self.max_tracked // 2])


login_throttle = LoginThrottle()


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def _throttled_response(retry_after: int):
    resp = jsonify({
        "error": "too_many_attempts",
        "message": f"Too many failed attempts. Try again in {retry_after} seconds.",
    })
    resp.status_code = 429
    resp.headers["Retry-After"] = str(retry_after)
    return resp


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get_session_timeout_hours() -> int:
    return int(current_app.config.get("SESSION_TIMEOUT_HOURS", 168))


def _get_config_value(key: str) -> str | None:
    row = db.session.get(SystemConfig, key)
    return row.value if row else None


def _set_config_value(key: str, value: str) -> None:
    row = db.session.get(SystemConfig, key)
    if row:
        row.value = value
    else:
        row = SystemConfig(key=key, value=value, description="", config_type="string")
        db.session.add(row)


def hash_token(token: str) -> str:
    """Return the value stored for a session token (SHA-256 hex, 64 chars)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _prune_expired_sessions() -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=_get_session_timeout_hours())
    AuthSession.query.filter(AuthSession.created_at < cutoff).delete()


def _new_session_token() -> str:
    """Create a session, stage it in the DB session and return the raw token.

    The caller commits.
    """
    token = secrets.token_hex(32)
    db.session.add(AuthSession(token=hash_token(token)))
    _prune_expired_sessions()
    return token


def _remove_token(token: str) -> None:
    """Remove a specific session token (logout)."""
    AuthSession.query.filter_by(token=hash_token(token)).delete()
    db.session.commit()


def _set_session_cookie(response, token: str):
    """Set the httpOnly session cookie on a response."""
    max_age = _get_session_timeout_hours() * 3600
    # Mark cookie Secure when served behind TLS (Caddy, etc.) so browsers
    # send it back on subsequent HTTPS requests.  ProxyFix makes
    # request.is_secure honour X-Forwarded-Proto from Caddy.
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure,
        path="/",
        max_age=max_age,
    )
    return response


def _json_body() -> dict | None:
    """Return the request's JSON object body, or None if it isn't one.

    Requires ``Content-Type: application/json``: a cross-site form or
    ``text/plain`` post cannot produce such a request without a CORS
    preflight, which the origin allow-list refuses.
    """
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def _bad_body():
    return jsonify({
        "error": "validation",
        "message": "Expected a JSON object body (Content-Type: application/json)",
    }), 400


def has_admin() -> bool:
    """Return True if an admin password has been configured."""
    return _get_config_value(_KEY_PASSWORD_HASH) is not None


def is_authenticated(cookie_token: str | None) -> bool:
    """Check whether the given cookie token matches any active session."""
    if not cookie_token:
        return False
    session_row = db.session.get(AuthSession, hash_token(cookie_token))
    if session_row is None:
        return False
    timeout = _get_session_timeout_hours()
    now = datetime.now(timezone.utc)
    created = session_row.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    age_hours = (now - created).total_seconds() / 3600
    return age_hours <= timeout


# ---------------------------------------------------------------------------
# Setup token
# ---------------------------------------------------------------------------


def _configured_setup_token() -> str:
    """A setup token fixed by the operator (config or environment), if any."""
    return (current_app.config.get("SETUP_TOKEN") or os.getenv("SETUP_TOKEN", "")).strip()


def get_setup_token() -> str | None:
    """Return the token that unlocks first-run setup, creating one if needed.

    Returns None once an admin exists.  Requires an app context.
    """
    if has_admin():
        return None
    configured = _configured_setup_token()
    if configured:
        return configured
    existing = _get_config_value(_KEY_SETUP_TOKEN)
    if existing:
        return existing
    token = secrets.token_urlsafe(16)
    db.session.add(SystemConfig(
        key=_KEY_SETUP_TOKEN, value=token, config_type="string",
        description="One-time token required to create the admin password",
    ))
    try:
        db.session.commit()
    except IntegrityError:
        # Another thread created it first; use theirs.
        db.session.rollback()
        return _get_config_value(_KEY_SETUP_TOKEN)
    return token


def log_setup_token() -> None:
    """Print the setup token to the log if the instance is unclaimed."""
    token = get_setup_token()
    if token is None:
        return
    source = "SETUP_TOKEN environment variable" if _configured_setup_token() else "generated"
    banner = "=" * 64
    logger.warning(
        "\n%s\n  HoneyOS has no admin password yet.\n"
        "  Open the dashboard and enter this setup token to create one:\n\n"
        "      setup token: %s\n\n"
        "  (%s; it stops working once the admin password is set)\n%s",
        banner, token, source, banner,
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@auth_bp.route("/api/auth/status", methods=["GET"])
def auth_status():
    """Public. Returns whether an admin exists and whether the caller is
    authenticated."""
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    admin = has_admin()
    read_only = bool(current_app.config.get("READ_ONLY", False))
    resp: dict = {
        "has_admin": admin,
        "authenticated": is_authenticated(cookie_token),
        "read_only": read_only,
        "setup_token_required": not admin,
    }
    # Read-only mode is the public demo feature: its login password is
    # published on purpose so visitors can look around.  Everything that
    # could leak a real secret is masked or hidden for every caller.
    readonly_password = current_app.config.get("READ_ONLY_PASSWORD", "")
    if read_only and readonly_password:
        resp["readonly_password"] = readonly_password
    return jsonify(resp)


@auth_bp.route("/api/auth/setup", methods=["POST"])
def auth_setup():
    """Public, one-time. Create the admin password (needs the setup token)."""
    ip = _client_ip()
    retry_after = login_throttle.retry_after(ip)
    if retry_after:
        return _throttled_response(retry_after)

    if has_admin():
        return jsonify({"error": "forbidden", "message": "Admin already configured"}), 403

    data = _json_body()
    if data is None:
        return _bad_body()

    expected = get_setup_token()
    supplied = str(data.get("setup_token") or request.headers.get("X-Setup-Token") or "").strip()
    if not expected or not secrets.compare_digest(supplied.encode(), expected.encode()):
        login_throttle.record_failure(ip)
        return jsonify({
            "error": "invalid_setup_token",
            "message": "A valid setup token is required. It is printed in the "
                       "HoneyOS logs on startup (docker compose logs honeyos | "
                       "grep 'setup token').",
        }), 403

    password = data.get("password", "")
    if not isinstance(password, str) or len(password) < _MIN_PASSWORD_LENGTH:
        return jsonify({
            "error": "validation",
            "message": f"Password must be at least {_MIN_PASSWORD_LENGTH} characters",
        }), 400

    # Insert (never update) the hash row: the primary key makes a second,
    # concurrent setup fail with IntegrityError instead of overwriting.
    try:
        db.session.add(SystemConfig(
            key=_KEY_PASSWORD_HASH, value=generate_password_hash(password),
            description="", config_type="string",
        ))
        db.session.flush()
        SystemConfig.query.filter_by(key=_KEY_SETUP_TOKEN).delete()
        token = _new_session_token()
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "forbidden", "message": "Admin already configured"}), 403

    login_throttle.record_success(ip)
    logger.info("Admin password configured; setup token retired")
    resp = make_response(jsonify({"message": "Admin account created"}), 201)
    _set_session_cookie(resp, token)
    return resp


@auth_bp.route("/api/auth/login", methods=["POST"])
def auth_login():
    """Public. Validate password and issue a session cookie."""
    ip = _client_ip()
    retry_after = login_throttle.retry_after(ip)
    if retry_after:
        return _throttled_response(retry_after)

    data = _json_body()
    if data is None:
        return _bad_body()
    password = data.get("password", "")

    stored_hash = _get_config_value(_KEY_PASSWORD_HASH)
    if (not stored_hash or not isinstance(password, str)
            or not check_password_hash(stored_hash, password)):
        login_throttle.record_failure(ip)
        return jsonify({"error": "unauthorized", "message": "Invalid password"}), 401

    login_throttle.record_success(ip)
    token = _new_session_token()
    db.session.commit()

    resp = make_response(jsonify({"message": "Logged in"}))
    _set_session_cookie(resp, token)
    return resp


@auth_bp.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    """Remove this session's token and delete the cookie."""
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        _remove_token(cookie_token)

    resp = make_response(jsonify({"message": "Logged out"}))
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@auth_bp.route("/api/auth/change-password", methods=["POST"])
def auth_change_password():
    """Protected. Change the admin password (requires current password).

    Every existing session, including stolen ones, is signed out; the caller
    gets a fresh session cookie.
    """
    ip = _client_ip()
    retry_after = login_throttle.retry_after(ip)
    if retry_after:
        return _throttled_response(retry_after)

    data = _json_body()
    if data is None:
        return _bad_body()
    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")

    stored_hash = _get_config_value(_KEY_PASSWORD_HASH)
    if (not stored_hash or not isinstance(current_password, str)
            or not check_password_hash(stored_hash, current_password)):
        login_throttle.record_failure(ip)
        return jsonify({"error": "unauthorized", "message": "Current password is incorrect"}), 401
    login_throttle.record_success(ip)

    if not isinstance(new_password, str) or len(new_password) < _MIN_PASSWORD_LENGTH:
        return jsonify({
            "error": "validation",
            "message": f"New password must be at least {_MIN_PASSWORD_LENGTH} characters",
        }), 400

    _set_config_value(_KEY_PASSWORD_HASH, generate_password_hash(new_password))
    AuthSession.query.delete()
    token = _new_session_token()
    db.session.commit()

    resp = make_response(jsonify({"message": "Password changed"}))
    _set_session_cookie(resp, token)
    return resp
