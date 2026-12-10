"""
Authentication API blueprint.

Provides Pi-hole-style single-admin authentication:
- First-run setup (create password), gated by a one-time setup token
- Login / logout
- Change password
- Optional TOTP two-factor login with one-time recovery codes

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
import json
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
from services import totp

logger = logging.getLogger(__name__)

auth_bp = Blueprint("auth", __name__)

# Key stored in SystemConfig for the admin password hash
_KEY_PASSWORD_HASH = "admin_password_hash"
# Key stored in SystemConfig for the generated one-time setup token
_KEY_SETUP_TOKEN = "setup_token"

# Two-factor state (all in SystemConfig).  2FA is enabled iff
# _KEY_TOTP_SECRET exists.  Secrets are Fernet-encrypted (services.totp).
_KEY_TOTP_SECRET = "totp_secret"
_KEY_TOTP_PENDING = "totp_pending_secret"
_KEY_TOTP_LAST_STEP = "totp_last_step"
_KEY_TOTP_RECOVERY = "totp_recovery_hashes"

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
# Wrong second-factor codes have their own record, cleared only by a correct
# code: a correct password must not reset it, or knowing the password would
# allow unlimited code guessing by alternating the two steps.
twofa_throttle = LoginThrottle()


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


def _caller_authenticated() -> bool:
    return is_authenticated(request.cookies.get(SESSION_COOKIE_NAME))


def _password_ok(password) -> bool:
    stored_hash = _get_config_value(_KEY_PASSWORD_HASH)
    return bool(stored_hash and isinstance(password, str)
                and check_password_hash(stored_hash, password))


# ---------------------------------------------------------------------------
# Two-factor (TOTP) state
# ---------------------------------------------------------------------------


def _secret_key() -> str:
    return str(current_app.config.get("SECRET_KEY") or "")


def twofa_enabled() -> bool:
    """True once a TOTP secret has been confirmed and stored."""
    return _get_config_value(_KEY_TOTP_SECRET) is not None


def _stored_totp_secret(key: str = _KEY_TOTP_SECRET) -> str | None:
    token = _get_config_value(key)
    return totp.decrypt_secret(token, _secret_key()) if token else None


def _last_step() -> int | None:
    value = _get_config_value(_KEY_TOTP_LAST_STEP)
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _recovery_hashes() -> list[str]:
    value = _get_config_value(_KEY_TOTP_RECOVERY)
    try:
        hashes = json.loads(value) if value else []
    except ValueError:
        return []
    return [h for h in hashes if isinstance(h, str)]


def _store_recovery_codes() -> list[str]:
    """Generate fresh recovery codes, stage their hashes, return the codes.

    The caller commits.  Old codes stop working.
    """
    codes = totp.generate_recovery_codes()
    _set_config_value(_KEY_TOTP_RECOVERY, json.dumps([totp.hash_recovery_code(c) for c in codes]))
    return codes


def _check_second_factor(code: str | None = None, recovery_code: str | None = None) -> str | None:
    """Verify a TOTP or recovery code against the enabled secret.

    Returns "totp" or "recovery" on success (state staged; caller commits),
    None on failure.  A TOTP step, once accepted, never works again; a
    recovery code is removed when used.
    """
    if code:
        secret = _stored_totp_secret()
        if secret:
            step = totp.verify(secret, str(code), last_step=_last_step())
            if step is not None:
                _set_config_value(_KEY_TOTP_LAST_STEP, str(step))
                return "totp"
    if recovery_code:
        wanted = totp.hash_recovery_code(str(recovery_code))
        hashes = _recovery_hashes()
        for stored in hashes:
            if secrets.compare_digest(stored, wanted):
                hashes.remove(stored)
                _set_config_value(_KEY_TOTP_RECOVERY, json.dumps(hashes))
                return "recovery"
    return None


class LoginChallenges:
    """Short-lived tokens bridging the password step and the 2FA step.

    Held in memory (one gunicorn worker), stored hashed, each good for
    ``ttl`` seconds and ``max_attempts`` wrong codes.  A restart just means
    entering the password again.
    """

    def __init__(self, ttl: float = 300.0, max_attempts: int = 5, max_tracked: int = 1000) -> None:
        self.ttl = ttl
        self.max_attempts = max_attempts
        self.max_tracked = max_tracked
        self._lock = threading.Lock()
        self._items: dict[str, tuple[float, int]] = {}  # hash -> (expires, attempts)

    def issue(self, now: float | None = None) -> str:
        now = time.monotonic() if now is None else now
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._items = {k: v for k, v in self._items.items() if v[0] > now}
            if len(self._items) >= self.max_tracked:
                oldest = sorted(self._items.items(), key=lambda kv: kv[1][0])
                self._items = dict(oldest[len(oldest) // 2:])
            self._items[hash_token(token)] = (now + self.ttl, 0)
        return token

    def valid(self, token: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            item = self._items.get(hash_token(token or ""))
            return bool(item and item[0] > now and item[1] < self.max_attempts)

    def fail(self, token: str) -> None:
        key = hash_token(token or "")
        with self._lock:
            item = self._items.get(key)
            if item:
                self._items[key] = (item[0], item[1] + 1)

    def consume(self, token: str) -> None:
        with self._lock:
            self._items.pop(hash_token(token or ""), None)

    def reset(self) -> None:
        with self._lock:
            self._items.clear()


login_challenges = LoginChallenges()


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
        "twofa_enabled": twofa_enabled() if admin else False,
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
    """Public. Validate password and issue a session cookie.

    With two-factor enabled no cookie is issued here: the response is
    ``{"twofa_required": true, "challenge": "..."}`` and the client finishes
    at ``POST /api/auth/login/2fa``.
    """
    ip = _client_ip()
    retry_after = login_throttle.retry_after(ip)
    if retry_after:
        return _throttled_response(retry_after)

    data = _json_body()
    if data is None:
        return _bad_body()
    password = data.get("password", "")

    if not _password_ok(password):
        login_throttle.record_failure(ip)
        return jsonify({"error": "unauthorized", "message": "Invalid password"}), 401

    login_throttle.record_success(ip)
    if twofa_enabled():
        retry_after = twofa_throttle.retry_after(ip)
        if retry_after:
            return _throttled_response(retry_after)
        return jsonify({
            "twofa_required": True,
            "challenge": login_challenges.issue(),
            "message": "Enter the code from your authenticator app",
        })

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

    if not _password_ok(current_password):
        login_throttle.record_failure(ip)
        return jsonify({"error": "unauthorized", "message": "Current password is incorrect"}), 401

    # With two-factor on, a stolen session plus a shoulder-surfed password
    # must not be enough to take the account over.
    if twofa_enabled() and not _check_second_factor(data.get("code"), data.get("recovery_code")):
        db.session.rollback()
        login_throttle.record_failure(ip)
        return jsonify({
            "error": "twofa_required",
            "message": "A valid authenticator or recovery code is required",
        }), 401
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


# ---------------------------------------------------------------------------
# Two-factor (TOTP) endpoints
# ---------------------------------------------------------------------------


def _twofa_error(message: str, status: int = 401, error: str = "invalid_code"):
    return jsonify({"error": error, "message": message}), status


@auth_bp.route("/api/auth/login/2fa", methods=["POST"])
def auth_login_2fa():
    """Public. Second login step: {challenge, code} or {challenge, recovery_code}."""
    ip = _client_ip()
    retry_after = max(login_throttle.retry_after(ip), twofa_throttle.retry_after(ip))
    if retry_after:
        return _throttled_response(retry_after)

    data = _json_body()
    if data is None:
        return _bad_body()
    challenge = str(data.get("challenge") or "")
    if not login_challenges.valid(challenge):
        return _twofa_error("The login has expired. Enter your password again.",
                            error="challenge_expired")

    method = _check_second_factor(data.get("code"), data.get("recovery_code"))
    if method is None:
        db.session.rollback()
        login_challenges.fail(challenge)
        twofa_throttle.record_failure(ip)
        return _twofa_error("Invalid authentication code")

    login_challenges.consume(challenge)
    twofa_throttle.record_success(ip)
    token = _new_session_token()
    db.session.commit()
    if method == "recovery":
        logger.warning("Admin signed in with a recovery code (%d left)", len(_recovery_hashes()))

    resp = make_response(jsonify({
        "message": "Logged in",
        "recovery_codes_remaining": len(_recovery_hashes()),
    }))
    _set_session_cookie(resp, token)
    return resp


@auth_bp.route("/api/auth/2fa", methods=["GET"])
def twofa_status():
    """Protected. Two-factor state for the settings page."""
    return jsonify({
        "enabled": twofa_enabled(),
        "pending": _get_config_value(_KEY_TOTP_PENDING) is not None,
        "recovery_codes_remaining": len(_recovery_hashes()) if twofa_enabled() else 0,
    })


@auth_bp.route("/api/auth/2fa/setup", methods=["POST"])
def twofa_setup():
    """Protected. Start enrolment: returns a new secret, its otpauth:// URI
    and an SVG QR code.  Nothing changes until /2fa/enable confirms a code."""
    if twofa_enabled():
        return _twofa_error("Two-factor authentication is already enabled", 409, "already_enabled")
    secret = totp.generate_secret()
    _set_config_value(_KEY_TOTP_PENDING, totp.encrypt_secret(secret, _secret_key()))
    db.session.commit()
    uri = totp.otpauth_uri(secret)
    return jsonify({"secret": secret, "otpauth_uri": uri, "qr_svg": totp.qr_svg(uri)})


@auth_bp.route("/api/auth/2fa/enable", methods=["POST"])
def twofa_enable():
    """Protected. Confirm enrolment with a current code: {code}.

    Returns the ten recovery codes -- the only time they are shown.  Every
    other session is signed out, since none of them passed two-factor.
    """
    if twofa_enabled():
        return _twofa_error("Two-factor authentication is already enabled", 409, "already_enabled")
    data = _json_body()
    if data is None:
        return _bad_body()
    pending = _stored_totp_secret(_KEY_TOTP_PENDING)
    if not pending:
        return _twofa_error("Start two-factor setup first", 400, "no_pending_setup")
    step = totp.verify(pending, str(data.get("code") or ""))
    if step is None:
        return _twofa_error("That code is not valid. Check the time on your phone and try again.")

    _set_config_value(_KEY_TOTP_SECRET, _get_config_value(_KEY_TOTP_PENDING))
    _set_config_value(_KEY_TOTP_LAST_STEP, str(step))
    SystemConfig.query.filter_by(key=_KEY_TOTP_PENDING).delete()
    codes = _store_recovery_codes()
    current = hash_token(request.cookies.get(SESSION_COOKIE_NAME) or "")
    AuthSession.query.filter(AuthSession.token != current).delete()
    db.session.commit()
    logger.info("Two-factor authentication enabled")
    return jsonify({"message": "Two-factor authentication enabled", "recovery_codes": codes})


@auth_bp.route("/api/auth/2fa/disable", methods=["POST"])
def twofa_disable():
    """Protected. Turn two-factor off: {password, code | recovery_code}."""
    ip = _client_ip()
    retry_after = login_throttle.retry_after(ip)
    if retry_after:
        return _throttled_response(retry_after)
    data = _json_body()
    if data is None:
        return _bad_body()
    if not twofa_enabled():
        return _twofa_error("Two-factor authentication is not enabled", 409, "not_enabled")
    if not _password_ok(data.get("password", "")) or \
            not _check_second_factor(data.get("code"), data.get("recovery_code")):
        db.session.rollback()
        login_throttle.record_failure(ip)
        return _twofa_error("Password or authentication code is incorrect")
    login_throttle.record_success(ip)
    SystemConfig.query.filter(SystemConfig.key.in_([
        _KEY_TOTP_SECRET, _KEY_TOTP_PENDING, _KEY_TOTP_LAST_STEP, _KEY_TOTP_RECOVERY,
    ])).delete(synchronize_session=False)
    db.session.commit()
    logger.warning("Two-factor authentication disabled")
    return jsonify({"message": "Two-factor authentication disabled"})


@auth_bp.route("/api/auth/2fa/recovery-codes", methods=["POST"])
def twofa_regenerate_recovery_codes():
    """Protected. Replace the recovery codes: {password, code}.

    Returns the new codes (shown once); the old ones stop working.
    """
    ip = _client_ip()
    retry_after = login_throttle.retry_after(ip)
    if retry_after:
        return _throttled_response(retry_after)
    data = _json_body()
    if data is None:
        return _bad_body()
    if not twofa_enabled():
        return _twofa_error("Two-factor authentication is not enabled", 409, "not_enabled")
    if not _password_ok(data.get("password", "")) or not _check_second_factor(data.get("code")):
        db.session.rollback()
        login_throttle.record_failure(ip)
        return _twofa_error("Password or authentication code is incorrect")
    login_throttle.record_success(ip)
    codes = _store_recovery_codes()
    db.session.commit()
    return jsonify({"recovery_codes": codes})
