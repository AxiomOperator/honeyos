"""
Shared test fixtures for HoneyOS backend tests.
"""

import os
import sys

# Ensure the backend directory is on sys.path so imports work like production.
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import secrets

import pytest
from flask import Flask
from werkzeug.security import generate_password_hash

from models import AuthSession, SystemConfig, db


TEST_SETUP_TOKEN = "test-setup-token"
ADMIN_PASSWORD = "admin-test-password"


class TestConfig:
    """Minimal config for test runs -- in-memory SQLite, no port binding."""

    SECRET_KEY = "test-secret"
    DEBUG = False
    READ_ONLY = False
    READ_ONLY_PASSWORD = ""
    SETUP_TOKEN = TEST_SETUP_TOKEN
    CORS_ORIGINS = ""
    FRONTEND_PORT = 7777
    DATABASE_URL = "sqlite://"
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS: dict = {}
    GEOIP_ENABLED = False
    ALERT_COOLDOWN_SECONDS = 300
    THROTTLE_EVENT_THRESHOLD = 5
    THROTTLE_BLOCK_SECONDS = 60
    MAX_CONNECTIONS_PER_IP = 3
    MAX_TOTAL_CONNECTIONS = 200
    LOG_LEVEL = "WARNING"
    SESSION_TIMEOUT_HOURS = 168
    ABUSECH_API_KEY = ""
    CENSYS_API_TOKEN = ""
    PUBLIC_IP = ""

    # Honeypot ports (never actually bound in tests)
    SSH_HONEYPOT_PORT = 2222
    HTTP_HONEYPOT_PORT = 8080
    HTTPS_HONEYPOT_PORT = 8443
    TELNET_HONEYPOT_PORT = 2323
    FTP_HONEYPOT_PORT = 2121
    MYSQL_HONEYPOT_PORT = 3307
    POSTGRESQL_HONEYPOT_PORT = 5433
    DNS_HONEYPOT_PORT = 5353
    SMB_HONEYPOT_PORT = 4450
    RDP_HONEYPOT_PORT = 3390

    HONEYPOT_ENABLED: dict[str, bool] = {
        p: False for p in (
            "ssh", "http", "https", "telnet", "ftp",
            "mysql", "postgresql", "dns", "smb", "rdp",
        )
    }

    EXTERNAL_PORT: dict[str, int] = {
        "ssh": 22, "http": 80, "https": 443, "telnet": 23,
        "ftp": 21, "mysql": 3306, "postgresql": 5432, "dns": 53,
        "smb": 445, "rdp": 3389,
    }

    # SMTP / Slack (unused in tests)
    SMTP_HOST = ""
    SMTP_PORT = 587
    SMTP_USERNAME = ""
    SMTP_PASSWORD = ""
    SMTP_USE_TLS = False
    SMTP_FROM_ADDRESS = "test@localhost"
    SLACK_WEBHOOK_URL = ""


def _create_test_app(config_class=TestConfig) -> Flask:
    """Build the real application (blueprints, auth/CORS/read-only guards,
    migrations, seeding) without starting any listener or background
    thread."""
    from app import create_app

    return create_app(config_class, start_services=False)


@pytest.fixture(scope="session")
def app():
    """Session-scoped Flask application for tests."""
    application = _create_test_app()
    with application.app_context():
        # create_app seeded defaults; start every test from empty tables.
        db.drop_all()
        db.create_all()
    yield application


@pytest.fixture(autouse=True)
def db_session(app):
    """Per-test database isolation: create tables, yield, then drop."""
    with app.app_context():
        db.create_all()
        yield db.session
        db.session.remove()
        db.drop_all()
        db.create_all()


@pytest.fixture(autouse=True)
def _reset_login_throttle():
    from api.auth import login_throttle

    login_throttle.reset()
    yield
    login_throttle.reset()


@pytest.fixture(autouse=True)
def _reset_app_config(app):
    """Undo per-test changes to app.config (e.g. READ_ONLY)."""
    saved = dict(app.config)
    yield
    app.config.clear()
    app.config.update(saved)


@pytest.fixture(scope="session")
def admin_password_hash() -> str:
    """Hash ADMIN_PASSWORD once: password hashing is deliberately slow."""
    return generate_password_hash(ADMIN_PASSWORD)


def create_admin(app, password_hash: str) -> str:
    """Configure the admin password and return a valid session token."""
    from api.auth import hash_token

    token = secrets.token_hex(32)
    with app.app_context():
        db.session.add(SystemConfig(
            key="admin_password_hash", value=password_hash,
            description="", config_type="string",
        ))
        db.session.add(AuthSession(token=hash_token(token)))
        db.session.commit()
    return token


@pytest.fixture()
def client(app, admin_password_hash):
    """Flask test client logged in as the admin."""
    from api.auth import SESSION_COOKIE_NAME

    token = create_admin(app, admin_password_hash)
    test_client = app.test_client()
    test_client.set_cookie(SESSION_COOKIE_NAME, token)
    return test_client


@pytest.fixture()
def anon_client(app):
    """Flask test client for a fresh install: no admin, no session."""
    return app.test_client()
