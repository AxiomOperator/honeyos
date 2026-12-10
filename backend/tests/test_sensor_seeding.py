"""Seeding of the tripwire / ICMP sensors and persona-driven configs."""

import json

from config import Config


def _seed(app):
    from app import _seed_defaults
    from models import Honeypot
    with app.app_context():
        _seed_defaults()
        return {h.protocol: (h.port, h.enabled, json.loads(h.config or "{}"))
                for h in Honeypot.query.all()}


def test_sensors_seeded(app, monkeypatch):
    monkeypatch.setattr(Config, "HONEYPOT_ENABLED",
                        {**Config.HONEYPOT_ENABLED, "tripwire": True, "icmp": False})
    rows = _seed(app)
    assert rows["tripwire"][0] == 40135 and rows["tripwire"][1] is True
    assert rows["icmp"][0] == 0 and rows["icmp"][1] is False


def test_banners_not_seeded(app):
    rows = _seed(app)
    for protocol in ("ssh", "http", "telnet", "ftp", "mysql", "postgresql", "dns", "smb", "rdp"):
        assert rows[protocol][2] == {}, protocol


def test_env_port_moves_existing_row(app, monkeypatch):
    _seed(app)
    monkeypatch.setenv("SSH_HONEYPOT_PORT", "22")
    monkeypatch.setattr(Config, "SSH_HONEYPOT_PORT", 22)
    rows = _seed(app)
    assert rows["ssh"][0] == 22


def test_env_port_conflict_left_alone(app, monkeypatch):
    _seed(app)
    http_port = Config.HTTP_HONEYPOT_PORT
    monkeypatch.setenv("SSH_HONEYPOT_PORT", str(http_port))
    monkeypatch.setattr(Config, "SSH_HONEYPOT_PORT", http_port)
    rows = _seed(app)
    assert rows["ssh"][0] != http_port and rows["http"][0] == http_port
