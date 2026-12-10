"""Tests for device personas and their wiring into the honeypots."""

import pytest

from services import persona as personas

IDS = ["ubuntu-server", "synology-nas", "qnap-nas", "windows-file-server", "hp-printer"]
SECTIONS = ["ssh", "telnet", "ftp", "http", "tls", "mysql", "postgresql", "smb", "rdp", "dns"]


@pytest.fixture(autouse=True)
def _no_persona_env(monkeypatch):
    monkeypatch.delenv("PERSONA", raising=False)


def test_list_personas():
    listed = personas.list_personas()
    assert [p["id"] for p in listed] == IDS or sorted(p["id"] for p in listed) == sorted(IDS)
    for p in listed:
        assert set(p) == {"id", "label", "description"}
        assert p["label"] and p["description"]


@pytest.mark.parametrize("pid", IDS)
def test_persona_shape(pid):
    p = personas.get_persona(pid)
    assert p["id"] == pid
    for key in ("hostname", "fqdn", "domain", "netbios_name", "os"):
        assert p[key], key
    for section in SECTIONS:
        assert isinstance(p[section], dict), section
    assert p["ssh"]["version"].startswith("SSH-2.0-")
    assert p["tls"]["cn"]
    blob = repr(p).lower()
    assert "honeyos" not in blob and "honeypot" not in blob


def test_default_is_ubuntu_server(monkeypatch):
    assert personas.get_persona()["id"] == "ubuntu-server"
    monkeypatch.setenv("PERSONA", "hp-printer")
    assert personas.get_persona()["id"] == "hp-printer"


def test_unknown_persona_falls_back():
    assert personas.get_persona("no-such-device")["id"] == "ubuntu-server"


def test_get_persona_returns_copy():
    p = personas.get_persona("synology-nas")
    p["ssh"]["version"] = "mutated"
    assert personas.get_persona("synology-nas")["ssh"]["version"] != "mutated"


def test_explicit_config_overrides_persona():
    section = personas.for_protocol("ssh", {"banner": "SSH-2.0-Custom_1.0"})
    assert section["version"] == "SSH-2.0-Custom_1.0"


def test_legacy_seeded_values_do_not_override():
    section = personas.for_protocol(
        "ssh", {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"},
        persona=personas.get_persona("synology-nas"))
    assert section["version"] == personas.get_persona("synology-nas")["ssh"]["version"]


def test_https_uses_http_section():
    p = personas.get_persona("windows-file-server")
    assert personas.for_protocol("https", persona=p)["server"] == p["http"]["server"]


def test_honeypots_follow_persona(monkeypatch):
    monkeypatch.setenv("PERSONA", "windows-file-server")
    p = personas.get_persona()
    from services.protocols.ftp_honeypot import FTPHoneypot
    from services.protocols.http_honeypot import HTTPHoneypot
    from services.protocols.mysql_honeypot import MySQLHoneypot
    from services.protocols.postgresql_honeypot import PostgreSQLHoneypot
    from services.protocols.smb_honeypot import SMBHoneypot
    from services.protocols.dns_honeypot import DNSHoneypot

    assert HTTPHoneypot(port=0).server_header == p["http"]["server"]
    assert FTPHoneypot(port=0).banner.startswith("220")
    assert MySQLHoneypot(port=0).version == p["mysql"]["version"]
    assert PostgreSQLHoneypot(port=0).persona["version"] == p["postgresql"]["version"]
    smb = SMBHoneypot(port=0)
    assert smb.server_name == p["smb"]["server_name"]
    assert smb.os_version == tuple(p["smb"]["os_version"])
    dns = DNSHoneypot(port=0)
    assert dns.domain == p["dns"]["domain"]


def test_mysql_greeting_carries_version():
    from services.protocols.mysql_honeypot import _build_greeting_packet
    assert b"8.0.36" in _build_greeting_packet(1, "8.0.36")


def test_postgresql_version_platform():
    from services.protocols.postgresql_honeypot import _query_response
    resp, text = _query_response("select version()", version="15.6",
                                 platform="x86_64-windows, compiled by msvc, 64-bit")
    assert b"PostgreSQL 15.6 on x86_64-windows" in resp
