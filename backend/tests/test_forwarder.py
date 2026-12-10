"""Tests for event forwarding (syslog / CEF / HTTP) and the integrations API."""

import json
import socket
import threading
import time
from unittest.mock import MagicMock

import pytest

from config import Config
from services import forwarder as fwd
from services.event_processor import EventProcessor

EVENT = {
    "id": "e1", "event_type": "authentication", "protocol": "ssh",
    "source_ip": "10.0.0.5", "source_port": 50000, "destination_port": 22,
    "timestamp": "2026-12-10T10:00:00Z", "severity": "high",
    "details": {"username": "root", "password": "p|w=x\nz"},
    "user_agent": None, "is_internal": True, "incident_id": "inc1", "sensor_id": None,
}


def _wait(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


@pytest.fixture(autouse=True)
def _clean_forwarder():
    yield
    fwd.forwarder.stop()
    with fwd._sinks_lock:
        fwd._sinks.clear()


class TestFormats:
    def test_rfc5424(self):
        line = fwd.format_rfc5424(EVENT, facility=16, hostname="nas01")
        assert line.startswith("<131>1 2026-12-10T10:00:00Z nas01 honeyos - authentication [honeyos@32473 ")
        assert 'src="10.0.0.5"' in line and 'incident="inc1"' in line and 'internal="true"' in line
        assert 'sensor=' not in line  # empty fields omitted
        msg = line.split("] ", 1)[1]
        assert json.loads(msg)["id"] == "e1"

    def test_rfc5424_escapes_structured_data(self):
        line = fwd.format_rfc5424(dict(EVENT, incident_id='a"b]c\\'), hostname="h")
        assert 'incident="a\\"b\\]c\\\\"' in line

    def test_msgid_is_safe_token(self):
        line = fwd.format_rfc5424(dict(EVENT, event_type="bad type!\n"), hostname="h")
        assert " bad_type__ [" in line

    def test_cef(self):
        record = fwd.format_cef(EVENT)
        # Seven header fields; the extension may itself contain "|" (CEF
        # does not escape pipes in extension values).
        parts = record.split("|", 7)
        ext = parts[7]
        assert parts[:3] == ["CEF:0", "HoneyOS", "HoneyOS"]
        assert parts[4] == "authentication" and parts[6] == "8"
        assert "src=10.0.0.5" in ext and "dpt=22" in ext and "suser=root" in ext
        assert "cs1Label=incidentId cs1=inc1" in ext
        # extension escaping: = and newlines in values
        assert "\\=" in ext and "\\n" in ext and "\n" not in record

    def test_cef_header_escaping(self):
        record = fwd.format_cef(dict(EVENT, event_type="a|b"))
        assert "a\\|b" in record

    def test_cef_inside_syslog(self):
        line = fwd.format_syslog(EVENT, "cef", 16)
        assert line.startswith("<131>1 ") and "CEF:0|HoneyOS|" in line


class TestOutputs:
    def test_udp_syslog_end_to_end(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        port = server.getsockname()[1]
        out = fwd.SyslogOutput({"host": "127.0.0.1", "port": port, "protocol": "udp",
                                "format": "rfc5424"}, 100, 10)
        out.start()
        try:
            out.put(EVENT)
            data, _ = server.recvfrom(65535)
            assert data.startswith(b"<131>1 ")
            assert _wait(lambda: out.sent == 1)
        finally:
            out.stop()
            server.close()

    def test_tcp_syslog_uses_octet_counting(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(5)
        port = server.getsockname()[1]
        received = bytearray()

        def accept():
            conn, _ = server.accept()
            conn.settimeout(5)
            try:
                while True:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    received.extend(chunk)
            except OSError:
                pass
            finally:
                conn.close()

        t = threading.Thread(target=accept, daemon=True)
        t.start()
        out = fwd.SyslogOutput({"host": "127.0.0.1", "port": port, "protocol": "tcp",
                                "format": "cef"}, 100, 10)
        out.start()
        try:
            out.put(EVENT)
            out.put(dict(EVENT, id="e2"))
            assert _wait(lambda: out.sent == 2)
        finally:
            out.stop()
            t.join(5)
            server.close()
        # Two frames: "<len> <msg>" each.
        frames, buf = [], bytes(received)
        while buf:
            length, rest = buf.split(b" ", 1)
            frames.append(rest[: int(length)])
            buf = rest[int(length):]
        assert len(frames) == 2 and all(b"CEF:0|HoneyOS" in f for f in frames)

    def test_http_batches_json_lines(self):
        out = fwd.HttpOutput({"url": "https://siem.example/in", "headers": {"Authorization": "Splunk x"}},
                             100, 50)
        resp = MagicMock(status_code=200)
        out._session.post = MagicMock(return_value=resp)
        out.send_batch([EVENT, dict(EVENT, id="e2")])
        kwargs = out._session.post.call_args.kwargs
        lines = kwargs["data"].decode().strip().split("\n")
        assert [json.loads(line)["id"] for line in lines] == ["e1", "e2"]
        assert kwargs["headers"]["Content-Type"] == "application/x-ndjson"
        assert kwargs["headers"]["Authorization"] == "Splunk x"
        assert kwargs["timeout"] == 10 and kwargs["verify"] is True

    def test_http_error_status_raises(self):
        out = fwd.HttpOutput({"url": "https://siem.example/in"}, 100, 50)
        out._session.post = MagicMock(return_value=MagicMock(status_code=503))
        with pytest.raises(RuntimeError):
            out.send_batch([EVENT])

    def test_queue_drops_oldest_when_full(self):
        out = fwd.HttpOutput({"url": "https://x"}, 3, 10)
        for i in range(5):
            out.put(dict(EVENT, id=f"e{i}"))
        assert [e["id"] for e in out.queue] == ["e2", "e3", "e4"]
        assert out.stats()["dropped"] == 2

    def test_retries_until_success_without_losing_the_batch(self, monkeypatch):
        monkeypatch.setattr(fwd, "MAX_BACKOFF", 0.05)
        out = fwd.HttpOutput({"url": "https://x"}, 100, 10)
        calls = []

        def post(*a, **k):
            calls.append(k["data"])
            return MagicMock(status_code=500 if len(calls) < 3 else 200)

        out._session.post = post
        orig_run_wait = out._stop.wait
        out._stop.wait = lambda t: orig_run_wait(0.01)
        out.start()
        try:
            out.put(EVENT)
            assert _wait(lambda: out.sent == 1)
        finally:
            out.stop()
        assert len(calls) == 3 and len(set(calls)) == 1
        assert out.stats()["failures"] == 2 and out.stats()["last_error"] is None


class TestConfig:
    def test_env_defaults(self, monkeypatch):
        monkeypatch.setattr(Config, "FORWARD_SYSLOG_HOST", "siem.lan")
        monkeypatch.setattr(Config, "FORWARD_HTTP_HEADERS", '{"X-Token": "abc"}')
        cfg = fwd.env_config()
        assert cfg["syslog"]["enabled"] and cfg["syslog"]["host"] == "siem.lan"
        assert cfg["http"]["enabled"] is False
        assert cfg["http"]["headers"] == {"X-Token": "abc"}

    def test_bad_env_headers_ignored(self, monkeypatch):
        monkeypatch.setattr(Config, "FORWARD_HTTP_HEADERS", "not json")
        assert fwd.env_config()["http"]["headers"] == {}

    @pytest.mark.parametrize("cfg,message", [
        ({"syslog": {"enabled": True}}, "syslog.host"),
        ({"syslog": {"enabled": True, "host": "h", "port": 70000}}, "port"),
        ({"syslog": {"enabled": True, "host": "h", "protocol": "smoke"}}, "protocol"),
        ({"syslog": {"enabled": True, "host": "h", "format": "xml"}}, "format"),
        ({"http": {"enabled": True, "url": "ftp://x"}}, "http.url"),
        ({"http": {"headers": {"A": "b\r\nInjected: 1"}}}, "header"),
        ({"batch_size": 0}, "batch_size"),
    ])
    def test_validation(self, cfg, message):
        with pytest.raises(fwd.ConfigError, match=message):
            fwd.validate_config(cfg)

    def test_sinks_and_configure(self):
        fwd.forwarder.configure(fwd.validate_config(
            {"http": {"enabled": True, "url": "https://x"}}))
        assert fwd.has_sinks() and set(fwd.forwarder.outputs) == {"http"}
        out = fwd.forwarder.outputs["http"]
        out._stop.set()  # keep the event queued for inspection
        fwd.publish(EVENT)
        assert out.queue[-1]["id"] == "e1"
        fwd.forwarder.stop()
        assert not fwd.has_sinks()

    def test_publish_survives_a_bad_sink(self):
        seen = []
        fwd.register_sink(lambda e: 1 / 0)
        fwd.register_sink(seen.append)
        fwd.publish(EVENT)
        assert seen == [EVENT]

    def test_processor_publishes_stored_events(self, app):
        seen = []
        fwd.register_sink(seen.append)
        with app.app_context():
            e = EventProcessor().process_event({
                "event_type": "connection", "protocol": "ssh", "source_ip": "10.0.0.1",
                "destination_port": 22})
        assert seen and seen[0]["id"] == e.id and seen[0]["incident_id"] == e.incident_id


class TestIntegrationsApi:
    def test_get_defaults(self, client):
        data = client.get("/api/integrations/forwarding").get_json()
        assert data["config"]["syslog"]["enabled"] is False
        assert data["saved_in_dashboard"] is False
        assert "cef" in data["options"]["syslog_formats"]
        overview = client.get("/api/integrations").get_json()
        assert overview["sensor"]["mode"] == "standalone"

    def test_put_masks_and_keeps_secrets(self, client, app):
        resp = client.put("/api/integrations/forwarding", json={
            "http": {"enabled": True, "url": "https://siem.example/collect?token=abc",
                     "headers": {"Authorization": "Bearer s3cret"}},
        })
        assert resp.status_code == 200
        body = resp.get_json()
        http = body["config"]["http"]
        assert "abc" not in http["url"] and "s3cret" not in json.dumps(body)
        assert body["active_outputs"] == ["http"] and body["saved_in_dashboard"] is True

        # Echo the masked values back while changing something else.
        resp = client.put("/api/integrations/forwarding", json={"http": {**http, "verify_tls": False}})
        assert resp.status_code == 200
        with app.app_context():
            stored = fwd.stored_config()
        assert stored["http"]["url"] == "https://siem.example/collect?token=abc"
        assert stored["http"]["headers"] == {"Authorization": "Bearer s3cret"}
        assert stored["http"]["verify_tls"] is False

    def test_put_validation(self, client):
        resp = client.put("/api/integrations/forwarding", json={"syslog": {"enabled": True}})
        assert resp.status_code == 400 and "host" in resp.get_json()["message"]
        assert client.put("/api/integrations/forwarding", json={"syslog": "x"}).status_code == 400
        assert client.put("/api/integrations/forwarding", data="x",
                          content_type="application/json").status_code == 400

    def test_test_endpoint(self, client):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        port = server.getsockname()[1]
        try:
            resp = client.post("/api/integrations/forwarding/test", json={
                "config": {"syslog": {"enabled": True, "host": "127.0.0.1", "port": port}}})
            assert resp.get_json() == {"results": {"syslog": {"ok": True, "error": None}}}
            data, _ = server.recvfrom(65535)
            assert b"HoneyOS forwarding test" in data
        finally:
            server.close()
        assert client.post("/api/integrations/forwarding/test", json={}).status_code == 400
        assert client.post("/api/integrations/forwarding/test", json={"output": "smtp"}).status_code == 400

    def test_requires_auth(self, anon_client):
        assert anon_client.get("/api/integrations").status_code == 401
