"""Socket-level tests for the HTTP and HTTPS honeypots."""

import http.client
import socket
import ssl
from unittest.mock import patch

import pytest

from services.connection_throttle import ConnectionThrottler
from services.protocols import http_honeypot
from services.protocols.http_honeypot import HTTPHoneypot, apache_error_page
from services.protocols.https_honeypot import HTTPSHoneypot
from tests._listener import FakeApp, RecordingProcessor, free_port, start, wait_for


@pytest.fixture()
def http_server():
    processor = RecordingProcessor()
    throttler = ConnectionThrottler()
    hp = HTTPHoneypot(port=free_port(), event_processor=processor,
                      app=FakeApp(), connection_throttler=throttler)
    with patch("services.protocols.http_honeypot.deception.build_site_for",
               return_value={"/.env": ("SECRET=1\n", "text/plain")}):
        start(hp)
    yield hp, processor, throttler
    hp.stop()


def _conn(hp, timeout=5):
    return http.client.HTTPConnection("127.0.0.1", hp.port, timeout=timeout)


def _raw(hp, data: bytes, timeout=5) -> bytes:
    with socket.create_connection(("127.0.0.1", hp.port), timeout=timeout) as s:
        s.sendall(data)
        buf = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        return buf


class TestConcurrency:
    def test_idle_client_does_not_block_others(self, http_server):
        hp, _, _ = http_server
        idle = socket.create_connection(("127.0.0.1", hp.port))
        try:
            conn = _conn(hp, timeout=3)
            conn.request("GET", "/login")
            resp = conn.getresponse()
            assert resp.status == 200
            assert b"password" in resp.read().lower()  # persona login page
        finally:
            idle.close()

    def test_throttler_slot_released_after_close(self, http_server):
        hp, _, throttler = http_server
        conn = _conn(hp)
        conn.request("GET", "/")
        conn.getresponse().read()
        conn.close()
        assert wait_for(lambda: throttler.get_global_active() == 0)

    def test_connection_lifetime_is_bounded(self, http_server):
        hp, _, throttler = http_server
        with patch.object(http_honeypot, "CONNECTION_MAX_SECONDS", 0.3):
            s = socket.create_connection(("127.0.0.1", hp.port))
            s.settimeout(5)
            # Slow-drip a request line one byte at a time: the watchdog must
            # cut the connection at the deadline regardless.
            s.sendall(b"G")
            assert s.recv(1024) == b""
            s.close()
        assert wait_for(lambda: throttler.get_global_active() == 0)


class TestBodyLimits:
    def test_negative_content_length_rejected(self, http_server):
        hp, _, _ = http_server
        resp = _raw(hp, b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n")
        assert resp.startswith(b"HTTP/1.1 400")

    def test_non_numeric_content_length_rejected(self, http_server):
        hp, _, _ = http_server
        resp = _raw(hp, b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n")
        assert resp.startswith(b"HTTP/1.1 400")

    def test_huge_content_length_is_not_allocated(self, http_server):
        hp, processor, _ = http_server
        body = b"password=" + b"a" * (http_honeypot.MAX_BODY_BYTES + 10)
        resp = _raw(hp, b"POST /login HTTP/1.1\r\nHost: x\r\n"
                        b"Content-Length: 3000000000\r\n\r\n" + body)
        assert resp.startswith(b"HTTP/1.1 413")
        events = processor.of_type("http_request")
        assert events and events[-1]["details"]["body_truncated"] is True
        assert events[-1]["details"]["declared_length"] == 3000000000

    def test_credentials_captured(self, http_server):
        hp, processor, _ = http_server
        conn = _conn(hp)
        conn.request("POST", "/login", body="username=a&password=b",
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert conn.getresponse().status == 200
        event = processor.of_type("http_request")[-1]
        assert event["severity"] == "high"
        assert event["details"]["credential_attempt"] is True


class TestFingerprint:
    def test_http11_with_content_length(self, http_server):
        hp, _, _ = http_server
        conn = _conn(hp)
        conn.request("GET", "/nope")
        resp = conn.getresponse()
        body = resp.read()
        assert resp.version == 11
        assert resp.status == 404
        assert int(resp.getheader("Content-Length")) == len(body)
        assert resp.getheader("Server") == "Apache/2.4.52 (Ubuntu)"
        assert b"Server at 127.0.0.1 Port 80" in body

    def test_keep_alive_serves_multiple_requests(self, http_server):
        hp, _, _ = http_server
        conn = _conn(hp)
        for _ in range(3):
            conn.request("GET", "/login")
            assert conn.getresponse().read()

    def test_head_has_no_body(self, http_server):
        hp, _, _ = http_server
        conn = _conn(hp)
        conn.request("HEAD", "/login")
        resp = conn.getresponse()
        assert resp.status == 200
        assert int(resp.getheader("Content-Length")) > 0
        assert resp.read() == b""

    def test_options_lists_methods(self, http_server):
        hp, _, _ = http_server
        conn = _conn(hp)
        conn.request("OPTIONS", "/")
        resp = conn.getresponse()
        assert resp.status == 200
        assert resp.getheader("Allow") == "GET,POST,OPTIONS,HEAD"

    def test_unknown_method_gets_apache_page(self, http_server):
        hp, processor, _ = http_server
        resp = _raw(hp, b"FOO / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert resp.startswith(b"HTTP/1.1 501")
        assert b"Error code explanation" not in resp
        assert b"<title>501 Not Implemented</title>" in resp
        assert processor.of_type("http_request")[-1]["details"]["method"] == "FOO"

    def test_malformed_request_gets_apache_page(self, http_server):
        hp, _, _ = http_server
        resp = _raw(hp, b"garbage\r\n\r\n")
        assert b"400" in resp.split(b"\r\n", 1)[0]
        assert b"Error code explanation" not in resp

    def test_bait_with_query_string(self, http_server):
        hp, processor, _ = http_server
        conn = _conn(hp)
        conn.request("GET", "/.env?x=1")
        resp = conn.getresponse()
        assert resp.status == 200 and resp.read() == b"SECRET=1\n"
        assert processor.of_type("http_request")[-1]["severity"] == "high"


class TestEventErrors:
    def test_db_failure_does_not_break_response(self):
        hp = HTTPHoneypot(port=free_port(), event_processor=RecordingProcessor(fail=True),
                          app=FakeApp())
        with patch("services.protocols.http_honeypot.deception.build_site_for",
                   return_value={}):
            start(hp)
        try:
            conn = _conn(hp)
            conn.request("GET", "/login")
            assert conn.getresponse().status == 200
        finally:
            hp.stop()


def test_apache_error_page_escapes_host():
    page = apache_error_page(404, "<script>", 80)
    assert "<script>" not in page and "&lt;script&gt;" in page


class TestHTTPS:
    @pytest.fixture()
    def https_server(self, tmp_path):
        import utils.tls as tls
        with patch.object(tls, "CERT_DIR", str(tmp_path)), \
             patch.object(tls, "CERT_FILE", str(tmp_path / "c.pem")), \
             patch.object(tls, "KEY_FILE", str(tmp_path / "k.pem")), \
             patch("services.protocols.http_honeypot.deception.build_site_for",
                   return_value={}):
            hp = HTTPSHoneypot(port=free_port(), event_processor=RecordingProcessor(),
                               app=FakeApp(), connection_throttler=ConnectionThrottler())
            start(hp)
        yield hp
        hp.stop()

    def test_silent_tcp_client_does_not_block_tls_clients(self, https_server):
        hp = https_server
        silent = socket.create_connection(("127.0.0.1", hp.port))
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection("127.0.0.1", hp.port, timeout=3, context=ctx)
            conn.request("GET", "/login")
            resp = conn.getresponse()
            assert resp.status == 200
            assert hp.event_processor.of_type("http_request")[-1]["protocol"] == "https"
        finally:
            silent.close()

    def test_tls_handshake_timeout_releases_slot(self, https_server):
        hp = https_server
        with patch.object(http_honeypot, "TLS_HANDSHAKE_TIMEOUT", 0.2):
            s = socket.create_connection(("127.0.0.1", hp.port))
            s.settimeout(5)
            assert s.recv(10) == b""
            s.close()
        assert wait_for(lambda: hp.connection_throttler.get_global_active() == 0)
