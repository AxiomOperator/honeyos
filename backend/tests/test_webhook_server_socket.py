"""Socket-level tests for the canary webhook listener's hardening."""

import http.client
import socket
from unittest.mock import patch

import pytest

from services import webhook_server
from services.webhook_server import CanaryWebhookServer
from tests._listener import free_port, start


@pytest.fixture()
def server():
    srv = CanaryWebhookServer(port=free_port())
    start(srv)
    yield srv
    srv.stop()


def _raw(port, data, timeout=5):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(data)
        buf = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                return buf
            buf += chunk


def test_idle_client_does_not_block_triggers(server):
    idle = socket.create_connection(("127.0.0.1", server.port))
    try:
        with patch.object(server, "dispatch", return_value=(200, {"status": "ok"})):
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=3)
            conn.request("POST", "/canarytokens/x", body=b"{}")
            assert conn.getresponse().status == 200
    finally:
        idle.close()


def test_negative_content_length_rejected(server):
    resp = _raw(server.port, b"POST /canarytokens/x HTTP/1.0\r\nContent-Length: -1\r\n\r\n")
    assert resp.startswith(b"HTTP/1.0 400")


def test_malformed_content_length_rejected(server):
    resp = _raw(server.port, b"POST /canarytokens/x HTTP/1.0\r\nContent-Length: 1e9\r\n\r\n")
    assert resp.startswith(b"HTTP/1.0 400")


def test_oversized_body_rejected(server):
    resp = _raw(server.port, b"POST /canarytokens/x HTTP/1.0\r\n"
                             b"Content-Length: 999999999\r\n\r\n")
    assert resp.startswith(b"HTTP/1.0 413")


def test_silent_client_times_out():
    srv = CanaryWebhookServer(port=free_port())
    with patch.object(webhook_server, "READ_TIMEOUT_SECONDS", 0.3):
        start(srv)
        try:
            s = socket.create_connection(("127.0.0.1", srv.port))
            s.settimeout(5)
            assert s.recv(10) == b""  # server closed the idle connection
            s.close()
        finally:
            srv.stop()


def test_concurrency_cap_refuses_extra_connections():
    srv = CanaryWebhookServer(port=free_port())
    with patch.object(webhook_server, "MAX_CONCURRENT", 2):
        start(srv)
    try:
        held = [socket.create_connection(("127.0.0.1", srv.port)) for _ in range(2)]
        import time
        time.sleep(0.2)
        extra = socket.create_connection(("127.0.0.1", srv.port))
        extra.settimeout(3)
        assert extra.recv(10) == b""
        extra.close()
        for s in held:
            s.close()
    finally:
        srv.stop()
