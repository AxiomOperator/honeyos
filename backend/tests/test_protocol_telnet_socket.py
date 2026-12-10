"""Socket-level tests for the Telnet honeypot's line handling."""

import socket
import time

import pytest

from services.connection_throttle import ConnectionThrottler
from services.protocols import _common
from services.protocols._common import Deadline
from services.protocols.telnet_honeypot import TelnetHoneypot, TelnetStream
from tests._listener import RecordingProcessor, free_port, recv_until, start, wait_for

IAC, DO, WILL, SB, SE = 255, 253, 251, 250, 240
# Shell prompt of the default (ubuntu-server) persona.
PROMPT = b":~$ "


@pytest.fixture()
def telnet(app):
    processor = RecordingProcessor()
    throttler = ConnectionThrottler()
    # These tests exercise line handling, not the login policy.
    hp = TelnetHoneypot(port=free_port(), config={"auth_policy": "always"},
                        event_processor=processor, app=app,
                        connection_throttler=throttler)
    start(hp)
    yield hp, processor, throttler
    hp.stop()


def _connect(hp):
    s = socket.create_connection(("127.0.0.1", hp.port), timeout=5)
    recv_until(s, b"login: ")
    return s


def _auth(processor):
    """Username and password of the last login attempt."""
    assert wait_for(lambda: processor.of_type("authentication"))
    details = processor.of_type("authentication")[-1]["details"]
    return {"username": details["username"], "password": details["password"]}


class TestLogin:
    def test_crlf_password_captured(self, telnet):
        hp, processor, _ = telnet
        s = _connect(hp)
        s.sendall(b"admin\r\n")
        recv_until(s, b"Password: ")
        s.sendall(b"hunter2\r\n")
        recv_until(s, PROMPT)
        s.close()
        assert _auth(processor) == {"username": "admin", "password": "hunter2"}

    def test_crlf_in_one_segment(self, telnet):
        hp, processor, _ = telnet
        s = _connect(hp)
        s.sendall(b"admin\r\nhunter2\r\nuname\r\n")
        out = recv_until(s, b"Linux")
        s.close()
        assert b"Linux" in out
        assert _auth(processor) == {"username": "admin", "password": "hunter2"}
        commands = [e["details"]["command"] for e in processor.of_type("command")]
        assert commands == ["uname"]

    def test_cr_nul_line_endings(self, telnet):
        hp, processor, _ = telnet
        s = _connect(hp)
        s.sendall(b"root\r\x00")
        recv_until(s, b"Password: ")
        s.sendall(b"toor\r\x00")
        recv_until(s, PROMPT)
        s.sendall(b"id\r\x00")
        recv_until(s, b"uid=0")
        s.close()
        assert _auth(processor) == {"username": "root", "password": "toor"}
        assert [e["details"]["command"] for e in processor.of_type("command")] == ["id"]

    def test_username_sent_immediately_keeps_first_byte(self, telnet):
        hp, processor, _ = telnet
        s = socket.create_connection(("127.0.0.1", hp.port), timeout=5)
        # A bot that sends its credentials without waiting for negotiation.
        s.sendall(b"admin\r\npass\r\n")
        recv_until(s, PROMPT)
        s.close()
        assert _auth(processor) == {"username": "admin", "password": "pass"}

    def test_late_iac_is_stripped_inline(self, telnet):
        hp, processor, _ = telnet
        s = _connect(hp)
        s.sendall(b"ad" + bytes([IAC, WILL, 24]) + b"min"
                  + bytes([IAC, SB, 24, 0]) + b"xterm" + bytes([IAC, SE]) + b"\r\n")
        recv_until(s, b"Password: ")
        s.sendall(b"p" + bytes([IAC, IAC]) + b"w\r\n")
        recv_until(s, PROMPT)
        s.close()
        details = _auth(processor)
        assert details["username"] == "admin"
        assert details["password"] == "p�w"  # escaped 0xFF is data

    def test_eof_before_username_logs_nothing(self, telnet):
        hp, processor, throttler = telnet
        s = _connect(hp)
        s.close()
        assert wait_for(lambda: throttler.get_global_active() == 0)
        assert processor.of_type("authentication") == []


class TestLimits:
    def test_overlong_line_is_capped(self):
        a, b = socket.socketpair()
        try:
            stream = TelnetStream(a, Deadline(5, 5), max_line=8)
            b.sendall(b"A" * 1000 + b"\r\n")
            assert stream.readline(echo=False) == "A" * 8
        finally:
            a.close()
            b.close()

    def test_session_deadline(self, telnet, monkeypatch):
        hp, _, throttler = telnet
        monkeypatch.setattr(_common, "SESSION_MAX_SECONDS", 0.5)
        s = _connect(hp)
        s.settimeout(5)
        end = time.monotonic() + 5
        data = b"x"
        while data and time.monotonic() < end:
            data = s.recv(1024)
        assert data == b""
        s.close()
        assert wait_for(lambda: throttler.get_global_active() == 0)

    def test_db_failure_does_not_kill_session(self, app):
        hp = TelnetHoneypot(port=free_port(), config={"auth_policy": "always"},
                            event_processor=RecordingProcessor(fail=True), app=app)
        start(hp)
        try:
            s = _connect(hp)
            s.sendall(b"a\r\nb\r\nuname\r\n")
            assert b"Linux" in recv_until(s, b"Linux")
            s.close()
        finally:
            hp.stop()
