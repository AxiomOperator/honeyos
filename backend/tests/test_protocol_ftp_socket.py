"""Socket-level tests for the FTP honeypot's hardening."""

import socket
import time
from unittest.mock import patch

import pytest

from services.connection_throttle import ConnectionThrottler
from services.protocols import _common
from services.protocols import ftp_honeypot as ftp_mod
from services.protocols._common import Deadline, LineReader
from services.protocols.ftp_honeypot import FTPHoneypot, parse_port_arg
from tests._listener import FakeApp, RecordingProcessor, free_port, start, wait_for


@pytest.fixture()
def ftp(app):
    processor = RecordingProcessor()
    throttler = ConnectionThrottler()
    pasv = free_port()
    hp = FTPHoneypot(port=free_port(), event_processor=processor, app=app,
                     connection_throttler=throttler,
                     config={"pasv_port_min": pasv, "pasv_port_max": pasv,
                             # These tests exercise commands, not the login policy.
                             "auth_policy": "always"})
    with patch.object(ftp_mod, "ensure_self_signed_cert", side_effect=OSError("no certs")):
        start(hp)
    yield hp, processor, throttler
    hp.stop()


class Client:
    def __init__(self, port, login=True):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buf = b""
        self.read_line()  # banner
        if login:  # most commands need a login first
            assert self.cmd("USER tester").startswith("331")
            assert self.cmd("PASS tester").startswith("230")

    def read_line(self) -> str:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode()

    def cmd(self, text: str) -> str:
        self.sock.sendall(text.encode() + b"\r\n")
        return self.read_line()

    def close(self):
        self.sock.close()


class TestPortCommand:
    def test_port_to_other_host_refused_and_logged(self, ftp):
        hp, processor, _ = ftp
        c = Client(hp.port)
        try:
            # Bounce attempt: ask the honeypot to connect to 10.0.0.5:7778.
            assert c.cmd("PORT 10,0,0,5,30,98").startswith("500")
            assert c.cmd("LIST").startswith("425")
        finally:
            c.close()
        event = processor.of_type("ftp_bounce_attempt")[-1]
        assert event["severity"] == "high"
        assert event["details"]["target_host"] == "10.0.0.5"
        assert event["details"]["target_port"] == 7778
        assert event["details"]["reason"] == "foreign_host"

    def test_port_to_privileged_port_refused(self, ftp):
        hp, processor, _ = ftp
        c = Client(hp.port)
        try:
            assert c.cmd("PORT 127,0,0,1,0,22").startswith("500")
        finally:
            c.close()
        assert wait_for(lambda: processor.of_type("ftp_bounce_attempt"))
        assert processor.of_type("ftp_bounce_attempt")[-1]["details"]["reason"] == "privileged_port"

    def test_out_of_range_port_is_syntax_error_not_crash(self, ftp):
        hp, _, _ = ftp
        c = Client(hp.port)
        try:
            assert c.cmd("PORT 1,2,3,4,1000,0").startswith("501")
            assert c.cmd("NOOP").startswith("200")
        finally:
            c.close()

    def test_port_to_client_itself_works(self, ftp):
        hp, _, _ = ftp
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        c = Client(hp.port)
        try:
            assert c.cmd(f"PORT 127,0,0,1,{port >> 8},{port & 255}").startswith("200")
            c.sock.sendall(b"NLST\r\n")
            listener.settimeout(5)
            conn, _ = listener.accept()
            data = b""
            while chunk := conn.recv(4096):
                data += chunk
            conn.close()
            assert b"backups" in data
            assert c.read_line().startswith("150")
            assert c.read_line().startswith("226")
        finally:
            c.close()
            listener.close()


def test_parse_port_arg():
    assert parse_port_arg("127,0,0,1,4,1") == ("127.0.0.1", 1025)
    assert parse_port_arg("1,2,3,4,1000,0") is None
    assert parse_port_arg("1,2,3,4,5") is None
    assert parse_port_arg("a,b,c,d,e,f") is None
    assert parse_port_arg("-1,2,3,4,5,6") is None


class TestFraming:
    def test_pipelined_user_and_pass(self, ftp):
        hp, processor, _ = ftp
        c = Client(hp.port, login=False)
        try:
            c.sock.sendall(b"USER alice\r\nPASS s3cret\r\n")
            assert c.read_line().startswith("331")
            assert c.read_line().startswith("230")
        finally:
            c.close()
        # The reply is sent before the event is recorded, so wait for it.
        assert wait_for(lambda: processor.of_type("authentication"))
        auth = processor.of_type("authentication")[-1]
        assert auth["details"]["username"] == "alice"
        assert auth["details"]["password"] == "s3cret"

    def test_command_split_across_segments(self, ftp):
        hp, _, _ = ftp
        c = Client(hp.port)
        try:
            c.sock.sendall(b"NO")
            time.sleep(0.1)
            c.sock.sendall(b"OP\r\n")
            assert c.read_line().startswith("200")
        finally:
            c.close()

    def test_overlong_line_is_truncated_not_buffered(self):
        a, b = socket.socketpair()
        try:
            reader = LineReader(a, Deadline(5, 5), max_line=16)
            b.sendall(b"X" * 100 + b"\r\nNOOP\r\n")
            assert reader.readline() == b"X" * 16
            assert reader.readline() == b"NOOP"
        finally:
            a.close()
            b.close()


class TestDataConnections:
    def test_silent_pasv_upload_does_not_hang(self, ftp):
        hp, _, _ = ftp
        with patch.object(ftp_mod, "DATA_TIMEOUT_SECONDS", 0.3):
            c = Client(hp.port)
            try:
                reply = c.cmd("PASV")
                assert reply.startswith("227")
                nums = reply[reply.index("(") + 1:reply.index(")")].split(",")
                data_port = int(nums[4]) * 256 + int(nums[5])
                c.sock.sendall(b"STOR x\r\n")
                data = socket.create_connection(("127.0.0.1", data_port), timeout=5)
                assert c.read_line().startswith("150")
                # Send nothing on the data connection; the transfer must
                # give up instead of blocking the control thread forever.
                assert c.read_line().startswith("425")
                assert c.cmd("NOOP").startswith("200")
                data.close()
            finally:
                c.close()

    def test_pasv_advertises_connected_address(self, ftp):
        hp, _, _ = ftp
        c = Client(hp.port)
        try:
            reply = c.cmd("PASV")
            assert "(127,0,0,1," in reply
        finally:
            c.close()

    def test_data_connection_from_other_ip_rejected(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        port = server.getsockname()[1]
        intruder = socket.create_connection(("127.0.0.1", port))
        with patch.object(ftp_mod, "DATA_TRANSFER_SECONDS", 0.5):
            with pytest.raises(TimeoutError):
                FTPHoneypot._accept_data(server, expected_ip="192.0.2.1")
        intruder.settimeout(2)
        assert intruder.recv(10) == b""  # dropped
        intruder.close()
        server.close()


class TestLifetime:
    def test_session_deadline_closes_connection(self, ftp, monkeypatch):
        hp, _, throttler = ftp
        monkeypatch.setattr(_common, "SESSION_MAX_SECONDS", 0.5)
        c = Client(hp.port)
        try:
            end = time.monotonic() + 5
            closed = False
            while time.monotonic() < end:
                try:
                    c.cmd("NOOP")
                except (ConnectionError, OSError):
                    closed = True
                    break
                time.sleep(0.1)
            assert closed
        finally:
            c.close()
        assert wait_for(lambda: throttler.get_global_active() == 0)

    def test_event_failures_do_not_kill_session(self, app):
        hp = FTPHoneypot(port=free_port(), event_processor=RecordingProcessor(fail=True), app=app,
                         config={"auth_policy": "always"})
        with patch.object(ftp_mod, "ensure_self_signed_cert", side_effect=OSError):
            start(hp)
        try:
            c = Client(hp.port, login=False)
            c.cmd("USER a")
            assert c.cmd("PASS b").startswith("230")
            assert c.cmd("NOOP").startswith("200")
            c.close()
        finally:
            hp.stop()
