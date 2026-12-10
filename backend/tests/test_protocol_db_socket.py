"""Socket-level hardening tests for the MySQL and PostgreSQL honeypots."""

import socket
import struct
from unittest.mock import patch

import pytest

from services.connection_throttle import ConnectionThrottler
from services.protocols import mysql_honeypot as my_mod
from services.protocols import postgresql_honeypot as pg_mod
from services.protocols._common import Deadline
from services.protocols.mysql_honeypot import MySQLHoneypot, _build_ok_packet, _read_packet
from services.protocols.postgresql_honeypot import PostgreSQLHoneypot, _read_message
from tests._listener import RecordingProcessor, free_port, start, wait_for


# ---------------------------------------------------------------------------
# MySQL
# ---------------------------------------------------------------------------

def _mysql_packet(seq: int, payload: bytes) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq]) + payload


def _mysql_auth(user=b"root") -> bytes:
    return b"\x00" * 32 + user + b"\x00" + b"\x00"


def _mysql_read(sock) -> tuple[int, bytes]:
    hdr = b""
    while len(hdr) < 4:
        hdr += sock.recv(4 - len(hdr))
    length = struct.unpack("<I", hdr[:3] + b"\x00")[0]
    body = b""
    while len(body) < length:
        body += sock.recv(length - len(body))
    return hdr[3], body


@pytest.fixture()
def mysql(app):
    processor = RecordingProcessor()
    throttler = ConnectionThrottler()
    hp = MySQLHoneypot(port=free_port(), event_processor=processor, app=app,
                       connection_throttler=throttler)
    start(hp)
    yield hp, processor, throttler
    hp.stop()


class TestMySQL:
    def test_oversized_packet_rejected_without_allocation(self):
        a, b = socket.socketpair()
        try:
            b.sendall(b"\xff\xff\xff\x00")  # declares 16 MiB
            assert _read_packet(a, Deadline(5, 5)) is None
        finally:
            a.close()
            b.close()

    def test_sequence_255_does_not_crash(self, mysql):
        hp, processor, _ = mysql
        s = socket.create_connection(("127.0.0.1", hp.port), timeout=5)
        try:
            _mysql_read(s)  # greeting
            s.sendall(_mysql_packet(1, _mysql_auth()))
            _mysql_read(s)  # OK
            s.sendall(_mysql_packet(255, b"\x0e"))  # COM_PING with seq 255
            seq, body = _mysql_read(s)
            assert seq == 0 and body[0] == 0x00
            s.sendall(_mysql_packet(0, b"\x03SELECT 1"))
            _mysql_read(s)
        finally:
            s.close()
        assert wait_for(lambda: processor.of_type("query"))

    def test_ok_packet_wraps_sequence(self):
        assert _build_ok_packet(256)[3] == 0

    def test_connection_ids_are_unique(self, mysql):
        hp, _, _ = mysql
        ids = []
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", hp.port), timeout=5) as s:
                _, greeting = _mysql_read(s)
                nul = greeting.index(b"\x00", 1)
                ids.append(struct.unpack("<I", greeting[nul + 1:nul + 5])[0])
        assert len(set(ids)) == 3

    def test_idle_client_dropped(self, mysql, monkeypatch):
        hp, _, throttler = mysql
        from services.protocols import _common
        monkeypatch.setattr(_common, "IDLE_TIMEOUT_SECONDS", 0.3)
        with socket.create_connection(("127.0.0.1", hp.port), timeout=5) as s:
            _mysql_read(s)
            assert s.recv(10) == b""
        assert wait_for(lambda: throttler.get_global_active() == 0)


# ---------------------------------------------------------------------------
# PostgreSQL
# ---------------------------------------------------------------------------

def _pg_startup(user="postgres") -> bytes:
    body = struct.pack("!I", 196608) + b"user\x00" + user.encode() + b"\x00\x00"
    return struct.pack("!I", len(body) + 4) + body


def _pg_msg(tag: bytes, payload: bytes) -> bytes:
    return tag + struct.pack("!I", len(payload) + 4) + payload


def _pg_read_until(sock, tag: bytes) -> bytes:
    buf = b""
    while True:
        while len(buf) < 5:
            buf += sock.recv(4096)
        t = buf[:1]
        length = struct.unpack("!I", buf[1:5])[0]
        while len(buf) < 1 + length:
            buf += sock.recv(4096)
        msg, buf = buf[:1 + length], buf[1 + length:]
        if t == tag:
            return msg


@pytest.fixture()
def pg(app):
    processor = RecordingProcessor()
    hp = PostgreSQLHoneypot(port=free_port(), event_processor=processor, app=app,
                            connection_throttler=ConnectionThrottler())
    start(hp)
    yield hp, processor
    hp.stop()


class TestPostgreSQL:
    def test_no_internet_lookup(self, monkeypatch):
        monkeypatch.delenv("PUBLIC_IP", raising=False)
        with patch("requests.get") as mock_get:
            PostgreSQLHoneypot(port=0)
        mock_get.assert_not_called()

    def test_oversized_message_rejected(self):
        a, b = socket.socketpair()
        try:
            b.sendall(b"Q" + struct.pack("!I", 200_000_000))
            assert _read_message(a, Deadline(5, 5)) is None
        finally:
            a.close()
            b.close()

    def test_inet_server_addr_is_connected_address(self, pg, monkeypatch):
        hp, processor = pg
        s = socket.create_connection(("127.0.0.1", hp.port), timeout=5)
        try:
            s.sendall(_pg_startup())
            _pg_read_until(s, b"R")
            s.sendall(_pg_msg(b"p", b"secret\x00"))
            _pg_read_until(s, b"Z")
            s.sendall(_pg_msg(b"Q", b"SELECT inet_server_addr()\x00"))
            row = _pg_read_until(s, b"D")
            assert b"127.0.0.1/32" in row
        finally:
            s.close()
        auth = processor.of_type("authentication")[-1]
        assert auth["details"]["password"] == "secret"

    def test_public_ip_override(self, monkeypatch):
        monkeypatch.setenv("PUBLIC_IP", "203.0.113.9")
        hp = PostgreSQLHoneypot(port=0)
        assert hp._configured_ip == "203.0.113.9"
