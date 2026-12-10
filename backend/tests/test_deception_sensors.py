"""Tests for tripwires, port-scan detection and the ICMP / ARP sensor."""

import socket
import struct
import threading
import time

import pytest

from services.protocols import scan_detector
from services.protocols.icmp_sensor import (
    ICMPSensor, SweepDetector, parse_arp_request, parse_icmp_echo,
)
from services.protocols.scan_detector import ScanDetector
from services.protocols.tripwire_honeypot import (
    TripwireHoneypot, parse_port_map, printable, snmp_community,
)


class Recorder:
    def __init__(self):
        self.events = []
        self.got = threading.Event()

    def process_event(self, event):
        self.events.append(event)
        self.got.set()


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# ---------------------------------------------------------------------------
# Port-scan detector
# ---------------------------------------------------------------------------

def _detector(threshold=3, window=60):
    clock = Clock()
    det = ScanDetector(threshold=threshold, window=window, clock=clock)
    rec = Recorder()
    det.configure(event_processor=rec)
    det.synchronous = True
    return det, rec, clock


def test_scan_reported_once_per_window():
    det, rec, clock = _detector()
    det.register_port(2222, 22, "ssh")
    assert det.observe("10.0.0.5", 2222) is None
    assert det.observe("10.0.0.5", 2222) is None  # same port again
    assert det.observe("10.0.0.5", 8080, "http") is None
    event = det.observe("10.0.0.5", 3307, "mysql")
    assert event["event_type"] == "port_scan" and event["severity"] == "high"
    d = event["details"]
    assert d["ports"] == [22, 3307, 8080] and d["port_count"] == 3
    assert d["window_seconds"] == 60 and "ssh" in d["protocols"]
    assert det.observe("10.0.0.5", 4450) is None  # already reported this window
    assert len(rec.events) == 1
    clock.t += 61
    for port in (1, 2, 3):
        det.observe("10.0.0.5", port)
    assert len(rec.events) == 2


def test_slow_scan_below_window_not_reported():
    det, rec, clock = _detector()
    for port in (1, 2, 3, 4):
        det.observe("10.0.0.6", port)
        clock.t += 31
    assert rec.events == []


def test_sources_are_independent_and_bounded(monkeypatch):
    monkeypatch.setattr(scan_detector, "MAX_SOURCES", 10)
    det, rec, _ = _detector()
    for i in range(50):
        det.observe(f"10.0.1.{i}", 1)
        det.observe(f"10.0.1.{i}", 2)
    assert rec.events == []
    assert len(det._hits) <= 10


def test_admit_feeds_detector(monkeypatch):
    seen = []
    monkeypatch.setattr(scan_detector, "observe", lambda ip, port, proto=None: seen.append(
        (ip, port, proto)))
    from services.protocols._common import admit
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    c = socket.create_connection(srv.getsockname())
    conn, addr = srv.accept()
    port = srv.getsockname()[1]
    done = threading.Event()
    admit(conn, addr, "ssh", None, lambda s, a: (s.close(), done.set()))
    done.wait(2)
    c.close()
    srv.close()
    assert seen[0] == ("127.0.0.1", port, "ssh")


# ---------------------------------------------------------------------------
# Tripwire
# ---------------------------------------------------------------------------

def test_parse_port_map():
    assert parse_port_map("135:40135, 1433 ,bad,70000,") == [(135, 40135), (1433, 1433)]
    assert parse_port_map(["161:40161"]) == [(161, 40161)]
    assert parse_port_map("") == []


def test_printable_and_snmp_community():
    assert printable(b"GET /\x00\xff") == "GET /.."
    # SNMPv2c get-request, community "public"
    pkt = bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500")
    assert snmp_community(pkt) == "public"
    assert snmp_community(b"\x30\x05garbage") is None
    assert snmp_community(b"") is None


def _free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def tripwire(monkeypatch):
    monkeypatch.setattr("services.protocols.tripwire_honeypot.FIRST_BYTES_TIMEOUT", 0.5)
    tcp, udp = _free_port(), _free_port(socket.SOCK_DGRAM)
    rec = Recorder()
    hp = TripwireHoneypot(config={"tcp_ports": f"6379:{tcp}", "udp_ports": f"161:{udp}"},
                          event_processor=rec)
    t = threading.Thread(target=hp.run, daemon=True)
    t.start()
    assert hp.bound.wait(5)
    yield hp, rec, tcp, udp
    hp.stop()
    t.join(3)


def test_tripwire_tcp_records_first_bytes(tripwire):
    hp, rec, tcp, _ = tripwire
    with socket.create_connection(("127.0.0.1", tcp)) as c:
        c.sendall(b"PING\r\n")
        c.settimeout(3)
        assert c.recv(10) == b""  # never answers, just closes
    assert rec.got.wait(3)
    ev = rec.events[0]
    assert ev["event_type"] == "tripwire" and ev["destination_port"] == 6379
    d = ev["details"]
    assert d["transport"] == "tcp" and d["service"] == "redis"
    assert d["bytes"] == 6 and d["first_bytes_text"].startswith("PING")
    assert d["first_bytes_hex"] == b"PING\r\n".hex()


def test_tripwire_tcp_silent_connect_recorded(tripwire):
    hp, rec, tcp, _ = tripwire
    socket.create_connection(("127.0.0.1", tcp)).close()
    assert rec.got.wait(3)
    assert rec.events[0]["details"]["bytes"] == 0


def test_tripwire_udp_snmp(tripwire):
    hp, rec, _, udp = tripwire
    pkt = bytes.fromhex("302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(pkt, ("127.0.0.1", udp))
    assert rec.got.wait(3)
    d = rec.events[0]["details"]
    assert d["transport"] == "udp" and d["port"] == 161 and d["snmp_community"] == "public"


def test_tripwire_udp_rate_limited(tripwire):
    hp, rec, _, udp = tripwire
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(20):
            s.sendto(b"x", ("127.0.0.1", udp))
    time.sleep(0.8)
    assert 1 <= len(rec.events) <= 3


def test_tripwire_no_ports_returns():
    hp = TripwireHoneypot(config={"tcp_ports": "x", "udp_ports": "y"})
    hp.tcp_ports = hp.udp_ports = []
    hp.run()
    assert not hp.bound.is_set()


# ---------------------------------------------------------------------------
# ICMP / ARP
# ---------------------------------------------------------------------------

def _ipv4_icmp(src="10.0.0.9", dst="10.0.0.2", icmp_type=8, payload=b"abcd"):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 1, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return ip + bytes([icmp_type, 0, 0, 0, 0, 1, 0, 1]) + payload


def _arp(sender="10.0.0.9", target="10.0.0.20", oper=1):
    eth = b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x09" + b"\x08\x06"
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, oper) + b"\x02\x00\x00\x00\x00\x09" \
        + socket.inet_aton(sender) + b"\x00" * 6 + socket.inet_aton(target)
    return eth + arp


def test_parse_icmp_echo():
    echo = parse_icmp_echo(_ipv4_icmp())
    assert echo == {"source": "10.0.0.9", "target": "10.0.0.2", "ttl": 64, "payload_bytes": 4}
    assert parse_icmp_echo(_ipv4_icmp(icmp_type=0)) is None  # echo reply
    assert parse_icmp_echo(b"\x45\x00") is None


def test_parse_arp_request():
    req = parse_arp_request(_arp())
    assert req == {"source": "10.0.0.9", "target": "10.0.0.20", "mac": "02:00:00:00:00:09"}
    assert parse_arp_request(_arp(oper=2)) is None           # reply
    assert parse_arp_request(_arp(target="10.0.0.9")) is None  # gratuitous
    assert parse_arp_request(_arp(sender="0.0.0.0")) is None   # probe
    assert parse_arp_request(b"\x00" * 20) is None


def test_sweep_detector():
    clock = Clock()
    det = SweepDetector(threshold=5, window=10, ignore=["10.0.0.1"], clock=clock)
    events = [det.observe("10.0.0.9", f"10.0.0.{i}", "aa") for i in range(10, 16)]
    assert events[:4] == [None] * 4
    ev = events[4]
    assert ev["event_type"] == "ping_sweep" and ev["details"]["target_count"] == 5
    assert ev["details"]["targets"][0] == "10.0.0.10"
    assert events[5] is None  # once per window
    assert all(det.observe("10.0.0.1", f"10.0.0.{i}") is None for i in range(50))


def test_icmp_sensor_handlers():
    rec = Recorder()
    sensor = ICMPSensor(config={"threshold": 3, "window": 10}, event_processor=rec)
    ev = sensor.handle_icmp(_ipv4_icmp())
    assert ev["event_type"] == "icmp_probe" and ev["details"]["target"] == "10.0.0.2"
    assert sensor.handle_icmp(_ipv4_icmp()) is None  # rate limited
    for i in range(3):
        sensor.handle_arp(_arp(target=f"10.0.0.{30 + i}"))
    assert [e["event_type"] for e in rec.events] == ["icmp_probe", "ping_sweep"]


def test_icmp_sensor_without_privilege_stays_off(monkeypatch, caplog):
    def denied(*a, **k):
        raise PermissionError("Operation not permitted")
    monkeypatch.setattr("services.protocols.icmp_sensor.socket.socket", denied)
    sensor = ICMPSensor()
    sensor.run()  # returns at once
    assert not sensor.bound.is_set()
    assert "ICMP sensor disabled" in caplog.text


# ---------------------------------------------------------------------------
# Manager registration
# ---------------------------------------------------------------------------

def test_manager_resolves_new_types():
    from services.honeypot_manager import HoneypotManager
    assert HoneypotManager._resolve_class("tripwire") is TripwireHoneypot
    assert HoneypotManager._resolve_class("icmp") is ICMPSensor
