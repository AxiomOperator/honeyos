"""DNS honeypot hardening: crash resistance and anti-reflection policy."""

import socket
import struct
import threading
import time

import pytest

from services.connection_throttle import ConnectionThrottler
from services.protocols import dns_honeypot as dns_mod
from services.protocols.dns_honeypot import (
    FLAG_RA,
    FLAG_TC,
    QCLASS_IN,
    QTYPE_A,
    QTYPE_ANY,
    QTYPE_AXFR,
    QTYPE_HINFO,
    QTYPE_IXFR,
    QTYPE_NS,
    QTYPE_TXT,
    DNSHoneypot,
    _build_txt_rdata,
    _encode_name,
    _parse_query,
)
from tests._listener import FakeApp, RecordingProcessor, free_port, free_port_tcp_udp, start, wait_for

EXAMPLE = b"\x07example\x03com\x00"


def _query(name=EXAMPLE, qtype=QTYPE_A, qclass=QCLASS_IN, txn=0x4242,
           qdcount=1, edns=None):
    header = struct.pack("!HHHHHH", txn, 0x0100, qdcount, 0, 0, 1 if edns else 0)
    msg = header + name + struct.pack("!HH", qtype, qclass)
    if edns:
        msg += b"\x00" + struct.pack("!HHIH", 41, edns, 0, 0)
    return msg


def _flags(resp):
    return struct.unpack("!H", resp[2:4])[0]


def _ancount(resp):
    return struct.unpack("!H", resp[6:8])[0]


class TestMalformedNames:
    def test_high_bytes_do_not_raise(self):
        hp = DNSHoneypot(port=0)
        q = _parse_query(_query(name=b"\x01\xff\x00"))
        resp, count = hp._build_response(q, "udp")
        assert resp[12:15] == b"\x01\xff\x00"  # question echoed byte-for-byte
        assert count == 1

    def test_root_name_question_is_valid(self):
        hp = DNSHoneypot(port=0)
        q = _parse_query(_query(name=b"\x00", qtype=QTYPE_NS))
        resp, _ = hp._build_response(q, "udp")
        assert resp[12:17] == b"\x00" + struct.pack("!HH", QTYPE_NS, QCLASS_IN)

    def test_encode_root_name(self):
        assert _encode_name("") == b"\x00"
        assert _encode_name(".") == b"\x00"

    def test_encode_never_raises(self):
        assert _encode_name("�.com")
        assert len(_encode_name("a" * 100)) == 1 + 63 + 1

    def test_question_class_is_echoed(self):
        hp = DNSHoneypot(port=0)
        resp, _ = hp._build_response(_parse_query(_query(qclass=4)), "udp")
        offset = 12 + len(EXAMPLE) + 2
        assert resp[offset:offset + 2] == b"\x00\x04"

    def test_multiple_questions_get_formerr(self):
        hp = DNSHoneypot(port=0)
        resp, count = hp._build_response(_parse_query(_query(qdcount=2)), "udp")
        assert _flags(resp) & 0x000F == 1
        assert count == 0


class TestAntiReflection:
    def test_no_recursion_available(self):
        hp = DNSHoneypot(port=0)
        resp, _ = hp._build_response(_parse_query(_query()), "udp")
        assert not _flags(resp) & FLAG_RA

    @pytest.mark.parametrize("qtype", [QTYPE_AXFR, QTYPE_IXFR])
    def test_zone_transfer_over_udp_is_truncated_and_empty(self, qtype):
        hp = DNSHoneypot(port=0)
        query = _query(name=b"\x00", qtype=qtype)
        resp, count = hp._build_response(_parse_query(query), "udp")
        assert count == 0
        assert _flags(resp) & FLAG_TC
        assert len(resp) <= len(query)

    def test_zone_transfer_over_tcp_still_works(self):
        hp = DNSHoneypot(port=0)
        q = _parse_query(_query(name=_encode_name("corp.local"), qtype=QTYPE_AXFR))
        resp, count = hp._build_response(q, "tcp")
        assert count > 5
        assert not _flags(resp) & FLAG_TC

    def test_any_over_udp_is_minimal(self):
        hp = DNSHoneypot(port=0)
        name = _encode_name("corp.local")
        resp, count = hp._build_response(
            _parse_query(_query(name=name, qtype=QTYPE_ANY)), "udp")
        assert count == 1
        rr = resp[12 + len(name) + 4:]
        assert struct.unpack("!H", rr[2:4])[0] == QTYPE_HINFO

    def test_any_over_tcp_returns_all_records(self):
        hp = DNSHoneypot(port=0)
        resp, count = hp._build_response(
            _parse_query(_query(name=_encode_name("corp.local"), qtype=QTYPE_ANY)), "tcp")
        assert count > 3

    def test_udp_response_respects_512_bytes(self):
        hp = DNSHoneypot(port=0)
        hp._zone["big.corp.local"] = [(QTYPE_TXT, _build_txt_rdata("x" * 700))]
        name = _encode_name("big.corp.local")
        resp, count = hp._build_response(_parse_query(_query(name=name, qtype=QTYPE_TXT)), "udp")
        assert len(resp) <= 512
        assert _flags(resp) & FLAG_TC and count == 0
        # The same answer fits with a large enough EDNS buffer.
        q = _parse_query(_query(name=name, qtype=QTYPE_TXT, edns=4096))
        resp, count = hp._build_response(q, "udp")
        assert count == 1 and len(resp) <= dns_mod.UDP_MAX_SIZE

    def test_amplification_factor_is_bounded(self):
        hp = DNSHoneypot(port=0)
        for qtype in (QTYPE_A, QTYPE_ANY, QTYPE_AXFR, QTYPE_IXFR, QTYPE_TXT, QTYPE_NS):
            query = _query(name=b"\x00", qtype=qtype)
            resp, _ = hp._build_response(_parse_query(query), "udp")
            assert len(resp) <= 2 * len(query) + 32, qtype


class TestRateLimit:
    def test_udp_rate_limited_per_slash24(self):
        hp = DNSHoneypot(port=0)
        msg = _query()
        answered = sum(
            1 for i in range(200)
            if hp._handle_dns_message(msg, (f"198.51.100.{i % 250}", 5353), "udp")
        )
        assert answered <= dns_mod.UDP_BURST + 5
        assert hp.rate_limited > 0
        # A different /24 is unaffected
        assert hp._handle_dns_message(msg, ("203.0.113.7", 5353), "udp")

    def test_tcp_not_rate_limited(self):
        hp = DNSHoneypot(port=0)
        for _ in range(100):
            assert hp._handle_dns_message(_query(), ("198.51.100.1", 5353), "tcp")


def _udp(port, msg, timeout=2):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(msg, ("127.0.0.1", port))
        return s.recvfrom(4096)[0]


class TestLiveListener:
    @pytest.fixture()
    def dns(self):
        processor = RecordingProcessor()
        hp = DNSHoneypot(port=free_port_tcp_udp(), event_processor=processor, app=FakeApp())
        thread = start(hp)
        yield hp, processor
        hp.stop()
        thread.join(3)

    def test_malformed_datagrams_do_not_kill_loop(self, dns):
        hp, _ = dns
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for name in (b"\x01\xff\x00", b"\x00", b"\xc0\x0c", b"\x3f" + b"a" * 10):
                s.sendto(_query(name=name), ("127.0.0.1", hp.port))
            s.sendto(b"\xff" * 3, ("127.0.0.1", hp.port))
        resp = _udp(hp.port, _query())
        assert struct.unpack("!H", resp[:2])[0] == 0x4242

    def test_db_errors_do_not_kill_loop(self):
        hp = DNSHoneypot(port=free_port_tcp_udp(), event_processor=RecordingProcessor(fail=True),
                         app=FakeApp())
        start(hp)
        try:
            for _ in range(2):
                assert _ancount(_udp(hp.port, _query())) == 1
        finally:
            hp.stop()

    def test_axfr_over_udp_refused_but_logged(self, dns):
        hp, processor = dns
        resp = _udp(hp.port, _query(name=b"\x00", qtype=QTYPE_AXFR))
        assert _flags(resp) & FLAG_TC and _ancount(resp) == 0
        event = processor.of_type("dns_zone_transfer")[-1]
        assert event["details"]["transport"] == "udp"
        assert event["details"]["truncated"] is True
        assert event["severity"] == "medium"

    def test_axfr_over_tcp_answered(self, dns):
        hp, processor = dns
        msg = _query(name=_encode_name("corp.local"), qtype=QTYPE_AXFR)
        with socket.create_connection(("127.0.0.1", hp.port), timeout=3) as s:
            s.sendall(struct.pack("!H", len(msg)) + msg)
            length = struct.unpack("!H", s.recv(2))[0]
            body = b""
            while len(body) < length:
                body += s.recv(length - len(body))
        assert _ancount(body) > 5
        assert processor.of_type("dns_zone_transfer")[-1]["severity"] == "high"

    def test_tcp_idle_client_is_dropped(self, dns, monkeypatch):
        hp, _ = dns
        monkeypatch.setattr(dns_mod, "TCP_IDLE_SECONDS", 0.3)
        with socket.create_connection(("127.0.0.1", hp.port), timeout=5) as s:
            assert s.recv(10) == b""

    def test_tcp_uses_throttler(self):
        throttler = ConnectionThrottler()
        hp = DNSHoneypot(port=free_port_tcp_udp(), connection_throttler=throttler)
        start(hp)
        try:
            s = socket.create_connection(("127.0.0.1", hp.port))
            assert wait_for(lambda: throttler.get_global_active() == 1)
            s.close()
            assert wait_for(lambda: throttler.get_global_active() == 0)
        finally:
            hp.stop()

    def test_run_returns_when_nothing_binds(self):
        hp = DNSHoneypot(port=0)
        hp._run_udp = lambda: hp._bind_result("udp", False)
        hp._run_tcp = lambda: hp._bind_result("tcp", False)
        t = threading.Thread(target=hp.run, daemon=True)
        t.start()
        t.join(3)
        assert not t.is_alive()
        assert not hp.bound.is_set()
