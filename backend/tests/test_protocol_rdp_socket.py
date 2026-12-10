"""Socket-level tests for the RDP honeypot: a client written from
MS-RDPBCGR (raw little-endian RSA, 5.3.5.1 key schedule) walks the
Standard RDP Security handshake and its credentials are captured."""

import hashlib
import socket
import struct

import pytest

from services.connection_throttle import ConnectionThrottler
from services.protocols import rdp_honeypot
from services.protocols.rdp_honeypot import RDPHoneypot, _rc4
from tests._listener import RecordingProcessor, free_port, start, wait_for
from tests.test_protocol_rdp import _generate_temp_cert


@pytest.fixture()
def rdp(app, tmp_path, monkeypatch):
    cert = _generate_temp_cert(tmp_path)
    monkeypatch.setattr(rdp_honeypot, "ensure_self_signed_cert", lambda: cert)
    processor = RecordingProcessor()
    throttler = ConnectionThrottler()
    hp = RDPHoneypot(port=free_port(), event_processor=processor, app=app,
                     connection_throttler=throttler)
    start(hp)
    yield hp, processor, throttler
    hp.stop()


def _tpkt(body: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, 4 + len(body)) + body


def _data_pdu(mcs: bytes) -> bytes:
    return _tpkt(b"\x02\xf0\x80" + mcs)


def _read_tpkt(s) -> bytes:
    hdr = b""
    while len(hdr) < 4:
        chunk = s.recv(4 - len(hdr))
        assert chunk, "connection closed"
        hdr += chunk
    n = struct.unpack(">H", hdr[2:4])[0] - 4
    body = b""
    while len(body) < n:
        chunk = s.recv(n - len(body))
        assert chunk, "connection closed"
        body += chunk
    return hdr + body


def _send_data_request(sec: bytes) -> bytes:
    mcs = b"\x64" + struct.pack(">HH", 6, 1003) + b"\x70"
    mcs += struct.pack(">H", len(sec) | 0x8000) + sec
    return _data_pdu(mcs)


def _ts_info(domain: str, user: str, password: str) -> bytes:
    d, u, p = (x.encode("utf-16-le") for x in (domain, user, password))
    head = struct.pack("<IIHHHHH", 0, 0x0010, len(d), len(u), len(p), 0, 0)
    return head + d + b"\0\0" + u + b"\0\0" + p + b"\0\0" + b"\0\0" + b"\0\0"


def _client_encrypt_key(cr: bytes, sr: bytes) -> bytes:
    def salted(s, i):
        return hashlib.md5(s + hashlib.sha1(i + s + cr + sr).digest()).digest()
    pms = cr[:24] + sr[:24]
    ms = salted(pms, b"A") + salted(pms, b"BB") + salted(pms, b"CCC")
    skb = salted(ms, b"X") + salted(ms, b"YY") + salted(ms, b"ZZZ")
    # InitialClientEncryptKey128 = FinalHash(Third128Bits(SessionKeyBlob))
    return hashlib.md5(skb[32:48] + cr + sr).digest()


def test_standard_security_captures_credentials(rdp):
    hp, processor, throttler = rdp
    with socket.create_connection(("127.0.0.1", hp.port), timeout=10) as s:
        # X.224 Connection Request asking for Standard RDP Security only
        cr = (b"\x00\xe0\x00\x00\x00\x00\x00" + b"Cookie: mstshash=bob\r\n"
              + struct.pack("<BBHI", 1, 0, 8, 0))
        cr = bytes([len(cr) - 1]) + cr[1:]
        s.sendall(_tpkt(cr))
        cc = _read_tpkt(s)
        assert struct.unpack_from("<I", cc, 15)[0] == 0  # PROTOCOL_RDP

        # MCS Connect Initial -> Connect Response with SC_SECURITY
        s.sendall(_data_pdu(b"\x7f\x65\x82\x00\x00"))
        resp = _read_tpkt(s)
        sec = resp[resp.index(b"\x02\x0c") + 4:]
        method, level, sr_len, cert_len = struct.unpack_from("<IIII", sec, 0)
        assert (method, sr_len) == (2, 32)
        server_random = sec[16:48]
        cert = sec[48:48 + cert_len]
        e = struct.unpack_from("<I", cert, 32)[0]
        n = int.from_bytes(cert[36:100], "little")

        # Erect Domain, Attach User, Channel Joins
        s.sendall(_data_pdu(b"\x04\x01\x00\x01\x00"))
        s.sendall(_data_pdu(b"\x28"))
        assert _read_tpkt(s)[7] == 0x2E
        for channel in (1007, 1003):
            s.sendall(_data_pdu(b"\x38" + struct.pack(">HH", 6, channel)))
            _read_tpkt(s)

        # Security Exchange: raw RSA over the little-endian client random
        client_random = bytes(range(7, 39))
        c = pow(int.from_bytes(client_random, "little"), e, n)
        blob = c.to_bytes(64, "little") + b"\x00" * 8
        s.sendall(_send_data_request(
            struct.pack("<HHI", 0x0001, 0, len(blob)) + blob))

        # Client Info, RC4-encrypted with the client's encrypt key
        key = _client_encrypt_key(client_random, server_random)
        info = _rc4(key, _ts_info("CORP", "bob", "Winter2026!"))
        s.sendall(_send_data_request(
            struct.pack("<HH", 0x0048, 0) + b"\x00" * 8 + info))

        assert wait_for(lambda: processor.of_type("authentication"))
    details = processor.of_type("authentication")[-1]["details"]
    assert details == {"username": "bob", "password": "Winter2026!", "domain": "CORP"}
    assert wait_for(lambda: throttler.get_global_active() == 0)


def test_stalled_client_is_released(rdp, monkeypatch):
    hp, _, throttler = rdp
    monkeypatch.setattr(rdp_honeypot, "IDLE_SECONDS", 0.3)
    with socket.create_connection(("127.0.0.1", hp.port), timeout=5) as s:
        s.sendall(b"\x03\x00")  # half a TPKT header, then nothing
        assert s.recv(10) == b""
    assert wait_for(lambda: throttler.get_global_active() == 0)
