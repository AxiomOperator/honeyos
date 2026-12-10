"""Wire-format tests for the SMB honeypot: SPNEGO/DER structure, dialect
selection, header fields, per-connection challenges and NetNTLM capture."""

import socket
import struct

import pytest

from services.connection_throttle import ConnectionThrottler
from services.protocols.smb_honeypot import (
    _OID_NTLMSSP,
    _OID_SPNEGO,
    SMBHoneypot,
    _spnego_neg_token_resp,
)
from tests._listener import RecordingProcessor, free_port, start, wait_for


# ---------------------------------------------------------------------------
# Minimal strict DER parser
# ---------------------------------------------------------------------------

def der_parse(data: bytes, offset: int = 0):
    """Parse one TLV; returns (tag, content, next_offset).  Raises on any
    inconsistency, so a malformed length is caught."""
    tag = data[offset]
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        assert 1 <= n <= 4
        length = int.from_bytes(data[pos:pos + n], "big")
        assert length >= 0x80, "non-minimal DER length"
        pos += n
    end = pos + length
    assert end <= len(data), "length overruns buffer"
    return tag, data[pos:end], end


def der_children(content: bytes):
    out, pos = [], 0
    while pos < len(content):
        tag, body, pos = der_parse(content, pos)
        out.append((tag, body))
    assert pos == len(content)
    return out


def _hp():
    return SMBHoneypot(port=0, config={"server_name": "FS01", "domain": "CORP"})


class TestSpnego:
    def test_neg_token_init_structure(self):
        token = _hp()._build_spnego_init()
        tag, content, end = der_parse(token)
        assert tag == 0x60 and end == len(token)
        (oid_tag, oid), (ctx_tag, inner) = der_children(content)
        assert (oid_tag, oid) == (0x06, _OID_SPNEGO)
        assert ctx_tag == 0xA0
        [(seq_tag, seq)] = der_children(inner)
        assert seq_tag == 0x30
        [(mt_tag, mech_types)] = der_children(seq)
        assert mt_tag == 0xA0
        [(list_tag, mech_list)] = der_children(mech_types)
        assert list_tag == 0x30
        assert der_children(mech_list) == [(0x06, _OID_NTLMSSP)]

    def test_neg_token_resp_wraps_long_tokens(self):
        token = b"N" * 300  # forces long-form lengths
        resp = _spnego_neg_token_resp(token, state=1)
        tag, content, end = der_parse(resp)
        assert tag == 0xA1 and end == len(resp)
        [(seq_tag, seq)] = der_children(content)
        fields = dict(der_children(seq))
        assert der_children(fields[0xA0]) == [(0x0A, b"\x01")]
        assert der_children(fields[0xA1]) == [(0x06, _OID_NTLMSSP)]
        assert der_children(fields[0xA2]) == [(0x04, token)]


# ---------------------------------------------------------------------------
# SMB1
# ---------------------------------------------------------------------------

def _smb1_negotiate(dialects: list[str]) -> bytes:
    header = bytearray(32)
    header[0:4] = b"\xffSMB"
    header[4] = 0x72
    data = b"".join(b"\x02" + d.encode() + b"\x00" for d in dialects)
    return bytes(header) + b"\x00" + struct.pack("<H", len(data)) + data


class TestSMB1Negotiate:
    def test_selects_nt_lm_index(self):
        hp = _hp()
        req = _smb1_negotiate(["PC NETWORK PROGRAM 1.0", "LANMAN1.0", "NT LM 0.12"])
        resp = hp._handle_smb1(req, ("10.0.0.1", 1), hp._new_ctx(), "SMB1")
        assert resp[32] == 17
        assert struct.unpack_from("<H", resp, 33)[0] == 2

    def test_extended_security_has_server_guid_and_blob(self):
        hp = _hp()
        resp = hp._smb1_negotiate_response(_smb1_negotiate(["NT LM 0.12"]))
        caps = struct.unpack_from("<I", resp, 33 + 19)[0]
        assert caps & 0x80000000  # CAP_EXTENDED_SECURITY
        byte_count = struct.unpack_from("<H", resp, 33 + 34)[0]
        data = resp[33 + 36:]
        assert len(data) == byte_count
        assert data[:16] == hp._server_guid
        tag, _, end = der_parse(data[16:])
        assert tag == 0x60 and end == len(data) - 16

    def test_no_common_dialect(self):
        hp = _hp()
        resp = hp._smb1_negotiate_response(_smb1_negotiate(["LANMAN1.0"]))
        assert struct.unpack_from("<H", resp, 33)[0] == 0xFFFF

    def test_smb2_offered_in_smb1_gets_smb2_response(self):
        hp = _hp()
        resp = hp._handle_smb1(_smb1_negotiate(["NT LM 0.12", "SMB 2.002", "SMB 2.???"]),
                               ("10.0.0.1", 1), hp._new_ctx(), "SMB1")
        assert resp[:4] == b"\xfeSMB"
        assert struct.unpack_from("<H", resp, 64 + 4)[0] == 0x02FF


# ---------------------------------------------------------------------------
# SMB2
# ---------------------------------------------------------------------------

def _smb2_header(command: int, message_id: int = 0, session_id: int = 0) -> bytearray:
    h = bytearray(64)
    h[0:4] = b"\xfeSMB"
    struct.pack_into("<H", h, 4, 64)
    struct.pack_into("<H", h, 12, command)
    struct.pack_into("<Q", h, 24, message_id)
    struct.pack_into("<Q", h, 40, session_id)
    return h


def _smb2_negotiate(dialects: list[int]) -> bytes:
    body = struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0) + b"\x00" * 16 + b"\x00" * 8
    body += b"".join(struct.pack("<H", d) for d in dialects)
    return bytes(_smb2_header(0)) + body


def _smb2_session_setup(token: bytes, message_id: int = 1, session_id: int = 0) -> bytes:
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0)
    return bytes(_smb2_header(1, message_id, session_id)) + body + token


def _ntlm_negotiate() -> bytes:
    return b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", 0x60088215) + b"\x00" * 16


def _ntlm_auth(user="alice", domain="CORP", nt_len=40) -> bytes:
    u, d, w = user.encode("utf-16-le"), domain.encode("utf-16-le"), b"W\x00S\x00"
    lm = b"\x11" * 24
    nt = bytes(range(nt_len))
    off = 64
    fields = []
    data = b""
    for blob in (lm, nt, d, u, w):
        fields.append(struct.pack("<HHI", len(blob), len(blob), off + len(data)))
        data += blob
    msg = (b"NTLMSSP\x00" + struct.pack("<I", 3) + b"".join(fields)
           + struct.pack("<HHI", 0, 0, 0) + struct.pack("<I", 0))
    msg = msg.ljust(off, b"\x00")
    return msg + data


def _spnego_init(ntlm: bytes) -> bytes:
    """Client-side NegTokenInit wrapping an NTLMSSP token."""
    from services.protocols.smb_honeypot import _der
    mech = _der(0xA0, _der(0x30, _der(0x06, _OID_NTLMSSP)))
    tok = _der(0xA2, _der(0x04, ntlm))
    return _der(0x60, _der(0x06, _OID_SPNEGO) + _der(0xA0, _der(0x30, mech + tok)))


class TestSMB2:
    def test_selects_highest_supported_dialect(self):
        hp = _hp()
        resp = hp._smb2_negotiate_response(_smb2_negotiate([0x0202, 0x0210, 0x0300, 0x0311]))
        assert struct.unpack_from("<I", resp, 8)[0] == 0
        assert struct.unpack_from("<H", resp, 64 + 4)[0] == 0x0210

    def test_only_202_offered(self):
        resp = _hp()._smb2_negotiate_response(_smb2_negotiate([0x0202]))
        assert struct.unpack_from("<H", resp, 64 + 4)[0] == 0x0202

    def test_unsupported_dialects_refused(self):
        resp = _hp()._smb2_negotiate_response(_smb2_negotiate([0x0311]))
        assert struct.unpack_from("<I", resp, 8)[0] == 0xC00000BB
        assert struct.unpack_from("<H", resp, 64)[0] == 9  # error body

    def test_security_buffer_offset_points_at_blob(self):
        hp = _hp()
        resp = hp._smb2_negotiate_response(_smb2_negotiate([0x0202]))
        off, length = struct.unpack_from("<HH", resp, 64 + 56)
        assert off == 128 and off + length == len(resp)
        assert der_parse(resp[off:])[0] == 0x60
        assert resp[64 + 8:64 + 24] == hp._server_guid

    def test_session_setup_assigns_session_id_and_wraps_challenge(self):
        hp = _hp()
        ctx = hp._new_ctx()
        resp = hp._handle_smb2(_smb2_session_setup(_spnego_init(_ntlm_negotiate())),
                               ("10.0.0.1", 1), ctx, "SMB2")
        assert struct.unpack_from("<I", resp, 8)[0] == 0xC0000016
        sid = struct.unpack_from("<Q", resp, 40)[0]
        assert sid != 0 and sid == ctx["smb2_session_id"]
        off, length = struct.unpack_from("<HH", resp, 64 + 4)
        assert off == 72 and off + length == len(resp)
        tag, content, _ = der_parse(resp[off:])
        assert tag == 0xA1
        fields = dict(der_children(der_children(content)[0][1]))
        ntlm = der_children(fields[0xA2])[0][1]
        assert ntlm[:8] == b"NTLMSSP\x00"
        assert ntlm[24:32] == ctx["challenge"]

    def test_raw_ntlmssp_gets_raw_challenge(self):
        hp = _hp()
        ctx = hp._new_ctx()
        resp = hp._handle_smb2(_smb2_session_setup(_ntlm_negotiate()), ("10.0.0.1", 1),
                               ctx, "SMB2")
        off, _ = struct.unpack_from("<HH", resp, 64 + 4)
        assert resp[off:off + 8] == b"NTLMSSP\x00"

    def test_challenge_is_per_connection(self):
        hp = _hp()
        assert hp._new_ctx()["challenge"] != hp._new_ctx()["challenge"]

    def test_tree_connect_error_body(self):
        hp = _hp()
        req = bytes(_smb2_header(3)) + b"\x09\x00\x00\x00" + "\\\\FS01\\IPC$".encode("utf-16-le")
        resp = hp._handle_smb2(req, ("10.0.0.1", 1), hp._new_ctx(), "SMB2")
        assert struct.unpack_from("<I", resp, 8)[0] == 0xC00000CC
        assert len(resp) == 64 + 9


class TestNtlmCapture:
    def test_netntlmv2_hash_format(self):
        hp = _hp()
        challenge = bytes.fromhex("0123456789abcdef")
        creds = hp._parse_ntlmssp_auth(b"xx" + _ntlm_auth(), challenge)
        nt = bytes(range(40))
        assert creds["username"] == "alice" and creds["domain"] == "CORP"
        assert creds["ntlm_version"] == "NetNTLMv2"
        assert creds["ntlm_hash"] == (
            f"alice::CORP:0123456789abcdef:{nt[:16].hex()}:{nt[16:].hex()}")

    def test_netntlmv1_hash_format(self):
        creds = _hp()._parse_ntlmssp_auth(_ntlm_auth(nt_len=24), b"\xaa" * 8)
        assert creds["ntlm_version"] == "NetNTLMv1"
        assert creds["ntlm_hash"].endswith(":" + "aa" * 8)

    def test_anonymous_has_no_hash(self):
        creds = _hp()._parse_ntlmssp_auth(_ntlm_auth(user="", nt_len=0), b"\xaa" * 8)
        assert "ntlm_hash" not in creds


# ---------------------------------------------------------------------------
# Live listener
# ---------------------------------------------------------------------------

def _nb(msg: bytes) -> bytes:
    return struct.pack(">I", len(msg)) + msg


def _nb_read(s) -> bytes:
    hdr = b""
    while len(hdr) < 4:
        hdr += s.recv(4 - len(hdr))
    n = struct.unpack(">I", b"\x00" + hdr[1:])[0]
    data = b""
    while len(data) < n:
        data += s.recv(n - len(data))
    return data


@pytest.fixture()
def smb(app):
    processor = RecordingProcessor()
    throttler = ConnectionThrottler()
    hp = SMBHoneypot(port=free_port(), event_processor=processor, app=app,
                     connection_throttler=throttler, config={"domain": "CORP"})
    start(hp)
    yield hp, processor, throttler
    hp.stop()


def test_full_smb2_ntlm_flow_captures_hash(smb):
    hp, processor, throttler = smb
    with socket.create_connection(("127.0.0.1", hp.port), timeout=5) as s:
        s.sendall(_nb(_smb2_negotiate([0x0202, 0x0210])))
        _nb_read(s)
        s.sendall(_nb(_smb2_session_setup(_spnego_init(_ntlm_negotiate()))))
        resp = _nb_read(s)
        sid = struct.unpack_from("<Q", resp, 40)[0]
        off, _ = struct.unpack_from("<HH", resp, 64 + 4)
        challenge_msg = resp[resp.index(b"NTLMSSP\x00", off):]
        server_challenge = challenge_msg[24:32]
        s.sendall(_nb(_smb2_session_setup(_spnego_init(_ntlm_auth()), 2, sid)))
        resp = _nb_read(s)
        assert struct.unpack_from("<I", resp, 8)[0] == 0xC000006D
    assert wait_for(lambda: processor.of_type("authentication"))
    details = processor.of_type("authentication")[-1]["details"]
    assert details["ntlm_hash"].startswith(f"alice::CORP:{server_challenge.hex()}:")
    assert wait_for(lambda: throttler.get_global_active() == 0)


def test_oversized_netbios_length_closes(smb):
    hp, _, _ = smb
    with socket.create_connection(("127.0.0.1", hp.port), timeout=5) as s:
        s.sendall(b"\x00\xff\xff\xff")
        assert s.recv(10) == b""
