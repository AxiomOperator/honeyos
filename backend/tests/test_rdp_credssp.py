"""CredSSP (NLA) capture in the RDP honeypot.

The TSRequests below were captured from FreeRDP 3.15 (``xfreerdp3 /sec:nla
/u:nlauser /p:Secret-123 /d:WORKGROUP``) against this honeypot: the client's
NEGOTIATE (TSRequest v6, raw NTLMSSP), the server's CHALLENGE, and the
client's AUTHENTICATE with pubKeyAuth and clientNonce.  The NetNTLMv2 line
recorded from them is checked against the password, so the hash is known to
crack.  SPNEGO-wrapped tokens (impacket, Windows' Negotiate package) are
covered with constructed messages.
"""

import hashlib
import hmac
import socket
import ssl
import struct
import threading

import pytest

from services.protocols import credssp, ntlm, rdp_honeypot
from services.protocols.rdp_honeypot import RDPHoneypot
from tests._listener import RecordingProcessor, free_port, start, wait_for

FREERDP_NEGOTIATE = bytes.fromhex(
    "305ba003020106a130302e302ca02a04284e544c4d5353500001000000b78208e2000000"
    "000000000000000000000000000a0067580000000fa52204200f32c57ef3e52570b478a9"
    "3b00e3cab13aa6fda2791ccdf5eeb3dde09f7377c1"
)

FREERDP_SERVER_CHALLENGE = bytes.fromhex(
    "3081f6a003020106a181ee3081eb3081e8a081e50481e24e544c4d535350000200000012"
    "0012003800000037828ae2c58bd97a23cb585c0000000000000000980098004a00000006"
    "01b11d0000000f57004f0052004b00470052004f00550050000200120057004f0052004b"
    "00470052004f0055005000010012005300520056002d0041005000500030003100040014"
    "0063006f00720070002e006c006f00630061006c00030028007300720076002d00610070"
    "007000300031002e0063006f00720070002e006c006f00630061006c000500140063006f"
    "00720070002e006c006f00630061006c0007000800e0ce1ba3ed88dd0100000000"
)

FREERDP_AUTHENTICATE = bytes.fromhex(
    "3082023fa003020106a18201de308201da308201d6a08201d2048201ce4e544c4d535350"
    "0003000000180018009400000012011201ac00000012001200580000000e000e006a0000"
    "001c001c007800000010001000be01000035b288e20a0067580000000fe211f64f029c32"
    "01ba94ac8bd9afc77857004f0052004b00470052004f00550050006e006c006100750073"
    "0065007200660062006300610064003200360064002d0031003000320039003300000000"
    "000000000000000000000000000000000000000000cccccbba72091d1eb93d402a6855ee"
    "380101000000000000e0ce1ba3ed88dd01232d6b6f7813d852000000000200120057004f"
    "0052004b00470052004f0055005000010012005300520056002d00410050005000300031"
    "000400140063006f00720070002e006c006f00630061006c00030028007300720076002d"
    "00610070007000300031002e0063006f00720070002e006c006f00630061006c00050014"
    "0063006f00720070002e006c006f00630061006c0007000800e0ce1ba3ed88dd01060004"
    "00020000000a00100000000000000000000000000000000000090022005400450052004d"
    "005300520056002f003100320037002e0030002e0030002e003100000000000000000000"
    "00000000000000bf239c292780ef2da6594bb3d0c7a0dca33204300100000076118b0330"
    "2167370000000044c039281ba28b01d5a2dfd69f9532970c61cee2cd95e49d7721afdd92"
    "49f908a52204200f32c57ef3e52570b478a93b00e3cab13aa6fda2791ccdf5eeb3dde09f"
    "7377c1"
)

PASSWORD = "Secret-123"


def _md4(msg: bytes) -> bytes:
    """Pure-Python MD4 (OpenSSL 3 may not provide it) for the NT hash."""
    def rol(v, s):
        return ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF
    ml = len(msg) * 8
    msg += b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", ml)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for i in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[i:i + 64])
        aa, bb, cc, dd = a, b, c, d
        for k in range(16):
            f = (b & c) | (~b & d)
            a, b, c, d = d, rol((a + f + x[k]) & 0xFFFFFFFF, (3, 7, 11, 19)[k % 4]), b, c
        for k in range(16):
            g = (b & c) | (b & d) | (c & d)
            idx = (k % 4) * 4 + k // 4
            a, b, c, d = d, rol((a + g + x[idx] + 0x5A827999) & 0xFFFFFFFF,
                                (3, 5, 9, 13)[k % 4]), b, c
        for k in range(16):
            idx = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[k]
            a, b, c, d = d, rol((a + (b ^ c ^ d) + x[idx] + 0x6ED9EBA1) & 0xFFFFFFFF,
                                (3, 9, 11, 15)[k % 4]), b, c
        a, b, c, d = [(p + q) & 0xFFFFFFFF for p, q in zip((a, b, c, d), (aa, bb, cc, dd))]
    return struct.pack("<4I", a, b, c, d)


def _server_challenge() -> bytes:
    token = credssp.parse_ts_request(FREERDP_SERVER_CHALLENGE)["nego_token"]
    i = token.find(ntlm.SIGNATURE)
    return token[i + 24:i + 32]


def _netntlmv2_verifies(line: str, password: str) -> bool:
    user, _, dom, chal, proof, blob = line.split(":")
    v2 = hmac.new(_md4(password.encode("utf-16-le")),
                  (user.upper() + dom).encode("utf-16-le"), hashlib.md5).digest()
    return hmac.new(v2, bytes.fromhex(chal) + bytes.fromhex(blob),
                    hashlib.md5).hexdigest() == proof


# ---------------------------------------------------------------------------
# Codec
# ---------------------------------------------------------------------------

def test_md4_vector():
    assert _md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"


def test_parse_freerdp_ts_requests():
    neg = credssp.parse_ts_request(FREERDP_NEGOTIATE)
    assert neg["version"] == 6
    assert ntlm.message_type(neg["nego_token"]) == ntlm.NEGOTIATE
    assert not ntlm.is_spnego(neg["nego_token"])
    auth = credssp.parse_ts_request(FREERDP_AUTHENTICATE)
    assert ntlm.message_type(auth["nego_token"]) == ntlm.AUTHENTICATE
    assert auth["pub_key_auth"] and auth["client_nonce"]


def test_freerdp_authenticate_gives_crackable_netntlmv2():
    token = credssp.parse_ts_request(FREERDP_AUTHENTICATE)["nego_token"]
    creds = ntlm.parse_authenticate(token, _server_challenge())
    assert creds["username"] == "nlauser" and creds["domain"] == "WORKGROUP"
    assert creds["ntlm_version"] == "NetNTLMv2"
    assert creds["ntlm_hash"].startswith("nlauser::WORKGROUP:")
    assert _netntlmv2_verifies(creds["ntlm_hash"], PASSWORD)
    assert not _netntlmv2_verifies(creds["ntlm_hash"], "wrong")


def test_build_ts_request_round_trip():
    msg = credssp.build_ts_request(6, nego_token=b"NTLMSSP\x00\x02" + b"x" * 300)
    parsed = credssp.parse_ts_request(msg)
    assert parsed["version"] == 6 and parsed["nego_token"].endswith(b"x" * 300)
    err = credssp.parse_ts_request(
        credssp.build_ts_request(6, error_code=credssp.STATUS_LOGON_FAILURE))
    assert err["error_code"] == 0xC000006D and err["nego_token"] is None


@pytest.mark.parametrize("data", [
    b"", b"\x30", b"\x31\x00", b"\x30\x05\xa0\x03\x02\x01",           # truncated
    b"\x30\x84\xff\xff\xff\xff", b"\x30\x03\xa1\x01\x00",              # bad lengths / no version
    b"\x30\x06\xa0\x04\x02\x02\x00",                                    # overrun
])
def test_malformed_ts_requests_rejected(data):
    with pytest.raises(credssp.CredSSPError):
        credssp.parse_ts_request(data)


def test_challenge_names_persona_and_echoes_flags():
    client_flags = ntlm.negotiate_flags(credssp.parse_ts_request(FREERDP_NEGOTIATE)["nego_token"])
    msg = ntlm.build_challenge(b"\x11" * 8, "FS01", "CORP", (10, 0, 17763),
                               dns_computer="fs01.corp.local", dns_domain="corp.local",
                               client_flags=client_flags)
    flags = struct.unpack_from("<I", msg, 20)[0]
    for bit in (ntlm.NEGOTIATE_KEY_EXCH, ntlm.NEGOTIATE_SEAL, ntlm.NEGOTIATE_SIGN):
        if client_flags & bit:
            assert flags & bit
    assert "fs01.corp.local".encode("utf-16-le") in msg
    assert "CORP".encode("utf-16-le") in msg
    assert msg[24:32] == b"\x11" * 8


# ---------------------------------------------------------------------------
# Live listener
# ---------------------------------------------------------------------------

def _x224_cr(protocols: int, user: str = "nlauser") -> bytes:
    body = b"\xe0\x00\x00\x00\x00\x00" + f"Cookie: mstshash={user}\r\n".encode() \
        + struct.pack("<BBHI", 1, 0, 8, protocols)
    x224 = bytes([len(body)]) + body
    return struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224


def _tls_client(sock):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock)


def _read_ts(sock) -> dict:
    sock.settimeout(5)
    buf = b""
    while True:
        chunk = sock.recv(65536)
        assert chunk, "server closed"
        buf += chunk
        try:
            return credssp.parse_ts_request(buf)
        except credssp.CredSSPError:
            continue


@pytest.fixture
def rdp(tmp_path, monkeypatch):
    monkeypatch.setenv("HONEYOS_DATA_DIR", str(tmp_path))
    import importlib
    import utils.tls as tls
    saved = (tls.CERT_DIR, tls.CERT_FILE, tls.KEY_FILE)
    importlib.reload(tls)
    rdp_honeypot.nla_required.clear()
    made = []

    def make(mode="prefer"):
        rec = RecordingProcessor()
        hp = RDPHoneypot(port=free_port(), config={"nla_mode": mode}, event_processor=rec)
        start(hp)
        made.append(hp)
        return hp, rec

    yield make
    for hp in made:
        hp.stop()
    tls.CERT_DIR, tls.CERT_FILE, tls.KEY_FILE = saved
    rdp_honeypot.nla_required.clear()


def _negotiate(hp, protocols=0x0B):
    s = socket.create_connection(("127.0.0.1", hp.port), timeout=5)
    s.sendall(_x224_cr(protocols))
    cc = s.recv(19)
    return s, struct.unpack_from("<I", cc, 15)[0]


def test_nla_exchange_records_hash_and_refuses(rdp):
    hp, rec = rdp("prefer")
    raw, selected = _negotiate(hp)
    assert selected == 0x02  # PROTOCOL_HYBRID
    s = _tls_client(raw)
    s.sendall(FREERDP_NEGOTIATE)
    reply = _read_ts(s)
    token = reply["nego_token"]
    assert reply["version"] == 6 and ntlm.message_type(token) == ntlm.CHALLENGE
    assert not ntlm.is_spnego(token)
    s.sendall(FREERDP_AUTHENTICATE)
    final = _read_ts(s)
    assert final["error_code"] == credssp.STATUS_LOGON_FAILURE
    s.close()
    assert wait_for(lambda: rec.of_type("authentication"))
    d = rec.of_type("authentication")[0]["details"]
    assert d["username"] == "nlauser" and d["auth_method"] == "CredSSP"
    assert d["ntlm_version"] == "NetNTLMv2"
    # The hash is computed against the challenge this connection sent.
    assert d["ntlm_hash"].split(":")[3] == token[24:32].hex()


def test_spnego_wrapped_tokens(rdp):
    """impacket / Windows Negotiate: NTLM inside SPNEGO; replies match."""
    hp, rec = rdp("prefer")
    raw, _ = _negotiate(hp)
    s = _tls_client(raw)
    neg = credssp.parse_ts_request(FREERDP_NEGOTIATE)["nego_token"]
    mech = ntlm.der(0x30, ntlm.der(0x06, ntlm.OID_NTLMSSP))
    init = ntlm.der(0x60, ntlm.der(0x06, ntlm.OID_SPNEGO) + ntlm.der(
        0xA0, ntlm.der(0x30, ntlm.der(0xA0, mech) + ntlm.der(0xA2, ntlm.der(0x04, neg)))))
    s.sendall(credssp.build_ts_request(2, nego_token=init))
    reply = _read_ts(s)
    assert reply["version"] == 2 and ntlm.is_spnego(reply["nego_token"])
    assert ntlm.message_type(reply["nego_token"]) == ntlm.CHALLENGE
    auth = credssp.parse_ts_request(FREERDP_AUTHENTICATE)["nego_token"]
    s.sendall(credssp.build_ts_request(2, nego_token=ntlm.spnego_neg_token_resp(auth, 1)))
    assert wait_for(lambda: rec.of_type("authentication"))
    s.close()
    assert rec.of_type("authentication")[0]["details"]["username"] == "nlauser"


def test_oversized_ts_request_dropped(rdp):
    hp, rec = rdp("prefer")
    raw, _ = _negotiate(hp)
    s = _tls_client(raw)
    s.sendall(b"\x30\x82\xff\xff")
    s.settimeout(5)
    assert s.recv(10) == b""  # closed
    assert not rec.of_type("authentication")


def test_fallback_mode_prefers_tls_then_learns(rdp):
    hp, rec = rdp("fallback")
    # First attempt: TLS selected (client also offered SSL)...
    raw, selected = _negotiate(hp)
    assert selected == 0x01
    raw.close()  # ...which an NLA-only client abandons.
    assert wait_for(lambda: "127.0.0.1" in rdp_honeypot.nla_required)
    raw, selected = _negotiate(hp)
    assert selected == 0x02
    raw.close()


def test_nla_off_and_unoffered(rdp):
    hp, _ = rdp("off")
    raw, selected = _negotiate(hp)
    assert selected == 0x01
    raw.close()
    hp2, _ = rdp("prefer")
    raw, selected = _negotiate(hp2, protocols=0x01)
    assert selected == 0x01
    raw.close()


def test_hybrid_only_client_gets_nla_in_fallback(rdp):
    hp, _ = rdp("fallback")
    raw, selected = _negotiate(hp, protocols=0x02)
    assert selected == 0x02
    raw.close()
