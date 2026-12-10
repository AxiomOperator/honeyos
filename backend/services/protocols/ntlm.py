"""
NTLMSSP and SPNEGO helpers shared by the SMB and RDP (CredSSP) honeypots.

The server side of an NTLM exchange, just far enough to capture a hash:
read the client's NEGOTIATE, answer with a CHALLENGE (fresh 8-byte server
challenge, target info naming the device persona), read the AUTHENTICATE
and turn its response into a hashcat line -- NetNTLMv2 (mode 5600) or
NetNTLMv1 (mode 5500).  Nothing is ever verified: the caller then refuses
the logon.

All parsing is bounds-checked; malformed input yields empty results, never
an exception.
"""

from __future__ import annotations

import struct
import time

SIGNATURE = b"NTLMSSP\x00"
NEGOTIATE = 1
CHALLENGE = 2
AUTHENTICATE = 3

# Negotiate flags (MS-NLMP 2.2.2.5)
NEGOTIATE_UNICODE = 0x00000001
NEGOTIATE_OEM = 0x00000002
REQUEST_TARGET = 0x00000004
NEGOTIATE_SIGN = 0x00000010
NEGOTIATE_SEAL = 0x00000020
NEGOTIATE_NTLM = 0x00000200
NEGOTIATE_ALWAYS_SIGN = 0x00008000
TARGET_TYPE_DOMAIN = 0x00010000
TARGET_TYPE_SERVER = 0x00020000
NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NEGOTIATE_TARGET_INFO = 0x00800000
NEGOTIATE_VERSION = 0x02000000
NEGOTIATE_128 = 0x20000000
NEGOTIATE_KEY_EXCH = 0x40000000
NEGOTIATE_56 = 0x80000000

# What the SMB honeypot has always sent.
DEFAULT_FLAGS = (
    NEGOTIATE_UNICODE | NEGOTIATE_OEM | REQUEST_TARGET | NEGOTIATE_NTLM
    | NEGOTIATE_ALWAYS_SIGN | NEGOTIATE_EXTENDED_SESSIONSECURITY | NEGOTIATE_TARGET_INFO
)

# Flags a server grants when the client asks for them (CredSSP clients ask
# for signing/sealing and key exchange and refuse a server that drops them).
_ECHOED_FLAGS = (NEGOTIATE_SIGN | NEGOTIATE_SEAL | NEGOTIATE_128 | NEGOTIATE_KEY_EXCH
                 | NEGOTIATE_56)

# AV pair IDs (MS-NLMP 2.2.2.1)
AV_EOL = 0
AV_NB_COMPUTER = 1
AV_NB_DOMAIN = 2
AV_DNS_COMPUTER = 3
AV_DNS_DOMAIN = 4
AV_DNS_TREE = 5
AV_TIMESTAMP = 7

# OIDs (DER content bytes, without tag/length)
OID_SPNEGO = b"\x2b\x06\x01\x05\x05\x02"                      # 1.3.6.1.5.5.2
OID_NTLMSSP = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"     # 1.3.6.1.4.1.311.2.2.10

_EPOCH_AS_FILETIME = 11644473600


def filetime_now() -> int:
    """Current time as a Windows FILETIME (100 ns since 1601)."""
    return int((time.time() + _EPOCH_AS_FILETIME) * 10_000_000)


# ---------------------------------------------------------------------------
# DER / SPNEGO
# ---------------------------------------------------------------------------

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_len(len(content)) + content


def spnego_neg_token_init() -> bytes:
    """GSS-API InitialContextToken carrying a SPNEGO NegTokenInit that
    offers NTLMSSP (RFC 4178 / RFC 2743)."""
    mech_types = der(0x30, der(0x06, OID_NTLMSSP))
    neg_token_init = der(0x30, der(0xA0, mech_types))
    return der(0x60, der(0x06, OID_SPNEGO) + der(0xA0, neg_token_init))


def spnego_neg_token_resp(token: bytes | None, state: int) -> bytes:
    """SPNEGO NegTokenResp: negState (0 completed, 1 incomplete, 2 reject),
    supportedMech, and optional responseToken."""
    fields = der(0xA0, der(0x0A, bytes([state])))
    if state == 1:
        fields += der(0xA1, der(0x06, OID_NTLMSSP))
    if token:
        fields += der(0xA2, der(0x04, token))
    return der(0xA1, der(0x30, fields))


def is_spnego(token: bytes) -> bool:
    """Whether a security token is SPNEGO (GSS initial token or NegTokenResp)
    rather than a bare NTLMSSP message."""
    return bool(token) and not token.startswith(SIGNATURE) and token[0] in (0x60, 0xA0, 0xA1)


# ---------------------------------------------------------------------------
# NTLMSSP
# ---------------------------------------------------------------------------

def message_type(data: bytes) -> int | None:
    """Type of the first NTLMSSP message in *data* (searched), or None."""
    idx = data.find(SIGNATURE)
    if idx < 0 or idx + 12 > len(data):
        return None
    return struct.unpack_from("<I", data, idx + 8)[0]


def negotiate_flags(data: bytes) -> int:
    """Flags of an NTLMSSP NEGOTIATE message in *data*, or 0."""
    idx = data.find(SIGNATURE)
    if idx < 0 or idx + 16 > len(data) or message_type(data) != NEGOTIATE:
        return 0
    return struct.unpack_from("<I", data, idx + 12)[0]


def _av(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


def build_challenge(challenge: bytes, nb_computer: str, nb_domain: str,
                    os_version: tuple[int, int, int] = (10, 0, 17763),
                    dns_computer: str | None = None, dns_domain: str | None = None,
                    flags: int = DEFAULT_FLAGS, client_flags: int = 0) -> bytes:
    """NTLMSSP CHALLENGE (type 2) message.

    *client_flags* (from the NEGOTIATE) adds the signing/sealing/key
    exchange flags the client asked for.  DNS names are included in the
    target info when given (CredSSP clients expect them).
    """
    flags |= client_flags & _ECHOED_FLAGS
    flags |= NEGOTIATE_VERSION
    target_name = nb_domain.encode("utf-16-le")

    info = bytearray()
    info += _av(AV_NB_DOMAIN, nb_domain.encode("utf-16-le"))
    info += _av(AV_NB_COMPUTER, nb_computer.encode("utf-16-le"))
    if dns_domain:
        info += _av(AV_DNS_DOMAIN, dns_domain.encode("utf-16-le"))
    if dns_computer:
        info += _av(AV_DNS_COMPUTER, dns_computer.encode("utf-16-le"))
    if dns_domain:
        info += _av(AV_DNS_TREE, dns_domain.encode("utf-16-le"))
    info += _av(AV_TIMESTAMP, struct.pack("<Q", filetime_now()))
    info += _av(AV_EOL, b"")

    target_name_offset = 56  # header (48) + version (8)
    target_info_offset = target_name_offset + len(target_name)
    major, minor, build = os_version

    msg = bytearray(SIGNATURE)
    msg += struct.pack("<I", CHALLENGE)
    msg += struct.pack("<HHI", len(target_name), len(target_name), target_name_offset)
    msg += struct.pack("<I", flags)
    msg += challenge
    msg += b"\x00" * 8  # reserved
    msg += struct.pack("<HHI", len(info), len(info), target_info_offset)
    msg += struct.pack("<BBHBBBB", major, minor, build, 0, 0, 0, 15)  # VERSION
    msg += target_name
    msg += info
    return bytes(msg)


def parse_authenticate(data: bytes, challenge: bytes | None = None) -> dict:
    """Parse an NTLMSSP AUTHENTICATE (type 3) message found in *data*.

    Returns ``{"domain", "username", "workstation"}`` and, when the server
    *challenge* is given and the client sent an NT response, ``ntlm_version``
    ("NetNTLMv2" / "NetNTLMv1") and ``ntlm_hash`` in hashcat format
    (mode 5600 / 5500).
    """
    creds: dict = {"domain": "", "username": "", "workstation": ""}
    base = data.find(SIGNATURE)
    if base < 0 or base + 52 > len(data):
        return creds

    def field(offset: int) -> bytes:
        length, _, off = struct.unpack_from("<HHI", data, base + offset)
        start = base + off
        if length == 0 or start + length > len(data):
            return b""
        return data[start:start + length]

    try:
        lm = field(12)
        nt = field(20)
        creds["domain"] = field(28).decode("utf-16-le", errors="replace")[:256]
        creds["username"] = field(36).decode("utf-16-le", errors="replace")[:256]
        creds["workstation"] = field(44).decode("utf-16-le", errors="replace")[:256]
    except struct.error:
        return creds

    if challenge and creds["username"] and nt:
        user, dom = creds["username"], creds["domain"]
        if len(nt) > 24:
            creds["ntlm_version"] = "NetNTLMv2"
            creds["ntlm_hash"] = f"{user}::{dom}:{challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}"
        elif len(nt) == 24:
            creds["ntlm_version"] = "NetNTLMv1"
            creds["ntlm_hash"] = f"{user}::{dom}:{lm.hex()}:{nt.hex()}:{challenge.hex()}"
    return creds
