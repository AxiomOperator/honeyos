"""
CredSSP (MS-CSSP) TSRequest encoding for the RDP honeypot's NLA path.

    TSRequest ::= SEQUENCE {
        version     [0] INTEGER,
        negoTokens  [1] NegoData  OPTIONAL,   -- SEQUENCE OF SEQUENCE {
                                              --   negoToken [0] OCTET STRING }
        authInfo    [2] OCTET STRING OPTIONAL,
        pubKeyAuth  [3] OCTET STRING OPTIONAL,
        errorCode   [4] INTEGER OPTIONAL,     -- version 3+
        clientNonce [5] OCTET STRING OPTIONAL -- version 5+
    }

TSRequests travel bare over TLS (no TPKT framing), one DER SEQUENCE each.
Only the subset of DER they use is handled; every length is bounds-checked
and messages over ``MAX_TSREQUEST_BYTES`` are refused.
"""

from __future__ import annotations

import struct

from services.protocols._common import Deadline, recv_exact

MAX_TSREQUEST_BYTES = 16384
MAX_VERSION = 6
STATUS_LOGON_FAILURE = 0xC000006D


class CredSSPError(ValueError):
    """Malformed or oversized TSRequest."""


def _read_len(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise CredSSPError("truncated length")
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    n = first & 0x7F
    if n == 0 or n > 3 or pos + 1 + n > len(data):
        raise CredSSPError("bad length")
    return int.from_bytes(data[pos + 1:pos + 1 + n], "big"), pos + 1 + n


def read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """(tag, value, next position) of the DER element at *pos*."""
    if pos >= len(data):
        raise CredSSPError("truncated element")
    tag = data[pos]
    length, start = _read_len(data, pos + 1)
    end = start + length
    if end > len(data):
        raise CredSSPError("element overruns message")
    return tag, data[start:end], end


def _children(value: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(value):
        tag, v, pos = read_tlv(value, pos)
        out.append((tag, v))
        if len(out) > 16:
            raise CredSSPError("too many elements")
    return out


def _int(value: bytes) -> int:
    """DER INTEGER content (two's complement) as an int."""
    if not value or len(value) > 5:
        raise CredSSPError("bad integer")
    return int.from_bytes(value, "big", signed=True)


def parse_ts_request(data: bytes) -> dict:
    """Decode a TSRequest into ``{"version", "nego_token", "auth_info",
    "pub_key_auth", "error_code", "client_nonce"}`` (absent fields None)."""
    tag, body, _ = read_tlv(data, 0)
    if tag != 0x30:
        raise CredSSPError("not a SEQUENCE")
    out: dict = {"version": None, "nego_token": None, "auth_info": None,
                 "pub_key_auth": None, "error_code": None, "client_nonce": None}
    for ctag, cval in _children(body):
        inner_tag, inner, _ = read_tlv(cval, 0)
        if ctag == 0xA0 and inner_tag == 0x02:
            out["version"] = _int(inner)
        elif ctag == 0xA1 and inner_tag == 0x30:
            # NegoData: first item's negoToken
            items = _children(inner)
            if items and items[0][0] == 0x30:
                ttag, tval, _ = read_tlv(items[0][1], 0)
                if ttag == 0xA0:
                    otag, token, _ = read_tlv(tval, 0)
                    if otag == 0x04:
                        out["nego_token"] = token
        elif ctag == 0xA2 and inner_tag == 0x04:
            out["auth_info"] = inner
        elif ctag == 0xA3 and inner_tag == 0x04:
            out["pub_key_auth"] = inner
        elif ctag == 0xA4 and inner_tag == 0x02:
            out["error_code"] = _int(inner) & 0xFFFFFFFF
        elif ctag == 0xA5 and inner_tag == 0x04:
            out["client_nonce"] = inner
    if out["version"] is None:
        raise CredSSPError("no version")
    return out


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(value: int) -> bytes:
    length = max(1, (value.bit_length() + 8) // 8)
    return _der(0x02, value.to_bytes(length, "big", signed=True))


def build_ts_request(version: int, nego_token: bytes | None = None,
                     error_code: int | None = None) -> bytes:
    """Encode a server TSRequest (negoTokens and/or errorCode)."""
    fields = _der(0xA0, _der_int(version))
    if nego_token is not None:
        item = _der(0x30, _der(0xA0, _der(0x04, nego_token)))
        fields += _der(0xA1, _der(0x30, item))
    if error_code is not None:
        # NTSTATUS as a 32-bit signed INTEGER, the way Windows encodes it.
        fields += _der(0xA4, _der(0x02, struct.pack(">I", error_code & 0xFFFFFFFF)))
    return _der(0x30, fields)


def recv_ts_request(sock, deadline: Deadline) -> bytes | None:
    """Read one DER-framed TSRequest from *sock*; None on EOF.

    Raises CredSSPError for anything that is not a SEQUENCE or is larger
    than ``MAX_TSREQUEST_BYTES``.
    """
    head = recv_exact(sock, 2, deadline)
    if not head:
        return None
    if head[0] != 0x30:
        raise CredSSPError("not a TSRequest")
    if head[1] < 0x80:
        length, lenbytes = head[1], b""
    else:
        n = head[1] & 0x7F
        if n == 0 or n > 2:
            raise CredSSPError("bad length")
        lenbytes = recv_exact(sock, n, deadline)
        if not lenbytes:
            return None
        length = int.from_bytes(lenbytes, "big")
    if length > MAX_TSREQUEST_BYTES:
        raise CredSSPError("TSRequest too large")
    body = recv_exact(sock, length, deadline) if length else b""
    if length and not body:
        return None
    return head + lenbytes + body
