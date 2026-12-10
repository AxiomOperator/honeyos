"""RDP connection sequence against byte layouts captured from a real client.

The two PDUs below were captured from FreeRDP 3.15 (``xfreerdp3 /sec:tls
/u:tlsuser /p:Secret-123 /d:WORKGROUP``) talking to this honeypot: its MCS
Connect Initial (requesting the rdpdr, rdpsnd, cliprdr and drdynvc channels)
and its Client Info PDU sent over TLS.  The checks on the server's GCC
Conference Create Response follow FreeRDP's own parser
(gcc_read_conference_create_response), which rejected the earlier, malformed
response, so the client never sent its credentials.
"""

import struct

from services.protocols.rdp_honeypot import (
    _build_mcs_connect_response, _generate_rsa_512, _parse_client_channel_count,
    _parse_client_info_tls, _parse_mcs_connect_initial,
)

FREERDP_CONNECT_INITIAL = bytes.fromhex(
    "030001c302f0807f658201b70401010401010101ff301a02012202010202010002010102"
    "0100020101020300ffff0201023019020101020101020101020101020100020101020204"
    "200201023020020300ffff020300fc17020300ffff020101020100020101020300ffff02"
    "010204820151000500147c00018148000800100001c00044756361813a01c0ea00040008"
    "000004000301ca03aa00000000bb470000660062006300610064003200360064002d0031"
    "0030003200390033000000000004000000000000000c0000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000001ca01000000000018000f00b2050000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000070001000000e8030000e80300"
    "000000640000006400000004c00c00150000000000000002c00c00000000000000000003"
    "c03800040000007264706472000000000080c0726470736e640000000000c0636c697072"
    "6472000000a0c0647264796e766300000080c0"
)

FREERDP_CLIENT_INFO_TLS = bytes.fromhex(
    "0300017302f08064000703eb7081644000000000000000fb470b0012000e001400000000"
    "0057004f0052004b00470052004f0055005000000074006c007300750073006500720000"
    "005300650063007200650074002d00310032003300000000000000020014003100320037"
    "002e0030002e0030002e0031000000400043003a005c00570069006e0064006f00770073"
    "005c00530079007300740065006d00330032005c006d007300740073006300610078002e"
    "0064006c006c0000000000000043006f006f007200640069006e00610074006500640020"
    "0055006e006900760065007200730061006c002000540069006d00650000000000000000"
    "0000000000000000000000000000000000000000000000000043006f006f007200640069"
    "006e006100740065006400200055006e006900760065007200730061006c002000540069"
    "006d00650000000000000000000000000000000000000000000000000000000000000000"
    "0000000000800100000000"
)


def _per_length(buf, pos):
    if buf[pos] & 0x80:
        return ((buf[pos] & 0x7F) << 8) | buf[pos + 1], pos + 2
    return buf[pos], pos + 1


def _ber_length(buf, pos):
    if buf[pos] & 0x80:
        n = buf[pos] & 0x7F
        return int.from_bytes(buf[pos + 1:pos + 1 + n], "big"), pos + 1 + n
    return buf[pos], pos + 1


def _server_blocks(resp: bytes) -> dict[int, bytes]:
    """Decode the response the way FreeRDP does; return its data blocks."""
    pos = 7  # TPKT + X.224 data
    assert resp[pos:pos + 2] == b"\x7f\x66"
    _, pos = _ber_length(resp, pos + 2)
    assert resp[pos:pos + 3] == b"\x0a\x01\x00"          # result
    pos += 3
    assert resp[pos] == 0x02                             # calledConnectId
    pos += 2 + resp[pos + 1]
    assert resp[pos] == 0x30                             # domainParameters
    n, pos = _ber_length(resp, pos + 1)
    pos += n
    assert resp[pos] == 0x04                             # userData
    n, pos = _ber_length(resp, pos + 1)
    gcc = resp[pos:pos + n]
    assert len(gcc) == n

    # ConnectData: choice + T.124 OID, then the connectPDU length.
    assert gcc[:7] == b"\x00\x05\x00\x14\x7c\x00\x01"
    length, p = _per_length(gcc, 7)
    assert length == len(gcc) - p
    assert gcc[p] == 0x14                                # conferenceCreateResponse
    assert struct.unpack(">H", gcc[p + 1:p + 3])[0] + 1001 == 0x79F3  # nodeID
    assert gcc[p + 3:p + 5] == b"\x01\x01"               # tag
    assert gcc[p + 5] == 0x00                            # result: success
    assert gcc[p + 6] == 0x01                            # one UserData set
    assert gcc[p + 7] == 0xC0                            # h221NonStandard
    assert gcc[p + 8:p + 13] == b"\x00McDn"
    length, p = _per_length(gcc, p + 13)
    data = gcc[p:]
    assert length == len(data)

    blocks = {}
    q = 0
    while q < len(data):
        btype, blen = struct.unpack_from("<HH", data, q)
        assert blen >= 4 and q + blen <= len(data)
        blocks[btype] = data[q + 4:q + blen]
        q += blen
    return blocks


def test_capture_is_connect_initial():
    assert _parse_mcs_connect_initial(FREERDP_CONNECT_INITIAL) is not None


def test_client_channel_count_read_from_cs_net():
    assert _parse_client_channel_count(FREERDP_CONNECT_INITIAL) == 4
    assert _parse_client_channel_count(b"\x03\x00\x00\x10" + b"\x00" * 12) == 0
    # Truncated / corrupt block lengths do not overrun.
    assert _parse_client_channel_count(b"Duca\x10\x01\xc0\xff\xff") == 0
    assert _parse_client_channel_count(b"Duca") == 0


def test_tls_response_decodes_like_freerdp():
    channels = [1004, 1005, 1006, 1007]
    resp = _build_mcs_connect_response(b"\x00" * 32, _generate_rsa_512(), channels,
                                       tls_mode=True)
    blocks = _server_blocks(resp)
    assert struct.unpack_from("<I", blocks[0x0C01], 4)[0] == 1   # PROTOCOL_SSL
    # Encryption NONE: method and level only, nothing after them.
    assert blocks[0x0C02] == b"\x00" * 8
    net = blocks[0x0C03]
    io, count = struct.unpack_from("<HH", net)
    assert io == 1003 and count == 4
    assert list(struct.unpack_from("<4H", net, 4)) == channels


def test_standard_security_response_decodes_like_freerdp():
    resp = _build_mcs_connect_response(b"\x42" * 32, _generate_rsa_512(), [1004])
    blocks = _server_blocks(resp)
    method, level, rand_len, cert_len = struct.unpack_from("<IIII", blocks[0x0C02])
    assert method and level and rand_len == 32
    assert len(blocks[0x0C02]) == 16 + rand_len + cert_len


def test_freerdp_client_info_over_tls():
    creds = _parse_client_info_tls(FREERDP_CLIENT_INFO_TLS)
    assert creds == {"domain": "WORKGROUP", "username": "tlsuser", "password": "Secret-123"}
