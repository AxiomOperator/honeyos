"""Proprietary certificate signature (MS-RDPBCGR 5.3.3.1.2 / 5.3.3.1.3)."""

import struct

from services.protocols import ts_signing_key as tsk
from services.protocols.rdp_honeypot import (
    _build_proprietary_cert,
    sign_proprietary_cert,
    verify_proprietary_cert,
)


def _key():
    from services.protocols.rdp_honeypot import _generate_rsa_512
    return _generate_rsa_512()


def test_published_key_round_trips():
    for m in (3, 0xdeadbeef, (1 << 496) + 12345):
        assert pow(pow(m, tsk.D, tsk.N), tsk.E, tsk.N) == m


def test_certificate_signature_verifies_with_public_key():
    cert = _build_proprietary_cert(_key())
    assert verify_proprietary_cert(cert)


def test_signature_layout_per_spec():
    cert = _build_proprietary_cert(_key())
    blob_len = struct.unpack_from("<H", cert, 14)[0]
    end = 16 + blob_len
    sig_type, sig_len = struct.unpack_from("<HH", cert, end)
    assert (sig_type, sig_len) == (8, 72)
    sig = cert[end + 4:]
    assert sig[64:] == b"\x00" * 8
    # Decrypting with the public key gives MD5 || 0x00 || 0xff.. || 0x01.
    import hashlib
    block = pow(int.from_bytes(sig[:64], "little"), tsk.E, tsk.N).to_bytes(63, "little")
    assert block[:16] == hashlib.md5(cert[:end]).digest()
    assert block[16] == 0x00 and set(block[17:62]) == {0xff} and block[62] == 0x01


def test_tampered_certificate_fails_verification():
    cert = bytearray(_build_proprietary_cert(_key()))
    cert[40] ^= 0x01  # flip a modulus bit
    assert not verify_proprietary_cert(bytes(cert))


def test_sign_is_deterministic():
    data = b"x" * 108
    assert sign_proprietary_cert(data) == sign_proprietary_cert(data)
