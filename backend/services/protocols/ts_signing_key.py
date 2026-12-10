"""
Terminal Services signing key, MS-RDPBCGR 5.3.3.1.1.

Microsoft publishes this 512-bit RSA key in the protocol specification so
that servers can sign Proprietary Certificates (5.3.3.1.2) and clients can
verify them (5.3.3.1.3).  It is public knowledge, not a secret.

Generated from https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/c2389e29-5706-4ac4-b555-e26f93144db7
(retrieved 2026-12-10); the bytes are little-endian, as in the spec.
"""

MODULUS_LE = bytes.fromhex(
    "3d3a5ebd72433ec94dbbc11e4aba5fcb"
    "3e882087eff5c1e2d7b76b9af2524595"
    "ce63656b583afeef7ce7bffe3df65c7d"
    "6c5e06091af561bb2093095f056dea87"
)
PRIVATE_EXPONENT_LE = bytes.fromhex(
    "87a71932da11875558001616256568f8"
    "243ee6fae9674994cf92cc3399e80860"
    "179a129f24ddb12499c73ab80a7b0ddd"
    "350779170b519bb3c7100113e73ff35f"
)
PUBLIC_EXPONENT_LE = bytes.fromhex("5b7b88c0")

N = int.from_bytes(MODULUS_LE, "little")
D = int.from_bytes(PRIVATE_EXPONENT_LE, "little")
E = int.from_bytes(PUBLIC_EXPONENT_LE, "little")
