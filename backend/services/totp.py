"""
TOTP two-factor authentication primitives (RFC 6238 / RFC 4226).

SHA-1, 6 digits, 30-second steps -- the parameters every authenticator app
supports.  Codes from one step either side of "now" are accepted to absorb
clock drift; replay protection (refusing a step that was already used) is
the caller's job, via the ``last_step`` argument to :func:`verify`.

The shared secret is stored encrypted at rest (Fernet, key derived from
``SECRET_KEY``), so a copy of the database alone does not yield it.  If
``SECRET_KEY`` changes the stored secret can no longer be decrypted and TOTP
codes stop working; the recovery codes (stored as hashes, independent of the
key) still let the admin in to re-enrol.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
from urllib.parse import quote, urlencode

logger = logging.getLogger(__name__)

DIGITS = 6
PERIOD = 30
DRIFT_STEPS = 1
RECOVERY_CODE_COUNT = 10


# ---------------------------------------------------------------------------
# Secrets and codes
# ---------------------------------------------------------------------------


def generate_secret() -> str:
    """A new random shared secret: 160 bits, base32 without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _secret_bytes(secret_b32: str) -> bytes:
    cleaned = secret_b32.replace(" ", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    return base64.b32decode(cleaned)


def hotp(secret_b32: str, counter: int, digits: int = DIGITS) -> str:
    """RFC 4226 HOTP value for ``counter``."""
    digest = hmac.new(_secret_bytes(secret_b32), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // PERIOD)


def totp(secret_b32: str, now: float | None = None) -> str:
    """The code an authenticator app shows at ``now``."""
    return hotp(secret_b32, current_step(now))


def verify(secret_b32: str, code: str, now: float | None = None,
           last_step: int | None = None) -> int | None:
    """Check ``code``; return the matching time step, or None.

    Steps at or before ``last_step`` are refused, so each code works once.
    """
    code = (code or "").strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    step = current_step(now)
    for candidate in range(step - DRIFT_STEPS, step + DRIFT_STEPS + 1):
        if last_step is not None and candidate <= last_step:
            continue
        if hmac.compare_digest(hotp(secret_b32, candidate), code):
            return candidate
    return None


def otpauth_uri(secret_b32: str, account: str = "admin", issuer: str = "HoneyOS") -> str:
    """``otpauth://`` URI that authenticator apps import (usually via QR)."""
    label = quote(f"{issuer}:{account}")
    query = urlencode({
        "secret": secret_b32, "issuer": issuer, "algorithm": "SHA1",
        "digits": DIGITS, "period": PERIOD,
    })
    return f"otpauth://totp/{label}?{query}"


def qr_svg(data: str) -> str | None:
    """An SVG QR code for ``data``, or None if the encoder is unavailable."""
    try:
        import segno
    except ImportError:  # pragma: no cover - segno is in requirements.txt
        logger.warning("segno is not installed; returning the otpauth URI without a QR code")
        return None
    qr = segno.make(data, error="m", micro=False)
    return qr.svg_inline(scale=4, border=2, dark="#000", light="#fff")


# ---------------------------------------------------------------------------
# Recovery codes
# ---------------------------------------------------------------------------

_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """``count`` one-time codes like ``k7qm-2xrd-p9vw-c4ht`` (~78 bits each).

    High entropy is what makes a fast hash (below) safe for storing them.
    """
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(16))
        codes.append("-".join(raw[i:i + 4] for i in range(0, 16, 4)))
    return codes


def normalize_recovery_code(code: str) -> str:
    return "".join(ch for ch in (code or "").lower() if ch.isalnum())


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(normalize_recovery_code(code).encode("ascii", "ignore")).hexdigest()


# ---------------------------------------------------------------------------
# Encryption at rest
# ---------------------------------------------------------------------------


def _fernet(secret_key: str):
    from cryptography.fernet import Fernet

    derived = hashlib.sha256(b"honeyos-totp-v1\x00" + secret_key.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(derived))


def encrypt_secret(secret_b32: str, secret_key: str) -> str:
    return _fernet(secret_key).encrypt(secret_b32.encode("ascii")).decode("ascii")


def decrypt_secret(token: str, secret_key: str) -> str | None:
    """Decrypt a stored secret; None if ``SECRET_KEY`` changed or it is corrupt."""
    from cryptography.fernet import InvalidToken

    try:
        return _fernet(secret_key).decrypt(token.encode("ascii")).decode("ascii")
    except (InvalidToken, ValueError):
        logger.error("Could not decrypt the stored TOTP secret (was SECRET_KEY changed?). "
                     "Use a recovery code to sign in, then set up two-factor again.")
        return None
