"""Tests for services.totp (RFC 6238 TOTP, recovery codes, encryption)."""

import base64

from services import totp

# RFC 6238 Appendix B: SHA-1 seed "12345678901234567890" (ASCII).
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
RFC_VECTORS = {  # time -> 8-digit TOTP from the RFC
    59: "94287082",
    1111111109: "07081804",
    1111111111: "14050471",
    1234567890: "89005924",
    2000000000: "69279037",
    20000000000: "65353130",
}


class TestRfcVectors:
    def test_eight_digit_vectors(self):
        for t, expected in RFC_VECTORS.items():
            assert totp.hotp(RFC_SECRET, t // 30, digits=8) == expected

    def test_six_digit_is_low_six_of_eight(self):
        for t, expected in RFC_VECTORS.items():
            assert totp.totp(RFC_SECRET, now=t) == expected[-6:]


class TestVerify:
    def test_accepts_current_and_adjacent_steps(self):
        now = 1_700_000_000
        step = now // 30
        for offset in (-1, 0, 1):
            code = totp.hotp(RFC_SECRET, step + offset)
            assert totp.verify(RFC_SECRET, code, now=now) == step + offset

    def test_rejects_two_steps_away(self):
        now = 1_700_000_000
        code = totp.hotp(RFC_SECRET, now // 30 + 2)
        assert totp.verify(RFC_SECRET, code, now=now) is None

    def test_replay_protection(self):
        now = 1_700_000_000
        step = now // 30
        code = totp.hotp(RFC_SECRET, step)
        assert totp.verify(RFC_SECRET, code, now=now, last_step=step) is None
        assert totp.verify(RFC_SECRET, code, now=now, last_step=step - 1) == step

    def test_rejects_malformed(self):
        for bad in ("", "12345", "1234567", "abcdef", None):
            assert totp.verify(RFC_SECRET, bad, now=59) is None

    def test_tolerates_spaces(self):
        code = totp.totp(RFC_SECRET, now=59)
        assert totp.verify(RFC_SECRET, f"{code[:3]} {code[3:]}", now=59) is not None


class TestSecretsAndUri:
    def test_generated_secret_is_160_bit_base32(self):
        secret = totp.generate_secret()
        assert len(secret) == 32
        assert len(base64.b32decode(secret)) == 20
        assert secret != totp.generate_secret()

    def test_otpauth_uri(self):
        uri = totp.otpauth_uri("ABCDEF", account="admin", issuer="HoneyOS")
        assert uri.startswith("otpauth://totp/HoneyOS%3Aadmin?")
        assert "secret=ABCDEF" in uri and "issuer=HoneyOS" in uri and "digits=6" in uri

    def test_qr_svg(self):
        svg = totp.qr_svg(totp.otpauth_uri(totp.generate_secret()))
        assert svg is not None and svg.startswith("<svg")


class TestRecoveryCodes:
    def test_count_format_and_uniqueness(self):
        codes = totp.generate_recovery_codes()
        assert len(codes) == 10 and len(set(codes)) == 10
        for code in codes:
            assert len(code) == 19 and code.count("-") == 3

    def test_hash_ignores_case_and_dashes(self):
        code = totp.generate_recovery_codes(1)[0]
        assert totp.hash_recovery_code(code) == totp.hash_recovery_code(code.upper().replace("-", " "))


class TestEncryption:
    def test_round_trip(self):
        token = totp.encrypt_secret("SECRET234", "key-one")
        assert "SECRET234" not in token
        assert totp.decrypt_secret(token, "key-one") == "SECRET234"

    def test_wrong_key_returns_none(self):
        token = totp.encrypt_secret("SECRET234", "key-one")
        assert totp.decrypt_secret(token, "key-two") is None
