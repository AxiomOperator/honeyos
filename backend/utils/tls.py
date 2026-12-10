"""Shared TLS certificate utilities.

The certificate the HTTPS, FTP (AUTH TLS) and RDP honeypots present is named
after the configured device persona (``services/persona.py``), so it agrees
with the host names every other service reports.  ``TLS_CERT_CN`` overrides
the name.  The identity a certificate was made for is stored next to it, and
the certificate is regenerated when the persona (or ``TLS_CERT_CN``) changes.
"""

import logging
import os

logger = logging.getLogger(__name__)

CERT_DIR = os.path.join(os.environ.get("HONEYOS_DATA_DIR", "/data"), "certs")
CERT_FILE = os.path.join(CERT_DIR, "honeyos-selfsigned.pem")
KEY_FILE = os.path.join(CERT_DIR, "honeyos-selfsigned.key")


def _identity_file() -> str:
    return CERT_FILE + ".identity"


def _certificate_names() -> tuple[str, list[str], str]:
    """(common name, DNS SANs, identity tag) for the certificate to use."""
    override = os.environ.get("TLS_CERT_CN", "").strip()
    if override:
        return override, sorted({"localhost", override}), f"cn:{override}"
    try:
        from services.persona import get_persona
        persona = get_persona()
        tls = persona.get("tls") or {}
        cn = tls.get("cn") or persona.get("fqdn") or "localhost"
        sans = sorted(set(tls.get("san") or []) | {cn})
        return cn, sans, f"persona:{persona['id']}:{cn}"
    except Exception:  # pragma: no cover - persona module unavailable
        logger.exception("Could not load the persona; certificate named localhost")
        return "localhost", ["localhost"], "cn:localhost"


def _common_name() -> str:
    """Certificate common name (TLS_CERT_CN, else the persona's FQDN)."""
    return _certificate_names()[0]


def _names_honeyos(cert_path: str) -> bool:
    """Return True if an existing certificate names HoneyOS (old versions did)."""
    try:
        with open(cert_path, "rb") as fh:
            from cryptography import x509

            cert = x509.load_pem_x509_certificate(fh.read())
    except (OSError, ValueError):
        return True  # unreadable: regenerate it
    text = cert.subject.rfc4514_string() + cert.issuer.rfc4514_string()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        text += " ".join(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    return "honeyos" in text.lower()


def _stored_identity() -> str:
    try:
        with open(_identity_file(), encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def ensure_self_signed_cert() -> tuple[str, str]:
    """Generate a self-signed certificate unless a current one exists.

    Returns (cert_path, key_path).  A certificate is reused only if it was
    made for the current persona / ``TLS_CERT_CN`` and does not name HoneyOS.
    Uses the ``cryptography`` library (a paramiko dependency), so no openssl
    CLI is needed.
    """
    common_name, dns_names, identity = _certificate_names()
    if (os.path.isfile(CERT_FILE) and os.path.isfile(KEY_FILE)
            and _stored_identity() == identity and not _names_honeyos(CERT_FILE)):
        return CERT_FILE, KEY_FILE

    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    os.makedirs(CERT_DIR, exist_ok=True)
    logger.info("Generating self-signed TLS certificate for %s in %s", common_name, CERT_DIR)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # A neutral subject: a certificate naming HoneyOS gives the honeypot away.
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        # Backdated, like a certificate made when the device was installed.
        .not_valid_before(now - datetime.timedelta(days=412))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    with open(CERT_FILE, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(KEY_FILE, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:  # pragma: no cover - e.g. Windows
        pass
    with open(_identity_file(), "w", encoding="utf-8") as f:
        f.write(identity + "\n")

    return CERT_FILE, KEY_FILE
