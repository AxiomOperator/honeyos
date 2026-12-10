"""Tests for the shared self-signed certificate helper."""

import importlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import datetime


@pytest.fixture(autouse=True)
def _restore_tls_paths():
    """reload() rewrites the shared module's paths; put them back afterwards."""
    import utils.tls as tls
    saved = (tls.CERT_DIR, tls.CERT_FILE, tls.KEY_FILE)
    yield
    tls.CERT_DIR, tls.CERT_FILE, tls.KEY_FILE = saved


def _load(monkeypatch, tmp_path, cn=None, persona=None):
    monkeypatch.setenv("HONEYOS_DATA_DIR", str(tmp_path))
    if persona is None:
        monkeypatch.delenv("PERSONA", raising=False)
    else:
        monkeypatch.setenv("PERSONA", persona)
    if cn is None:
        monkeypatch.delenv("TLS_CERT_CN", raising=False)
    else:
        monkeypatch.setenv("TLS_CERT_CN", cn)
    import utils.tls as tls
    return importlib.reload(tls)


def _cert_text(path):
    with open(path, "rb") as fh:
        cert = x509.load_pem_x509_certificate(fh.read())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    return cert, cert.subject.rfc4514_string() + " ".join(
        san.value.get_values_for_type(x509.DNSName))


def test_new_cert_does_not_name_honeyos(monkeypatch, tmp_path):
    tls = _load(monkeypatch, tmp_path)
    cert_path, _ = tls.ensure_self_signed_cert()
    cert, text = _cert_text(cert_path)
    assert "honeyos" not in text.lower()
    # Named after the default persona (ubuntu-server).
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value ==         "srv-app01.corp.local"


def test_cert_follows_persona_and_regenerates_on_change(monkeypatch, tmp_path):
    tls = _load(monkeypatch, tmp_path, persona="windows-file-server")
    cert_path, _ = tls.ensure_self_signed_cert()
    cert, text = _cert_text(cert_path)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "fs01.corp.local"
    first = open(cert_path, "rb").read()

    monkeypatch.setenv("PERSONA", "synology-nas")
    tls.ensure_self_signed_cert()
    cert, text = _cert_text(cert_path)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "nas01.local"
    assert open(cert_path, "rb").read() != first


def test_common_name_from_env(monkeypatch, tmp_path):
    tls = _load(monkeypatch, tmp_path, cn="nas01.lan")
    cert_path, _ = tls.ensure_self_signed_cert()
    cert, text = _cert_text(cert_path)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "nas01.lan"
    assert "nas01.lan" in text


def test_existing_neutral_cert_is_reused(monkeypatch, tmp_path):
    tls = _load(monkeypatch, tmp_path)
    cert_path, _ = tls.ensure_self_signed_cert()
    first = open(cert_path, "rb").read()
    tls.ensure_self_signed_cert()
    assert open(cert_path, "rb").read() == first


def test_old_honeyos_cert_is_regenerated(monkeypatch, tmp_path):
    tls = _load(monkeypatch, tmp_path)
    import os
    os.makedirs(tls.CERT_DIR, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "HoneyOS")])
    now = datetime.datetime.now(datetime.timezone.utc)
    old = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
           .public_key(key.public_key()).serial_number(1)
           .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
           .sign(key, hashes.SHA256()))
    with open(tls.CERT_FILE, "wb") as fh:
        fh.write(old.public_bytes(serialization.Encoding.PEM))
    with open(tls.KEY_FILE, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    tls.ensure_self_signed_cert()
    _, text = _cert_text(tls.CERT_FILE)
    assert "honeyos" not in text.lower()
