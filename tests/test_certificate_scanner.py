"""Certificate scanner: key type/size/expiry from public data; robust on bad input."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from quantum_scan.models import Finding, Severity
from quantum_scan.scan import run_scan
from quantum_scan.scanners.certificate import DerError, parse_certificate

UTC = dt.UTC


def make(
    key, days: int, start: dt.datetime | None = None, cn: str = "t.example.test"
) -> x509.Certificate:  # type: ignore[no-untyped-def]
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    begin = start or dt.datetime.now(UTC) - dt.timedelta(days=1)
    algo = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(begin)
        .not_valid_after(begin + dt.timedelta(days=days))
        .sign(key, algo)
    )


def certs(root: Path) -> list[Finding]:
    return [f for f in run_scan(root).findings if f.kind == "certificate"]


def test_rsa_valid_past_2030_is_medium_with_size(tmp_path: Path) -> None:
    key = rsa.generate_private_key(65537, 2048)
    cert = make(key, 3650, dt.datetime(2026, 1, 1, tzinfo=UTC))
    (tmp_path / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (finding,) = certs(tmp_path)
    assert finding.severity is Severity.MEDIUM
    assert "RSA 2048-bit" in finding.snippet and "valid until 2035" in finding.snippet
    assert finding.risk.key_size == 2048 and finding.crypto.algorithm == "RSA"


def test_short_lived_is_low_and_expired_is_info(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "leaf.pem").write_bytes(make(key, 90).public_bytes(serialization.Encoding.PEM))
    past = dt.datetime(2020, 1, 1, tzinfo=UTC)
    (tmp_path / "old.pem").write_bytes(make(key, 30, past).public_bytes(serialization.Encoding.PEM))
    by_path = {f.location.path: f for f in certs(tmp_path)}
    assert by_path["leaf.pem"].severity is Severity.LOW and "P-256" in by_path["leaf.pem"].snippet
    assert by_path["old.pem"].severity is Severity.INFO and "expired" in by_path["old.pem"].snippet


def test_der_and_bundle_and_ed25519(tmp_path: Path) -> None:
    rsa_cert = make(rsa.generate_private_key(65537, 3072), 400)
    ed_cert = make(ed25519.Ed25519PrivateKey.generate(), 400)
    (tmp_path / "a.der").write_bytes(rsa_cert.public_bytes(serialization.Encoding.DER))
    bundle = rsa_cert.public_bytes(serialization.Encoding.PEM) + ed_cert.public_bytes(
        serialization.Encoding.PEM
    )
    (tmp_path / "bundle.crt").write_bytes(bundle)
    found = certs(tmp_path)
    assert sorted(f.location.path for f in found) == ["a.der", "bundle.crt", "bundle.crt"]
    assert any("Ed25519" in f.snippet for f in found)


def test_private_key_in_the_same_file_is_never_echoed(tmp_path: Path) -> None:
    key = rsa.generate_private_key(65537, 2048)
    secret = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    body = secret.split(b"\n")[1].decode()
    (tmp_path / "both.pem").write_bytes(
        make(key, 400).public_bytes(serialization.Encoding.PEM) + secret
    )
    result = run_scan(tmp_path)
    assert any(f.kind == "certificate" for f in result.findings)
    assert any(f.rule_id == "any.private-key.committed" for f in result.findings)
    assert all(body not in f.snippet and body not in repr(f) for f in result.findings)


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"\x30",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x03\x02\x01\x01",
        b"\x00" * 64,
        b"\x30\x82\x01\x00" + b"\x30" * 300,
    ],
)
def test_garbage_der_never_crashes(tmp_path: Path, blob: bytes) -> None:
    with pytest.raises((DerError, ValueError, IndexError)):
        parse_certificate(blob)
    (tmp_path / "x.der").write_bytes(blob)
    assert certs(tmp_path) == []


def test_pem_with_garbage_body_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "x.pem").write_text(
        "-----BEGIN CERTIFICATE-----\n" + "QUFB" * 30 + "\n-----END CERTIFICATE-----\n"
    )
    assert certs(tmp_path) == []
