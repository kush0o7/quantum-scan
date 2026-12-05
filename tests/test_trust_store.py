"""Vendored CA bundles are listed as inventory, not scored (public CA certs)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from quantum_scan.scan import run_scan
from quantum_scan.scanners.certificate import is_trust_store
from quantum_scan.scoring import score


def pem(count: int) -> bytes:
    out = b""
    for i in range(count):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Test CA {i}")])
        start = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(i + 1)
            .not_valid_before(start)
            .not_valid_after(start + dt.timedelta(days=3650))
            .sign(key, hashes.SHA256())
        )
        out += cert.public_bytes(serialization.Encoding.PEM)
    return out


@pytest.mark.parametrize(
    ("path", "count", "expected"),
    [
        ("cacert.pem", 1, True), ("vendor/ca-bundle.crt", 1, True), ("a/certifi/x.pem", 1, True),
        ("etc/ssl/certs/ca.pem", 1, True), ("x.pem", 21, True), ("x.pem", 20, False),
        ("server.pem", 3, False), ("certs/client.crt", 1, False),
    ],
)  # fmt: skip
def test_is_trust_store(path: str, count: int, expected: bool) -> None:
    assert is_trust_store(path, count) is expected


def test_big_bundle_is_one_unscored_finding(tmp_path: Path) -> None:
    (tmp_path / "bundle.pem").write_bytes(pem(30))
    result = run_scan(tmp_path)
    (finding,) = result.findings
    assert finding.rule_id == "any.certificate.trust-store"
    assert finding.severity.value == "info" and "30 certificates" in finding.snippet
    assert score(result.findings) == 100


def test_ordinary_certificate_is_still_scored(tmp_path: Path) -> None:
    (tmp_path / "server.pem").write_bytes(pem(1))
    assert {f.rule_id for f in run_scan(tmp_path).findings} == {"any.certificate.classical-key"}


def test_terminal_collapses_trust_stores_to_one_line(tmp_path: Path) -> None:
    import io

    from rich.console import Console

    from quantum_scan.reporters.html import render_html
    from quantum_scan.reporters.terminal import render_terminal

    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "cacert.pem").write_bytes(pem(25))
    (tmp_path / "bundles").mkdir()
    (tmp_path / "bundles" / "ca-bundle.crt").write_bytes(pem(25))
    result = run_scan(tmp_path)
    buf = io.StringIO()
    render_terminal(result, Console(file=buf, width=80), "r.html", plain=True)
    text = buf.getvalue()
    assert "2 trust-store files (public CA certs)" in text and "Fix these first" not in text
    assert "Trust stores" in render_html(result)
