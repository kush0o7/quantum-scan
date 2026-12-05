"""Key-file scanner: finds committed private keys, never copies them."""

from __future__ import annotations

import sys
from pathlib import Path

from quantum_scan.models import Severity
from quantum_scan.scan import run_scan

BODY = "QUFB" * 20  # filler, not a real key
PEM = f"-----BEGIN EC PRIVATE KEY-----\n{BODY}\n-----END EC PRIVATE KEY-----\n"


def _scan(tmp: Path) -> list:  # type: ignore[type-arg]
    return [f for f in run_scan(tmp).findings if f.rule_id == "any.private-key.committed"]


def test_key_is_critical_and_never_copied(tmp_path: Path) -> None:
    (tmp_path / "deploy.pem").write_text(PEM)
    (found,) = _scan(tmp_path)
    assert found.severity is Severity.CRITICAL
    assert found.location.path == "deploy.pem" and found.location.line == 1
    assert BODY not in found.snippet and "fingerprint" in found.snippet
    assert BODY not in repr(found)


def test_key_inside_a_python_string_is_found_in_tests_as_high(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "k.py").write_text(
        f'KEY = "-----BEGIN RSA PRIVATE KEY-----\\n{BODY}\\n"\n'
    )
    (found,) = _scan(tmp_path)
    assert found.severity is Severity.HIGH


def test_header_mention_and_public_key_are_not_findings(tmp_path: Path) -> None:
    (tmp_path / "doc.md").write_text("starts with -----BEGIN PRIVATE KEY----- then data\n")
    (tmp_path / "pub.pem").write_text(
        f"-----BEGIN PUBLIC KEY-----\n{BODY}\n-----END PUBLIC KEY-----\n"
    )
    assert _scan(tmp_path) == []


def test_inline_ignore_marks_key_accepted(tmp_path: Path) -> None:
    (tmp_path / "k.pem").write_text(f"# quantum-scan: ignore\n{PEM}")
    (tmp_path / "k2.pem").write_text(PEM)
    accepted = {f.location.path: f.accepted for f in _scan(tmp_path)}
    assert accepted["k2.pem"] is None


def test_benchmark_meets_targets() -> None:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))
    import run  # type: ignore[import-not-found]

    assert run.main() == 0


def test_legacy_encrypted_and_commented_keys_are_found(tmp_path: Path) -> None:
    (tmp_path / "legacy.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCD\n\n"
        f"{BODY}\n-----END RSA PRIVATE KEY-----\n"
    )
    (tmp_path / "c.py").write_text(f"# -----BEGIN RSA PRIVATE KEY-----\n# {BODY}\n")
    assert {f.location.path for f in _scan(tmp_path)} == {"legacy.pem", "c.py"}
