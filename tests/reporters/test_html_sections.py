"""Report groups: config, certificates and a collapsed dependency inventory."""

from __future__ import annotations

from pathlib import Path

from quantum_scan.reporters.html import render_html
from quantum_scan.scan import run_scan


def _project(root: Path) -> None:
    (root / "app.py").write_text("x = 1\n")
    (root / "sshd_config").write_text(
        "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n"
    )
    (root / "requirements.txt").write_text("cryptography==42.0.0\nrsa==4.9\n")
    (root / "poetry.lock").write_text(
        '[[package]]\nname = "paramiko"\nversion = "3.4.0"\n'
        '[[package]]\nname = "cryptography"\nversion = "42.0.0"\n'
    )


def test_report_has_config_and_dependency_sections(tmp_path: Path) -> None:
    _project(tmp_path)
    page = render_html(run_scan(tmp_path))
    assert "Configuration files" in page and "sshd_config" in page
    assert '<h2 class="section">Dependencies</h2>' in page
    assert "This library can use RSA/ECC" in page
    assert "transitive crypto librar" in page
    assert "config files, certificates" in page and "live TLS connections" in page
    assert "plans to deprecate" not in page


def test_dependencies_do_not_count_as_places(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "requirements.txt").write_text("cryptography==42.0.0\n")
    page = render_html(run_scan(tmp_path))
    assert "No quantum-vulnerable cryptography was found" in page
    assert "100" in page
