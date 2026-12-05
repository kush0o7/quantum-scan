"""Config scanner: globs, per-line rules, when_file, comments, inline ignore, test paths."""

from __future__ import annotations

from pathlib import Path

import pytest

from quantum_scan.models import Finding, Severity
from quantum_scan.scan import run_scan
from quantum_scan.scanners.config import glob_regex


def cfg(root: Path) -> list[Finding]:
    return [f for f in run_scan(root).findings if f.kind == "config"]


def put(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize(
    ("glob", "path", "ok"),
    [
        ("sshd_config", "etc/ssh/sshd_config", True),
        ("sshd_config", "sshd_config.bak", False),
        ("**/*.tf", "main.tf", True),
        ("**/*.tf", "infra/a/b.tf", True),
        ("**/conf.d/*.conf", "conf.d/x.conf", True),
        ("**/conf.d/*.conf", "conf.d/sub/x.conf", False),
        (".env.*", "app/.env.example", True),
    ],
)
def test_glob(glob: str, path: str, ok: bool) -> None:
    assert bool(glob_regex(glob).match(path)) is ok


def test_terraform_azure_google_acm(tmp_path: Path) -> None:
    put(tmp_path, "a.tf", 'resource "azurerm_key_vault_key" "k" {\n  key_type = "RSA"\n}\n')
    put(
        tmp_path,
        "b.tf",
        'resource "google_kms_crypto_key" "k" {\n  algorithm = "EC_SIGN_P256_SHA256"\n}\n',
    )
    put(
        tmp_path,
        "c.tf",
        'resource "aws_acm_certificate" "c" {\n  key_algorithm = "EC_prime256v1"\n}\n',
    )
    assert {f.location.path for f in cfg(tmp_path)} == {"a.tf", "b.tf", "c.tf"}


def test_when_file_keeps_unrelated_yaml_out(tmp_path: Path) -> None:
    put(tmp_path, "x.yaml", "spec:\n  algorithm: RSA\n")
    assert cfg(tmp_path) == []


def test_ssh_append_syntax_is_not_flagged(tmp_path: Path) -> None:
    put(
        tmp_path,
        "sshd_config",
        "KexAlgorithms +diffie-hellman-group14-sha1\nKexAlgorithms -ecdh-sha2-nistp256\n",
    )
    assert cfg(tmp_path) == []


def test_inline_ignore_and_test_path_downgrade(tmp_path: Path) -> None:
    put(
        tmp_path,
        "nginx.conf",
        "# quantum-scan: ignore[cfg.nginx.classical-tls-groups] legacy clients\n"
        "ssl_ecdh_curve secp384r1;\n",
    )
    (finding,) = cfg(tmp_path)
    assert finding.accepted == "inline"
    put(tmp_path, "examples/nginx.conf", "ssl_ecdh_curve secp384r1;\n")
    sample = next(f for f in cfg(tmp_path) if f.location.path == "examples/nginx.conf")
    assert sample.severity is Severity.MEDIUM  # high, one level down in example paths


def test_secret_on_a_neighbouring_line_is_never_in_the_snippet(tmp_path: Path) -> None:
    put(tmp_path, ".env.example", "JWT_SECRET=hunter2hunter2hunter2\nJWT_ALGORITHM=RS256\n")
    (finding,) = cfg(tmp_path)
    assert "hunter2" not in finding.snippet and "RS256" in finding.snippet
