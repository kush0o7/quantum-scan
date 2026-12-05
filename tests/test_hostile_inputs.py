"""Hostile manifests and config files must not crash or stall a scan (reviewer blockers)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from quantum_scan.scan import run_scan

CASES = {
    "package-lock.json": '{"packages":{"node_modules/x":{"name":123}}}',
    "poetry.lock": '[[package]]\nname = 5\n[[package]]\nname = ["a"]\n',
    "package.json": '{"dependencies":[1,2]}',
}


@pytest.mark.parametrize(("name", "text"), list(CASES.items()))
def test_non_string_names_are_skipped(tmp_path: Path, name: str, text: str) -> None:
    (tmp_path / name).write_text(text)
    assert run_scan(tmp_path).findings == []


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("package.json", "[" * 200_000 + "]" * 200_000),
        ("package-lock.json", '{"a":' * 50_000),
        ("pnpm-lock.yaml", "[" * 50_000 + "]" * 50_000),
        ("poetry.lock", "a=" + "[" * 50_000),
    ],
)
def test_deep_nesting_is_skipped(tmp_path: Path, name: str, text: str) -> None:
    (tmp_path / name).write_text(text)
    run_scan(tmp_path)


@pytest.mark.parametrize("name", ["sshd_config", "nginx.conf", "httpd.conf"])
def test_long_blank_runs_do_not_stall(tmp_path: Path, name: str) -> None:
    directive = {"sshd_config": "KexAlgorithms", "nginx.conf": "ssl_ecdh_curve",
                 "httpd.conf": "SSLOpenSSLConfCmd Curves"}[name]  # fmt: skip
    (tmp_path / name).write_text((f"{directive}" + " " * 1980 + "\n") * 500)
    started = time.perf_counter()
    run_scan(tmp_path)
    assert time.perf_counter() - started < 5
