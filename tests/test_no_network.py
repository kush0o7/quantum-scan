"""quantum-scan must not talk to the network: no network libraries, and a scan works with
sockets disabled."""

from __future__ import annotations

import re
import socket
from pathlib import Path

import pytest

from quantum_scan.scan import run_scan

SRC = Path(__file__).resolve().parent.parent / "src" / "quantum_scan"
NETWORK_IMPORT = re.compile(
    r"^\s*(?:import|from)\s+(?:socket|ssl|urllib|http|requests|httpx|aiohttp|ftplib|smtplib)\b",
    re.MULTILINE,
)


def test_source_imports_no_network_libraries() -> None:
    offenders = [
        str(p.relative_to(SRC))
        for p in SRC.rglob("*.py")
        if NETWORK_IMPORT.search(p.read_text(encoding="utf-8"))
    ]
    assert offenders == []


def test_scan_works_with_sockets_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "k.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(65537, 2048)\n"
    )

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access attempted during a scan")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert len(run_scan(tmp_path).active) == 1  # small scan: runs in-process, no workers
