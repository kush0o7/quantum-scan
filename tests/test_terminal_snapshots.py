"""Three snapshot tests of the terminal summary (plain ASCII, fixed values)."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest
from rich.console import Console

from quantum_scan import __version__
from quantum_scan.models import (
    Confidence,
    CryptoInfo,
    Finding,
    Location,
    RiskContext,
    ScanResult,
    ScanStats,
    Severity,
)
from quantum_scan.reporters.terminal import render_terminal


@pytest.fixture(autouse=True)
def _pin_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    """Snapshots must not depend on the OS running the tests."""
    monkeypatch.setattr(sys, "platform", "darwin")


SNAP = Path(__file__).parent / "snapshots"


def _finding(rule: str, path: str, line: int, sev: Severity) -> Finding:
    return Finding(
        rule_id=rule,
        title=f"Title of {rule}",
        severity=sev,
        confidence=Confidence.HIGH,
        location=Location(path, line, 0, line, 10),
        snippet="x",
        message="Uses RSA. More.",
        why="why",
        fix="Switch to ML-KEM-768.\n\nsnippet",
        references=(),
        compliance=(),
        crypto=CryptoInfo("RSA", "keygen", "unknown"),
        risk=RiskContext("harvest-now-decrypt-later"),
        language="python",
        library="x",
        fingerprint=f"{rule}{path}{line}",
    )


def _render(findings: list[Finding], checked: int = 13) -> str:
    stats = ScanStats(
        files_seen=checked,
        files_checked=checked,
        files_code=checked,
        files_scanned=checked,
        duration_seconds=0.4,
    )
    result = ScanResult(
        root=".", findings=findings, stats=stats, tool_version="0.1.0", rules_version="1"
    )
    buf = io.StringIO()
    console = Console(file=buf, width=80, force_terminal=False)
    render_terminal(result, console, "quantum-scan-report/report.html", plain=True)
    return buf.getvalue().replace(__version__, "X.Y.Z")


def _check(name: str, text: str) -> None:
    path = SNAP / f"{name}.txt"
    if not path.exists():
        path.write_text(text, encoding="utf-8")
    assert text == path.read_text(encoding="utf-8")


def test_snapshot_findings() -> None:
    fs = [_finding("py.a", f"f{i}.py", i + 1, Severity.HIGH) for i in range(4)]
    fs.append(_finding("js.b", "web/s.js", 6, Severity.MEDIUM))
    _check("findings", _render(fs))


def test_snapshot_clean() -> None:
    _check("clean", _render([]))


def test_snapshot_single() -> None:
    _check("single", _render([_finding("py.a", "k.py", 9, Severity.CRITICAL)]))


@pytest.mark.parametrize("name", ["findings", "clean", "single"])
def test_snapshots_fit_30_lines(name: str) -> None:
    assert len((SNAP / f"{name}.txt").read_text().splitlines()) <= 30


@pytest.mark.parametrize(
    ("platform", "expected"),
    [
        ("darwin", "open r.html"),
        ("linux", "xdg-open r.html"),
        ("win32", 'start "" "r.html"'),
    ],
)
def test_open_command_per_os(platform: str, expected: str) -> None:
    from quantum_scan.reporters.terminal import open_command

    assert open_command("r.html", platform) == expected
