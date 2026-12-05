"""Shared finding factory for reporter tests."""

from __future__ import annotations

from quantum_scan.models import (
    Confidence,
    CryptoInfo,
    Finding,
    Location,
    RiskContext,
    Severity,
)


def make(
    rule: str = "r.a",
    path: str = "a.py",
    line: int = 1,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    accepted: bool = False,
    fix: str = "Do this:\nmore",
) -> Finding:
    return Finding(
        rule_id=rule,
        title=f"Title {rule}",
        severity=severity,
        confidence=confidence,
        location=Location(path, line, 1, line, 5),
        snippet="x",
        message="msg",
        why="why",
        fix=fix,
        references=(),
        compliance=(),
        crypto=CryptoInfo(),
        risk=RiskContext(quantum_exposure="harvest-now-decrypt-later"),
        language="python",
        library="lib",
        fingerprint="0" * 32,
        accepted="baseline" if accepted else None,
    )
