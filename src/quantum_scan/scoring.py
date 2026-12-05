"""Readiness score, grade and summaries (ADR 0005, score version 1). Pure functions, no IO."""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from quantum_scan.models import Confidence, Finding, ScanResult, Severity

SCORE_VERSION = 1
_DECAY = 50.0
_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
_FACTOR: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.7,
    Confidence.LOW: 0.4,
}
_GRADES = ((90, "A"), (75, "B"), (50, "C"), (25, "D"))


@dataclass(frozen=True, slots=True)
class TopFix:
    """One group of findings that share a rule, worth fixing first."""

    rule_id: str
    title: str
    severity: Severity
    count: int  # number of places (locations)
    fix_line: str  # first line of the rule's fix text


def _penalty(finding: Finding) -> float:
    return _WEIGHT[finding.severity] * _FACTOR[finding.confidence]


def score(findings: Iterable[Finding]) -> int:
    """0-100. Active findings only; each unique (rule, file) pair counts once, at its worst."""
    worst: dict[tuple[str, str], float] = {}
    for finding in findings:
        if not finding.is_active:
            continue
        key = (finding.rule_id, finding.location.path)
        worst[key] = max(worst.get(key, 0.0), _penalty(finding))
    return round(100 * math.exp(-sum(worst.values()) / _DECAY))


def grade(value: int) -> str:
    """Letter for a score: A >= 90, B >= 75, C >= 50, D >= 25, else F."""
    for floor, letter in _GRADES:
        if value >= floor:
            return letter
    return "F"


def counts_by_severity(findings: Iterable[Finding]) -> dict[Severity, int]:
    """Active findings per severity, most severe first; every severity is present."""
    counts = dict.fromkeys(sorted(Severity, key=lambda s: -s.rank), 0)
    for finding in findings:
        if finding.is_active:
            counts[finding.severity] += 1
    return counts


DEPENDENCY_NOTE = "This library can use RSA/ECC \u2014 check how you use it"
_USED_IN = " \u00b7 used in code: "


TRUST_STORE_RULE = "any.certificate.trust-store"


def is_trust_store(finding: Finding) -> bool:
    return finding.rule_id == TRUST_STORE_RULE


def is_inventory(finding: Finding) -> bool:
    """Listed for information, never scored: dependencies and trust stores."""
    return finding.kind == "dependency" or is_trust_store(finding)


def scored(findings: Iterable[Finding]) -> list[Finding]:
    """Findings that count toward the score: everything except inventory."""
    return [f for f in findings if not is_inventory(f)]


def dependency_role(finding: Finding) -> str:
    """'direct', 'transitive' or 'unknown', read from the inventory snippet."""
    for role in ("direct", "transitive"):
        if f"{role} dependency" in finding.snippet:
            return role
    return "unknown"


def dependency_note(finding: Finding) -> str:
    """Why this library is listed: the code that uses it, or a neutral reminder."""
    head, sep, used = finding.snippet.partition(_USED_IN)
    del head
    return f"used in code: {used}" if sep else DEPENDENCY_NOTE


def dependency_name(finding: Finding) -> str:
    """'cryptography 42.0.1' (the first part of the inventory snippet)."""
    return finding.snippet.split(" \u00b7 ", 1)[0]


def first_line(text: str) -> str:
    """First non-empty line (rule fix text starts with one complete sentence)."""
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return ""


def top_fixes(findings: Iterable[Finding], n: int = 3) -> list[TopFix]:
    """Active findings grouped by rule; most severe first, then most places."""
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.is_active and not is_inventory(finding):  # inventory is listed apart
            groups.setdefault(finding.rule_id, []).append(finding)
    fixes = [
        TopFix(
            rule_id=rule_id,
            title=group[0].title,
            severity=max((f.severity for f in group), key=lambda s: s.rank),
            count=len(group),
            fix_line=first_line(group[0].fix),
        )
        for rule_id, group in groups.items()
    ]
    fixes.sort(key=lambda t: (-t.severity.rank, -t.count, t.rule_id))
    return fixes[:n]


def meaning(findings: list[Finding], files_checked: int) -> str:
    """One factual sentence (counts, no adjectives) shared by the terminal and the report."""
    if not findings:
        return f"We found no quantum-vulnerable cryptography in {files_checked} files checked."
    files = len({f.location.path for f in findings})
    noun = "place" if len(findings) == 1 else "places"
    fnoun = "file" if files == 1 else "files"
    return (
        f"We found {len(findings)} {noun} in {files} {fnoun} that use encryption "
        "future quantum computers could break."
    )


_REASON_LABEL = {"inline": "inline", "ignore-file": "ignore file", "baseline": "baseline"}


def findings_summary(findings: Iterable[Finding]) -> str:
    """'5 findings: 4 high-risk, 1 medium' (high-risk = critical + high); active only."""
    counts = counts_by_severity(findings)
    total = sum(counts.values())
    if total == 0:
        return "0 findings"
    high = counts[Severity.CRITICAL] + counts[Severity.HIGH]
    noun = "finding" if total == 1 else "findings"
    if high == total:
        return f"{total} {noun}, all high-risk"
    parts = [f"{high} high-risk"] if high else []
    parts += [
        f"{n} {sev.value}" for sev, n in counts.items() if n and sev.rank < Severity.HIGH.rank
    ]
    return f"{total} {noun}: {', '.join(parts)}"


def accepted_summary(findings: Iterable[Finding]) -> str:
    """'3 accepted-risk findings (1 inline, 2 baseline)' or '' when there are none."""
    by_reason: dict[str, int] = {}
    for finding in findings:
        if finding.accepted is not None:
            label = _REASON_LABEL[finding.accepted]
            by_reason[label] = by_reason.get(label, 0) + 1
    total = sum(by_reason.values())
    if not total:
        return ""
    noun = "finding" if total == 1 else "findings"
    detail = ", ".join(f"{n} {label}" for label, n in by_reason.items())
    return f"{total} accepted-risk {noun} ({detail})"


def no_code_message(result: ScanResult) -> str | None:
    """Why a score would be misleading (nothing to check), or None when it is meaningful."""
    if result.findings:
        return None
    folder = Path(result.root).resolve().name or "this folder"
    hint = "Run it from your project folder, or pass a path: quantum-scan path/to/project"
    if result.stats.files_checked == 0:
        return f"No code files found in {folder}. {hint}"
    if result.stats.files_code == 0:
        return f"No Python, JavaScript or TypeScript files found in {folder}. {hint}"
    return None
