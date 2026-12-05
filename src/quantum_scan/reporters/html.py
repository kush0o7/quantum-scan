"""One self-contained, offline report.html (ADR 0004). Everything is escaped by Jinja2."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from quantum_scan.models import AcceptedReason, Finding, ScanResult, Severity
from quantum_scan.scoring import (
    SCORE_VERSION,
    accepted_summary,
    findings_summary,
    grade,
    meaning,
    no_code_message,
    score,
    top_fixes,
)

_ACCEPTED_REASONS: dict[AcceptedReason, str] = {
    "inline": "a `quantum-scan: ignore` comment in the code",
    "ignore-file": "the path is listed in .quantum-scan-ignore",
    "baseline": "it was already in the baseline file",
}


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("quantum_scan.reporters", "templates"),
        autoescape=select_autoescape(["html", "j2"], default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def executive_summary(result: ScanResult) -> list[str]:
    """3-5 plain sentences a compliance manager can forward."""
    active = result.active
    checked = (
        f"We checked {result.stats.files_checked} files for encryption and digital signatures "
        "(the math that keeps data private and proves who sent it) that future quantum "
        "computers are expected to break."
    )
    if not active:
        found = "We found no such uses, so no changes are needed today."
    else:
        found = f"We found {findings_summary(active)}."
        found = found.replace(", all high-risk.", " (all high-risk).")
    why = (
        "This matters because the US standards body NIST plans to deprecate (phase out) RSA and "
        "elliptic-curve encryption after 2030 and disallow it after 2035, and attackers can "
        "record encrypted data today to decrypt it later."
    )
    plan = (
        "The plan: fix the highest-risk findings first (listed in this report), switch them to "
        "NIST's post-quantum algorithms (ML-KEM and ML-DSA), then re-run this scan to track "
        "progress."
        if active
        else "The plan: re-run this scan regularly so new uses of vulnerable encryption are "
        "caught early."
    )
    return [checked, found, why, plan]


@dataclass(slots=True)
class Location:
    path: str
    line: int
    snippet: str


@dataclass(slots=True)
class RuleGroup:
    """All active findings of one rule: the text is shown once, then every place."""

    rule_id: str
    title: str
    severity: Severity
    message: str
    why: str
    fix: str
    refs: list[str]
    locations: list[Location]


def _http_refs(finding: Finding) -> list[str]:
    return [r for r in finding.references if r.startswith(("https://", "http://"))]


def group_by_rule(findings: list[Finding]) -> list[tuple[Severity, list[RuleGroup]]]:
    """Severity headings, each with one group per rule (most places first)."""
    by_rule: dict[str, list[Finding]] = {}
    for finding in findings:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    groups: list[RuleGroup] = []
    for rule_id, items in by_rule.items():
        first = items[0]
        groups.append(
            RuleGroup(
                rule_id=rule_id,
                title=first.title,
                severity=max((f.severity for f in items), key=lambda s: s.rank),
                message=first.message,
                why=first.why,
                fix=first.fix,
                refs=_http_refs(first),
                locations=[
                    Location(f.location.path, f.location.line, f.snippet)
                    for f in sorted(items, key=lambda f: (f.location.path, f.location.line))
                ],
            )
        )
    result: list[tuple[Severity, list[RuleGroup]]] = []
    for severity in sorted(Severity, key=lambda s: -s.rank):
        in_level = sorted(
            (g for g in groups if g.severity is severity),
            key=lambda g: (-len(g.locations), g.rule_id),
        )
        if in_level:
            result.append((severity, in_level))
    return result


def render_html(result: ScanResult, *, today: date | None = None) -> str:
    """Render the full report page as a string."""
    value = score(result.findings)
    active = result.active
    context: dict[str, Any] = {
        "folder": Path(result.root).resolve().name or "scanned folder",
        "date": (today or date.today()).isoformat(),
        "files_checked": result.stats.files_checked,
        "no_code": no_code_message(result),
        "score": value,
        "grade": grade(value),
        "meaning": meaning(active, result.stats.files_checked),
        "summary": executive_summary(result),
        "fixes": top_fixes(active),
        "groups": group_by_rule(active),
        "accepted": result.accepted,
        "accepted_summary": accepted_summary(result.findings),
        "warnings": result.warnings,
        "reasons": _ACCEPTED_REASONS,
        "tool_version": result.tool_version,
        "rules_version": result.rules_version,
        "score_version": SCORE_VERSION,
    }
    return _env().get_template("report.html.j2").render(context)
