"""One self-contained, offline report.html (ADR 0004). Everything is escaped by Jinja2."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from quantum_scan.models import AcceptedReason, Finding, ScanResult, Severity
from quantum_scan.scope import CHECKED, NOT_CHECKED
from quantum_scan.scoring import (
    SCORE_VERSION,
    accepted_summary,
    counts_by_severity,
    dependency_name,
    dependency_note,
    dependency_role,
    findings_summary,
    grade,
    is_trust_store,
    meaning,
    no_code_message,
    score,
    scored,
    top_fixes,
)
from quantum_scan.walker import read_bounded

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
    active = scored(result.active)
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
        "This matters because NIST's transition plan (IR 8547) deprecates (phases out) RSA and "
        "elliptic-curve encryption after 2030 and disallows it after 2035, and attackers can "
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


@dataclass(slots=True)
class Dependency:
    name: str
    role: str
    path: str
    line: int
    note: str
    used: bool


SECTION_TITLES = {
    "code": "Code and keys",
    "config": "Configuration files",
    "certificate": "Certificates",
}


def section_groups(
    active: list[Finding],
) -> list[tuple[str, list[tuple[Severity, list[RuleGroup]]]]]:
    """Scored findings split into Code / Configuration / Certificates, empty ones left out."""
    out = []
    for kind, title in SECTION_TITLES.items():
        items = [f for f in active if f.kind == kind]
        if items:
            out.append((title, group_by_rule(items)))
    return out


def dependency_rows(active: list[Finding]) -> tuple[list[Dependency], list[Dependency]]:
    """Inventory split into (direct or unknown, transitive); used-in-code ones first."""
    rows = [
        Dependency(
            name=dependency_name(f),
            role=dependency_role(f),
            path=f.location.path,
            line=f.location.line,
            note=dependency_note(f),
            used=dependency_note(f).startswith("used in code"),
        )
        for f in active
        if f.kind == "dependency"
    ]
    rows.sort(key=lambda d: (not d.used, d.name))
    return [d for d in rows if d.role != "transitive"], [d for d in rows if d.role == "transitive"]


@dataclass(slots=True)
class Light:
    color: str  # red | amber | green | grey
    label: str
    sentence: str


def traffic_light(result: ScanResult) -> Light:
    """Red if any high/critical, amber if only medium/low, green if none."""
    if no_code_message(result) is not None:
        return Light("grey", "Nothing checked", "No Python, JavaScript or TypeScript files found.")
    counts = counts_by_severity(scored(result.active))
    urgent = counts[Severity.CRITICAL] + counts[Severity.HIGH]
    rest = counts[Severity.MEDIUM] + counts[Severity.LOW]
    if urgent:
        noun = "place" if urgent == 1 else "places"
        return Light(
            "red",
            "Act now",
            f"{urgent} high-risk {noun} use encryption that quantum "
            "computers are expected to break. Fix these first.",
        )
    if rest:
        noun = "place" if rest == 1 else "places"
        return Light(
            "amber",
            "Plan this year",
            f"No high-risk findings, but {rest} lower-risk "
            f"{noun} should be scheduled for migration.",
        )
    return Light(
        "green", "Ready", "No quantum-vulnerable cryptography found in the files we checked."
    )


def bank_statement(result: ScanResult, scan_date: date) -> list[str]:
    """3-4 honest sentences with this scan's real numbers, scope and date (no promises)."""
    active = scored(result.active)
    counts = counts_by_severity(active)
    folder = Path(result.root).resolve().name or "the project"
    first = (
        f"On {scan_date.isoformat()} we ran the open-source tool quantum-scan "
        f"{result.tool_version} on {folder} and checked {result.stats.files_checked} files "
        f"({CHECKED})."
    )
    if active:
        files = len({f.location.path for f in active})
        high = counts[Severity.CRITICAL] + counts[Severity.HIGH]
        second = (
            f"It found {len(active)} places in {files} files that use RSA or elliptic-curve "
            "cryptography, which NIST's transition plan (IR 8547) deprecates after 2030 "
            f"({high} high-risk, {counts[Severity.MEDIUM]} medium, {counts[Severity.LOW]} low)."
        )
    else:
        second = (
            "It found no use of RSA, elliptic-curve or Diffie-Hellman cryptography in those files."
        )
    third = f"It did not check: {NOT_CHECKED}."
    fourth = (
        "This is an automated code scan, not a full cryptographic audit or a compliance "
        "certification."
    )
    return [first, second, third, fourth]


def _small(path: Path) -> str | None:
    """Read at most 64 KB of a regular file; None for FIFOs, symlinks, devices, errors."""
    try:
        return read_bounded(path, 65536).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def find_git_commit(root: Path) -> str | None:
    """Short commit id read straight from .git (no git binary run, nothing executed).

    The repository is untrusted: every read is bounded and refuses symlinks and non-files.
    """
    try:
        base = root.resolve()
        for folder in (base, *base.parents[:3]):
            git = folder / ".git"
            if git.is_symlink() or not git.is_dir():
                continue
            head = (_small(git / "HEAD") or "").strip()
            if head.startswith("ref: "):
                ref = head[5:].strip()
                if not ref.startswith("refs/") or ".." in ref.split("/"):
                    return None
                head = (_small(git / ref) or "").strip()
                if not head:
                    for line in (_small(git / "packed-refs") or "").splitlines():
                        if line.endswith(" " + ref):
                            head = line.split(" ", 1)[0]
            commit = head[:40]
            if len(commit) >= 7 and all(c in "0123456789abcdef" for c in commit):
                return commit[:10]
            return None
    except (OSError, ValueError):
        return None
    return None


def render_html(result: ScanResult, *, today: date | None = None) -> str:
    """Render the full report page as a string."""
    value = score(result.findings)
    active = scored(result.active)
    direct_deps, transitive_deps = dependency_rows(result.active)
    trust_stores = [f for f in result.active if is_trust_store(f)]
    context: dict[str, Any] = {
        "folder": Path(result.root).resolve().name or "scanned folder",
        "scanned_path": result.root,
        "git_commit": find_git_commit(Path(result.root)),
        "light": traffic_light(result),
        "bank": bank_statement(result, today or date.today()),
        "checked": CHECKED,
        "not_checked": NOT_CHECKED,
        "date": (today or date.today()).isoformat(),
        "files_checked": result.stats.files_checked,
        "no_code": no_code_message(result),
        "score": value,
        "grade": grade(value),
        "meaning": meaning(active, result.stats.files_checked),
        "summary": executive_summary(result),
        "fixes": top_fixes(active),
        "sections": section_groups(active),
        "trust_stores": [(f.location.path, f.snippet) for f in trust_stores],
        "direct_deps": direct_deps,
        "transitive_deps": transitive_deps,
        "accepted": result.accepted,
        "accepted_summary": accepted_summary(result.findings),
        "warnings": result.warnings,
        "reasons": _ACCEPTED_REASONS,
        "tool_version": result.tool_version,
        "rules_version": result.rules_version,
        "score_version": SCORE_VERSION,
    }
    return _env().get_template("report.html.j2").render(context)
