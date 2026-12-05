"""Scan orchestration used by the CLI. Does no printing."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from quantum_scan import __version__
from quantum_scan.accepted import apply_ignore_and_baseline, load_baseline
from quantum_scan.models import Finding, ScanResult, ScanStats
from quantum_scan.rule import Rule
from quantum_scan.rule_loader import load_rules
from quantum_scan.scanners.base import Scanner, SourceFile
from quantum_scan.scanners.certificate import CertificateScanner
from quantum_scan.scanners.code import CodeScanner
from quantum_scan.scanners.config import ConfigScanner
from quantum_scan.scanners.dependencies import DependencyScanner, link_to_code
from quantum_scan.scanners.keyfile import KeyFileScanner
from quantum_scan.walker import load_ignore_spec, walk


def rules_version(rules: Sequence[Rule]) -> str:
    """12 hex chars identifying the rule set: hash of sorted (id, full rule definition).

    `Rule.source_file` is only a display name, so the dataclass repr (every field) stands
    in for the YAML text.
    """
    digest = hashlib.sha256()
    for rule in sorted(rules, key=lambda r: r.id):
        digest.update(f"{rule.id}\0{rule!r}\0".encode())
    return digest.hexdigest()[:12]


def _warnings(code: CodeScanner) -> list[str]:
    """Plain-English, content-free notes for things that reduced coverage."""
    out = list(code.rule_errors)
    out.extend(code.inline_warnings)
    if code.stats.crashed:
        out.append(
            f"{code.stats.crashed} files could not be scanned because the parser crashed "
            "(they are listed as skipped)"
        )
    if code.stats.timeouts:
        out.append(f"{code.stats.timeouts} files took too long and were skipped")
    return out


def run_scan(
    root: Path,
    *,
    rules: Sequence[Rule] | None = None,
    baseline: Path | None = None,
    progress: Callable[[int, int], None] | None = None,
) -> ScanResult:
    """Walk `root`, run all scanners, apply accepted-risk rules, return a ScanResult.

    Raises BaselineError, RuleError or ScanPathError with an actionable message.
    """
    started = time.perf_counter()
    baseline_fps = load_baseline(baseline) if baseline is not None else None
    active_rules = list(rules) if rules is not None else load_rules()
    walked = walk(root)
    code = CodeScanner(active_rules, progress=progress)
    deps = DependencyScanner(active_rules)
    scanners: list[Scanner] = [
        code,
        KeyFileScanner(active_rules),
        deps,
        ConfigScanner(active_rules),
        CertificateScanner(active_rules),
    ]
    findings: list[Finding] = []
    files: list[SourceFile] = walked.files
    for scanner in scanners:
        findings.extend(scanner.scan(files))
    link_to_code([f for f in findings if f.kind == "dependency"], findings)
    findings.sort(key=lambda f: (f.location.path, f.location.line, f.location.column, f.rule_id))
    apply_ignore_and_baseline(findings, load_ignore_spec(root), baseline_fps)

    reasons = dict(walked.skipped)
    for reason, count in code.stats.skipped.items():
        reasons[reason] = reasons.get(reason, 0) + count
    skipped = sum(reasons.values())
    stats = ScanStats(
        files_seen=len(files) + sum(walked.skipped.values()),
        files_checked=len(files),
        files_code=sum(1 for f in files if f.language is not None),
        files_scanned=code.stats.files_scanned,
        files_skipped=skipped,
        duration_seconds=time.perf_counter() - started,
        skipped_reasons=reasons,
    )
    return ScanResult(
        warnings=_warnings(code),
        root=str(root),
        findings=findings,
        stats=stats,
        tool_version=__version__,
        rules_version=rules_version(active_rules),
    )
