"""Config scanner: classical-only crypto settings in nginx, Apache, SSH, Kubernetes,
Terraform and app config files. Rules are YAML data (`config` clauses); matching is per line.

Offline and read-only. Files are read with the same bounded, symlink-refusing reader as the
other scanners.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from functools import lru_cache

from quantum_scan.accepted import directive_covers, inline_directives
from quantum_scan.models import Finding, Location, RiskContext
from quantum_scan.redact import make_snippet
from quantum_scan.rule import ConfigMatch, MatchClause, Rule
from quantum_scan.scanners.base import SourceFile
from quantum_scan.walker import read_source

MAX_BYTES = 1_000_000
_BLANKS = re.compile(r"[ \t]{2,}")
MAX_LINE = 2000  # longer lines are ignored (minified or generated, and a ReDoS limit)


@lru_cache(maxsize=512)
def glob_regex(glob: str) -> re.Pattern[str]:
    """`*` stays in one folder, `**/` spans folders, no `/` means 'file name anywhere'."""
    anywhere = "/" not in glob
    out, i = [], 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    body = "".join(out)
    return re.compile(("(?:.*/)?" if anywhere else "") + body + r"\Z", re.IGNORECASE)


def _matches(clause: ConfigMatch, relpath: str) -> bool:
    return any(glob_regex(g).match(relpath) for g in clause.files)


class ConfigScanner:
    name = "config"

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = [r for r in rules if r.kind == "config"]
        self._patterns: dict[tuple[str, str], re.Pattern[str]] = {}

    def _compiled(self, pattern: str) -> re.Pattern[str]:
        key = ("p", pattern)
        if key not in self._patterns:
            self._patterns[key] = re.compile(pattern)
        return self._patterns[key]

    def scan(self, files: Sequence[SourceFile]) -> list[Finding]:
        if not self.rules:
            return []
        out: list[Finding] = []
        for file in files:
            if file.size > MAX_BYTES:
                continue
            wanted = [
                (rule, clause)
                for rule in self.rules
                for clause in rule.match
                if clause.config is not None and _matches(clause.config, file.relpath)
            ]
            if not wanted:
                continue
            data = read_source(file, MAX_BYTES)
            if data is None:
                continue
            text = data.decode("utf-8", errors="replace")
            out.extend(self._scan_file(file, text, wanted))
        return out

    def _scan_file(
        self, file: SourceFile, text: str, wanted: list[tuple[Rule, MatchClause]]
    ) -> list[Finding]:
        lines = text.splitlines()
        findings: list[Finding] = []
        seen: set[tuple[str, int]] = set()
        for rule, clause in wanted:
            cfg = clause.config
            if cfg is None:
                continue
            if cfg.when_file and not re.search(cfg.when_file, text):
                continue
            if any(re.search(p, text) for p in rule.exclude_if_file_matches):
                continue
            pattern = self._compiled(cfg.pattern)
            for number, line in enumerate(lines, start=1):
                if len(line) > MAX_LINE or (rule.id, number) in seen:
                    continue
                stripped = line.lstrip()
                if stripped.startswith(("#", "//", ";")) and "quantum-scan" not in stripped:
                    continue  # commented-out setting
                # Collapse runs of blanks: rules use `\s+` and long runs cost quadratic time.
                if pattern.search(_BLANKS.sub(" ", line)) is None:
                    continue
                seen.add((rule.id, number))
                findings.append(self._finding(rule, file, lines, number, len(findings)))
        return findings

    @staticmethod
    def _finding(
        rule: Rule, file: SourceFile, lines: list[str], number: int, index: int
    ) -> Finding:
        severity = rule.severity if file.path_kind == "source" else rule.severity.downgraded()
        key = " ".join(lines[number - 1].split())
        finding = Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=severity,
            confidence=rule.confidence,
            location=Location(file.relpath, number, 0, number, 0),
            snippet=make_snippet(lines, number, number),
            message=rule.message,
            why=rule.why,
            fix=rule.fix,
            references=rule.references,
            compliance=rule.compliance,
            crypto=rule.crypto,
            risk=RiskContext(quantum_exposure=rule.quantum_exposure, path_kind=file.path_kind),
            language="any",
            library=rule.library,
            fingerprint=hashlib.sha256(
                f"{rule.id}\0{file.relpath}\0{key}\0{index}".encode()
            ).hexdigest()[:32],
            kind="config",
        )
        if directive_covers(inline_directives(lines, number, number), rule.id):
            finding.accepted = "inline"
        return finding
