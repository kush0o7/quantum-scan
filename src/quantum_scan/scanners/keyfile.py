"""Key-file scanner: finds private keys committed to the repository.

Reports the location and a short fingerprint only. The key material is never copied
into a finding, snippet, report or log.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

from quantum_scan.accepted import directive_covers, inline_directives
from quantum_scan.models import CryptoInfo, Finding, Location, RiskContext, Severity
from quantum_scan.rule import Rule
from quantum_scan.scanners.base import SourceFile
from quantum_scan.walker import read_source

RULE_ID = "any.private-key.committed"
MAX_BYTES = 256 * 1024
_MARKER = b"PRIVATE KEY-----"
_HEADER = re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?)PRIVATE KEY-----")
_BODY = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
_NOISE = re.compile(
    r"(?mi)^[ \t]*(?:#|//|\*)?[ \t]*(?:Proc-Type|DEK-Info):[^\n]*$|^[ \t]*(?:#|//|\*)[ \t]?"
)
_FILLER = re.compile(r"\\r|\\n|[\s\"'`+,;]")  # newlines, escaped newlines, quotes, joins
_ALGORITHM = {"RSA ": "RSA", "EC ": "EC", "DSA ": "DSA"}
WINDOW = 4096


def _fingerprint(body: str) -> str:
    return hashlib.sha256(body.encode("ascii")).hexdigest()[:16]


class KeyFileScanner:
    name = "keyfile"

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rule = next((r for r in rules if r.id == RULE_ID), None)

    def scan(self, files: Sequence[SourceFile]) -> list[Finding]:
        if self.rule is None:
            return []
        out: list[Finding] = []
        for file in files:
            if file.size > MAX_BYTES:
                continue
            data = read_source(file, MAX_BYTES)
            if data is None or _MARKER not in data:
                continue
            out.extend(self._scan_text(file, data.decode("utf-8", errors="replace")))
        return out

    def _scan_text(self, file: SourceFile, text: str) -> list[Finding]:
        assert self.rule is not None
        rule = self.rule
        lines = text.splitlines()
        findings: list[Finding] = []
        for index, header in enumerate(_HEADER.finditer(text)):
            tail = _FILLER.sub("", _NOISE.sub("", text[header.end() : header.end() + WINDOW]))
            body = _BODY.match(tail)
            if body is None:  # a mention of the header, not a key (docs, regexes, messages)
                continue
            line = text.count("\n", 0, header.start()) + 1
            kind = header.group(1)
            fp = _fingerprint(body.group())
            label = f"{kind.strip() or 'PKCS#8'} private key"
            severity = rule.severity if file.path_kind == "source" else Severity.HIGH
            finding = Finding(
                rule_id=rule.id,
                title=rule.title,
                severity=severity,
                confidence=rule.confidence,
                location=Location(file.relpath, line, 0, line, 0),
                snippet=f"{label}, SHA-256 fingerprint {fp} (key not shown)",
                message=rule.message,
                why=rule.why,
                fix=rule.fix,
                references=rule.references,
                compliance=rule.compliance,
                crypto=CryptoInfo(_ALGORITHM.get(kind, "unknown"), "key-material", "unknown"),  # type: ignore[arg-type]
                risk=RiskContext(quantum_exposure=rule.quantum_exposure, path_kind=file.path_kind),
                language="any",
                library=rule.library,
                fingerprint=hashlib.sha256(
                    f"{rule.id}\0{file.relpath}\0{fp}\0{index}".encode()
                ).hexdigest()[:32],
            )
            if directive_covers(inline_directives(lines, line, line), rule.id):
                finding.accepted = "inline"
            findings.append(finding)
        return findings
