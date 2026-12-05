"""MCP server (stdio): lets an AI assistant scan a folder and explain rules.

Read-only and local: it never writes files, never uses the network, and snippets are
redacted exactly like the CLI's. Needs the optional extra: pip install "quantum-scan[mcp]".
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from quantum_scan import __version__
from quantum_scan.models import Finding, ScanResult
from quantum_scan.redact import redact_snippet
from quantum_scan.rule_loader import load_rules
from quantum_scan.scan import run_scan
from quantum_scan.scope import CHECKED, NOT_CHECKED
from quantum_scan.scoring import counts_by_severity, grade, score, top_fixes

MAX_FINDINGS = 200

INSTRUCTIONS = (
    "quantum-scan finds quantum-vulnerable cryptography (RSA, elliptic curves, Diffie-Hellman) "
    "in source code and committed private keys, and suggests post-quantum fixes (ML-KEM, "
    "ML-DSA). It runs locally and never uploads code."
)

server = MCPServer("quantum-scan", instructions=INSTRUCTIONS, version=__version__)


def _finding(f: Finding) -> dict[str, Any]:
    return {
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "file": f.location.path,
        "line": f.location.line,
        "message": f.message,
        "snippet": redact_snippet(f.snippet),
        "fingerprint": f.fingerprint,
        "accepted": f.accepted,
    }


def scan_to_dict(result: ScanResult) -> dict[str, Any]:
    """The scan result as plain JSON-able data (counts, top fixes, redacted findings)."""
    active = result.active
    value = score(result.findings)
    counts = counts_by_severity(active)
    return {
        "tool_version": result.tool_version,
        "score": value,
        "grade": grade(value),
        "active_findings": len(active),
        "accepted_findings": len(result.accepted),
        "counts": {severity.value: n for severity, n in counts.items()},
        "files_checked": result.stats.files_checked,
        "checked": CHECKED,
        "not_checked": NOT_CHECKED,
        "top_fixes": [
            {
                "rule_id": t.rule_id,
                "title": t.title,
                "severity": t.severity.value,
                "places": t.count,
                "fix": t.fix_line,
            }
            for t in top_fixes(active)
        ],
        "findings": [_finding(f) for f in active[:MAX_FINDINGS]],
        "findings_truncated": len(active) > MAX_FINDINGS,
        "warnings": result.warnings,
    }


@server.tool()
def scan(path: str) -> dict[str, Any]:
    """Scan a local folder for quantum-vulnerable cryptography and return the results.

    Use when the user asks about quantum readiness, post-quantum cryptography (PQC),
    RSA or elliptic-curve usage in their code, harvest-now-decrypt-later risk, or a bank's
    or customer's post-quantum questionnaire. Returns a 0-100 score with letter grade,
    counts by severity, the top fixes, and each finding (rule id, file, line, redacted
    snippet). Checks Python, JavaScript/TypeScript, declared dependencies (inventory only),
    config files (nginx, Apache, SSH, Kubernetes, Terraform, JWT settings), certificates and
    committed private keys; it does not probe live TLS connections. Read-only, runs locally,
    no network.

    Args:
        path: Absolute or relative path of the folder (or file) to scan.
    """
    target = Path(path).expanduser()
    if not target.exists():
        return {"error": f"Path does not exist: {path}. Give an existing folder to scan."}
    return scan_to_dict(run_scan(target))


@server.tool()
def explain(rule_id: str) -> dict[str, Any]:
    """Explain one quantum-scan rule in plain English: what it finds, why, and how to fix it.

    Use after `scan` when the user asks what a finding means, why it matters, or how to
    migrate to ML-KEM or ML-DSA. Pass a rule_id from a finding, e.g.
    "py.cryptography.rsa-keygen".

    Args:
        rule_id: The rule id shown in a scan finding.
    """
    rules = {rule.id: rule for rule in load_rules()}
    rule = rules.get(rule_id)
    if rule is None:
        return {"error": f"No rule called '{rule_id}'.", "known_rule_ids": sorted(rules)}
    return {
        "rule_id": rule.id,
        "title": rule.title,
        "severity": rule.severity.value,
        "what_it_finds": " ".join(rule.message.split()),
        "why_it_matters": " ".join(rule.why.split()),
        "how_to_fix": rule.fix.rstrip(),
        "references": list(rule.references),
        "compliance_tags": list(rule.compliance),
    }


def serve() -> None:
    """Run the server on stdio (what `quantum-scan mcp` does)."""
    server.run("stdio")
