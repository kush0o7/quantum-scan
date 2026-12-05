"""Core data model shared by every scanner, the engine and all reporters.

These types are the contract between components (see ARCHITECTURE.md). Keep them
plain, immutable where possible, and free of IO.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal


class Severity(StrEnum):
    """How urgent a finding is. Order matters: see `rank`. Policy: docs/adr/0007."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is more severe (critical=4 ... info=0)."""
        return _SEVERITY_RANK[self]

    def downgraded(self) -> Severity:
        """One level less severe (info stays info). Used for test/fixture paths."""
        order = list(Severity)
        index = order.index(self)
        return order[min(index + 1, len(order) - 1)]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(StrEnum):
    """How sure the rule is that this is a real quantum-vulnerable use."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


Algorithm = Literal["RSA", "ECDSA", "ECDH", "EC", "EdDSA", "X25519", "X448", "DH", "DSA", "unknown"]
Primitive = Literal[
    "keygen",
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "key-exchange",
    "key-load",
    "key-material",
    "unknown",
]
Usage = Literal["confidentiality", "authentication", "unknown"]
QuantumExposure = Literal["harvest-now-decrypt-later", "future-forgery", "exposed-now"]
PathKind = Literal["source", "test", "example"]
AcceptedReason = Literal["inline", "ignore-file", "baseline"]


@dataclass(frozen=True, slots=True)
class CryptoInfo:
    """What cryptography a rule (or finding) is about."""

    algorithm: Algorithm = "unknown"
    primitive: Primitive = "unknown"
    usage: Usage = "unknown"


@dataclass(frozen=True, slots=True)
class Location:
    """1-based line and column; `path` is POSIX-style, relative to the scan root."""

    path: str
    line: int
    column: int
    end_line: int
    end_column: int


@dataclass(frozen=True, slots=True)
class RiskContext:
    """Inputs for Mosca-style risk scoring (v0.3). Stored now so no re-scan is needed."""

    quantum_exposure: QuantumExposure
    path_kind: PathKind = "source"
    key_size: int | None = None
    curve: str | None = None
    data_shelf_life_years: float | None = None  # unknown in v0.1
    migration_effort: str | None = None  # unknown in v0.1


@dataclass(slots=True)
class Finding:
    """One detected use of quantum-vulnerable cryptography (or a committed key)."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    location: Location
    snippet: str  # matched source line(s); NEVER key material (redacted by key scanners)
    message: str  # plain English, first thing a user reads
    why: str
    fix: str  # must contain a copy-paste snippet or command
    references: tuple[str, ...]
    compliance: tuple[str, ...]
    crypto: CryptoInfo
    risk: RiskContext
    language: str  # "python", "javascript", "typescript", "any"
    library: str  # e.g. "cryptography", "node:crypto", "pem"
    fingerprint: str = ""  # stable id across line shifts; set by the engine
    accepted: AcceptedReason | None = None  # set => "accepted risk", not active
    kind: Literal["code", "dependency", "config", "certificate"] = "code"  # which scanner

    @property
    def is_active(self) -> bool:
        """Active findings count toward the score and --fail-on."""
        return self.accepted is None


@dataclass(slots=True)
class ScanStats:
    files_seen: int = 0
    files_checked: int = 0  # files the walker kept (what users mean by "files scanned")
    files_code: int = 0  # of files_checked, how many are Python/JavaScript/TypeScript
    files_scanned: int = 0  # passed the prefilter and were parsed/read
    files_skipped: int = 0  # binary, too large, unreadable, parse failure
    duration_seconds: float = 0.0
    skipped_reasons: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class ScanResult:
    root: str
    findings: list[Finding]
    stats: ScanStats
    tool_version: str
    rules_version: str
    # Plain-English problems the user should see (rule skipped, files that crashed the
    # parser or timed out). Never contains file contents.
    warnings: list[str] = field(default_factory=list)

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if f.is_active]

    @property
    def accepted(self) -> list[Finding]:
        return [f for f in self.findings if not f.is_active]
