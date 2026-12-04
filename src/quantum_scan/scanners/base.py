"""The one interface every scanner implements (ARCHITECTURE.md: pluggable scanners)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from quantum_scan.models import Finding, PathKind


@dataclass(frozen=True, slots=True)
class SourceFile:
    """A file the walker decided is safe and worth reading."""

    path: Path  # absolute, resolved, inside the scan root
    relpath: str  # POSIX-style, relative to the scan root (used in findings)
    size: int
    language: str | None  # "python" | "javascript" | "typescript" | None (other text)
    path_kind: PathKind  # "test" / "example" for test, fixture, example, sample dirs


class Scanner(Protocol):
    """Turns files into findings. Must not do network IO or print anything."""

    name: str

    def scan(self, files: Sequence[SourceFile]) -> list[Finding]:
        """Return findings with `fingerprint` set and `accepted` left as None."""
        ...
