"""Accepted risk (ADR 0004): inline comments, `.quantum-scan-ignore`, and baselines.

Accepted findings are kept and reported; they never count toward the score or --fail-on.
Precedence: inline > ignore-file > baseline.

Baselines are relative to the scan root: fingerprints include the path relative to the root
that was scanned, so write and use a baseline from the same root. Fingerprints are stable
across line shifts and secret rotation but change when a call is renamed or moved to
another file.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from quantum_scan.models import Finding
from quantum_scan.walker import read_bounded

BASELINE_VERSION = 1
MAX_BASELINE_BYTES = 10_000_000
MAX_BASELINE_ENTRIES = 1_000_000
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{32}")
_INLINE_RE = re.compile(r"quantum-scan:\s*ignore(?:\[([^\]]*)\])?")


class BaselineError(Exception):
    """The baseline file cannot be used. The message says what to do."""


_DIRECTIVE_RE = re.compile(r"quantum-scan:\s*ignore(?![\w-])(?:\[([^\]]*)\])?")
_COMMENT_LEADERS = ("#", "//", "/*", "*")


def _comment_part(line: str) -> str | None:
    """The comment text of `line` (after a comment leader that is outside any string)."""
    stripped = line.lstrip()
    if stripped.startswith("*"):
        return stripped[1:]
    quote = ""
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch == "#":
            return line[i + 1 :]
        elif line.startswith(("//", "/*"), i):
            return line[i + 2 :]
        i += 1
    return None


def inline_directives(
    lines: Sequence[str], start: int, end: int | None = None
) -> list[tuple[int, frozenset[str] | None]]:
    """`quantum-scan: ignore[...]` comments relevant to a finding spanning `start..end`.

    Looks at every line of the span, and at the line above only if it is a comment-only
    line. Returns (line number, ids); ids None means "all rules", `ignore[]` is an empty set.
    The marker must sit in a real comment (after `#`, `//`, `/*` or a leading `*`), so a
    marker inside a string literal is ignored; `ignored` / `ignore-me` do not count.
    """
    found: list[tuple[int, frozenset[str] | None]] = []
    last = max(end if end is not None else start, start)
    for number in range(start - 1, last + 1):
        if not 1 <= number <= len(lines):
            continue
        text = lines[number - 1]
        if number == start - 1 and not text.lstrip().startswith(_COMMENT_LEADERS):
            continue
        comment = _comment_part(text)
        if comment is None:
            continue
        for match in _DIRECTIVE_RE.finditer(comment):
            listed = match.group(1)
            if listed is None:
                found.append((number, None))
            else:
                ids = {part.strip() for part in listed.split(",") if part.strip()}
                found.append((number, frozenset(ids)))
    return found


def directive_covers(directives: Sequence[tuple[int, frozenset[str] | None]], rule_id: str) -> bool:
    return any(ids is None or rule_id in ids for _, ids in directives)


def inline_suppressed(
    lines: Sequence[str], line: int, rule_id: str, end_line: int | None = None
) -> bool:
    """True if a directive on the finding's lines (or a comment line above) covers `rule_id`."""
    return directive_covers(inline_directives(lines, line, end_line), rule_id)


def apply_ignore_and_baseline(
    findings: Iterable[Finding], ignore_spec: Any | None, baseline: set[str] | None
) -> None:
    """Mark findings accepted in place; never overrides an earlier (higher-precedence) reason."""
    for finding in findings:
        if finding.accepted is not None:
            continue
        if ignore_spec is not None and ignore_spec.match_file(finding.location.path):
            finding.accepted = "ignore-file"
        elif baseline and finding.fingerprint in baseline:
            finding.accepted = "baseline"


def write_baseline(path: Path, findings: Iterable[Finding]) -> None:
    """Write ALL given findings (active and accepted) as a baseline.

    Refuses symlinks and non-regular targets; writes atomically (temp file + replace).
    """
    hint = "Choose a normal file path, e.g. `quantum-scan --write-baseline baseline.json`."
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        mode = None
    except OSError as exc:
        raise BaselineError(f"Cannot write baseline {path} ({exc}). {hint}") from exc
    if mode is not None and (stat.S_ISLNK(mode) or not stat.S_ISREG(mode)):
        raise BaselineError(
            f"Refusing to write baseline {path}: it is a symlink or not a regular file. {hint}"
        )
    entries = sorted(
        (
            {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "path": f.location.path}
            for f in findings
        ),
        key=lambda e: (e["path"], e["rule_id"], e["fingerprint"]),
    )
    payload = {"version": BASELINE_VERSION, "tool": "quantum-scan", "findings": entries}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".baseline-", suffix=".tmp")
    except OSError as exc:
        raise BaselineError(f"Cannot write baseline {path} ({exc}). {hint}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2) + "\n")
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise BaselineError(f"Cannot write baseline {path} ({exc}). {hint}") from exc


def load_baseline(path: Path) -> set[str]:
    """Fingerprints in a baseline file; `BaselineError` (with a fix) if unusable."""
    hint = f"Fix the JSON, or regenerate it with `quantum-scan --write-baseline {path}`."
    try:
        raw = read_bounded(path, MAX_BASELINE_BYTES)
    except FileNotFoundError:
        raise BaselineError(
            f"Baseline file not found: {path}. Create one with "
            f"`quantum-scan --write-baseline {path}`."
        ) from None
    except OSError as exc:
        raise BaselineError(f"Cannot read baseline file {path} ({exc}). {hint}") from exc
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:  # JSONDecodeError and UnicodeDecodeError
        raise BaselineError(f"Baseline file {path} is not valid JSON. {hint}") from exc
    if (
        not isinstance(data, dict)
        or type(data.get("version")) is not int
        or data["version"] != BASELINE_VERSION
    ):
        got = data.get("version") if isinstance(data, dict) else None
        raise BaselineError(
            f"Baseline file {path} has unsupported version {got!r} "
            f"(expected {BASELINE_VERSION}). {hint}"
        )
    entries = data.get("findings")
    if not isinstance(entries, list):
        raise BaselineError(f"Baseline file {path} has no `findings` list. {hint}")
    if len(entries) > MAX_BASELINE_ENTRIES:
        raise BaselineError(
            f"Baseline file {path} has more than {MAX_BASELINE_ENTRIES} entries. {hint}"
        )
    fingerprints: set[str] = set()
    for entry in entries:
        fp = entry.get("fingerprint") if isinstance(entry, dict) else None
        if not isinstance(fp, str) or not _FINGERPRINT_RE.fullmatch(fp):
            raise BaselineError(
                f"Baseline file {path} has an entry without a valid fingerprint. {hint}"
            )
        fingerprints.add(fp)
    return fingerprints
