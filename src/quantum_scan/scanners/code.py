"""Code scanner (T1.5): prefilter -> resolve -> match -> findings, parallel over files."""

from __future__ import annotations

import hashlib
import os
import re
import signal
import time
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ProcessPoolExecutor, wait
from dataclasses import dataclass, field
from multiprocessing.process import BaseProcess

from quantum_scan.accepted import directive_covers, inline_directives
from quantum_scan.engine.callsite import CallSite
from quantum_scan.engine.javascript import dialect_for, resolve_javascript
from quantum_scan.engine.matcher import check_queries, match_rule, query_sites
from quantum_scan.engine.python import resolve_python
from quantum_scan.models import Finding, RiskContext
from quantum_scan.redact import make_snippet, mask_strings
from quantum_scan.rule import Rule
from quantum_scan.scanners.base import SourceFile
from quantum_scan.walker import read_source

EXCLUDE_SEARCH_BYTES = 256 * 1024
CHUNK_TIMEOUT_SECONDS = 60.0
PARALLEL_THRESHOLD = 32
CHUNK_SIZE = 16
MAX_WORKERS = 8  # cap; default is half the CPUs (see CodeScanner)


@dataclass(slots=True)
class CodeScanStats:
    files_scanned: int = 0  # passed the prefilter and were parsed
    files_prefiltered: int = 0  # no rule's trigger token (or excluded by the file regex)
    parse_errors: int = 0
    unreadable: int = 0
    timeouts: int = 0  # chunk exceeded the wall-clock limit (e.g. catastrophic regex)
    crashed: int = 0  # worker process died; the CLI should warn "N files not scanned"

    @property
    def skipped(self) -> dict[str, int]:
        out = {
            "parse-error": self.parse_errors,
            "unreadable": self.unreadable,
            "timeout": self.timeouts,
            "crashed": self.crashed,
        }
        return {k: v for k, v in out.items() if v}


class _Prepared:
    """Rules with their prefilter tokens (bytes) and exclusion regexes compiled once."""

    def __init__(self, rules: Sequence[Rule], known_ids: frozenset[str] = frozenset()) -> None:
        self.known_ids = known_ids or frozenset(r.id for r in rules)
        self.entries: list[tuple[Rule, tuple[bytes, ...], tuple[re.Pattern[str], ...]]] = [
            (
                rule,
                tuple(sorted(t.encode() for t in rule.prefilter_tokens())),
                tuple(re.compile(p) for p in rule.exclude_if_file_matches),
            )
            for rule in rules
        ]

    def for_language(
        self, language: str
    ) -> list[tuple[Rule, tuple[bytes, ...], tuple[re.Pattern[str], ...]]]:
        return [e for e in self.entries if language in e[0].languages or "any" in e[0].languages]


@dataclass(slots=True)
class _FileOutcome:
    relpath: str
    status: str  # "scanned" | "prefiltered" | "parse-error" | "unreadable"
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


_FileTuple = SourceFile  # picklable; `language` is never None for candidates


def _normalise(text: str) -> str:
    return " ".join(text.split())


_PUNCT_SPACE = re.compile(r"\s*([(),\[\]{}:=.])\s*")
_TRAILING_COMMA = re.compile(r",\s*([)\]}])")


def _call_key(call_text: str) -> str:
    """Whitespace-normalised call text with string literals masked (stable across secret
    rotation; nothing secret is ever hashed)."""
    text = _PUNCT_SPACE.sub(r"\1", mask_strings(call_text))
    return _TRAILING_COMMA.sub(r"\1", _normalise(text))


def fingerprint(rule_id: str, relpath: str, call_text: str, occurrence: int) -> str:
    raw = "\0".join((rule_id, relpath, _call_key(call_text), str(occurrence)))
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:32]


def _resolve(language: str, data: bytes, relpath: str) -> tuple[list[CallSite], str] | None:
    if language == "python":
        return resolve_python(data, relpath), "python"
    dialect = dialect_for(relpath)
    if dialect is None:
        return None
    return resolve_javascript(data, relpath, dialect=dialect), dialect


def _loc_key(site: CallSite) -> tuple[int, int, int, int]:
    loc = site.location
    return (loc.line, loc.column, loc.end_line, loc.end_column)


def _unknown_id_warnings(
    directives: Sequence[tuple[int, frozenset[str] | None]], known: frozenset[str], relpath: str
) -> list[str]:
    return [
        f"Unknown rule id '{rid}' in quantum-scan: ignore[...] at {relpath}:{number}"
        for number, ids in directives
        for rid in sorted(ids or ())
        if known and rid not in known
    ]


def _build_findings(
    rule: Rule,
    hits: list[tuple[CallSite, dict[str, object]]],
    file: _FileTuple,
    lines: list[str],
    counters: dict[tuple[str, str], int],
    known_ids: frozenset[str] = frozenset(),
    warnings: list[str] | None = None,
) -> list[Finding]:
    relpath, path_kind = file.relpath, file.path_kind
    language = file.language or ""
    seen: set[tuple[int, int, int, int]] = set()
    unique = []
    for site, caps in sorted(hits, key=lambda h: _loc_key(h[0])):
        key = _loc_key(site)
        if key not in seen:  # one finding per (rule, location), however many clauses/names hit
            seen.add(key)
            unique.append((site, caps))
    out: list[Finding] = []
    for site, caps in unique:
        text = _call_key(site.text) or _call_key(
            lines[site.location.line - 1] if 0 < site.location.line <= len(lines) else ""
        )
        index = counters.get((rule.id, text), 0)
        counters[(rule.id, text)] = index + 1
        key_size = caps.get("key_size")
        curve = caps.get("curve")
        loc = site.location
        finding = Finding(
            rule_id=rule.id,
            title=rule.title,
            # Test and example code is listed but ranked one level lower (ADR 0007).
            severity=rule.severity if path_kind == "source" else rule.severity.downgraded(),
            confidence=rule.confidence,
            location=loc,
            snippet=make_snippet(lines, loc.line, loc.end_line),
            message=rule.message,
            why=rule.why,
            fix=rule.fix,
            references=rule.references,
            compliance=rule.compliance,
            crypto=rule.crypto,
            risk=RiskContext(
                quantum_exposure=rule.quantum_exposure,
                path_kind=path_kind,
                key_size=key_size if isinstance(key_size, int) else None,
                curve=curve if isinstance(curve, str) else None,
            ),
            language=language,
            library=rule.library,
            fingerprint=fingerprint(rule.id, relpath, text, index),
        )
        directives = inline_directives(lines, loc.line, loc.end_line)
        if directive_covers(directives, rule.id):
            finding.accepted = "inline"
        if warnings is not None:
            warnings.extend(_unknown_id_warnings(directives, known_ids, relpath))
        out.append(finding)
    return out


def scan_file(prepared: _Prepared, file: _FileTuple) -> _FileOutcome:
    relpath, language = file.relpath, file.language or ""
    data = read_source(file)
    if data is None:
        return _FileOutcome(relpath, "unreadable")
    candidates = [e for e in prepared.for_language(language) if any(t in data for t in e[1])]
    if not candidates:
        return _FileOutcome(relpath, "prefiltered")
    text = data.decode("utf-8", errors="replace")
    # ReDoS mitigation (bounded, not solved): rule regexes are a trust boundary (see rule.py);
    # search only a prefix, and the per-chunk timeout bounds whatever remains.
    head = text[:EXCLUDE_SEARCH_BYTES]
    candidates = [e for e in candidates if not any(rx.search(head) for rx in e[2])]
    if not candidates:
        return _FileOutcome(relpath, "prefiltered")
    resolved = _resolve(language, data, relpath)
    if resolved is None:
        return _FileOutcome(relpath, "prefiltered")
    sites, dialect_key = resolved
    rules = [e[0] for e in candidates]
    extra = query_sites(rules, data, relpath, dialect_key)
    lines = text.split("\n")
    counters: dict[tuple[str, str], int] = {}
    findings: list[Finding] = []
    warnings: list[str] = []
    for rule in rules:
        hits = match_rule(rule, [*sites, *extra.get(rule.id, [])])
        findings.extend(
            _build_findings(rule, hits, file, lines, counters, prepared.known_ids, warnings)
        )
    return _FileOutcome(relpath, "scanned", findings, sorted(set(warnings)))


def _safe_scan_file(prepared: _Prepared, file: _FileTuple) -> _FileOutcome:
    try:
        return scan_file(prepared, file)
    except Exception:
        return _FileOutcome(file.relpath, "parse-error")


_WORKER_PREPARED: _Prepared | None = None


def _init_worker(rules: Sequence[Rule], known_ids: frozenset[str]) -> None:
    global _WORKER_PREPARED
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the parent handles Ctrl+C
    for rule in rules:
        check_queries(rule)  # warm this process's compiled-query cache
    _WORKER_PREPARED = _Prepared(rules, known_ids)


def _scan_chunk(files: list[_FileTuple]) -> list[_FileOutcome]:
    assert _WORKER_PREPARED is not None
    return [_safe_scan_file(_WORKER_PREPARED, f) for f in files]


def _terminate_pool(executor: ProcessPoolExecutor, spawned: list[BaseProcess]) -> None:
    """Kill every worker (a hung one never exits on its own), then release the executor."""
    # `_processes` is private API, but there is no public way to reach the workers on
    # Python < 3.14 (3.14 adds terminate_workers()).
    procs = list((getattr(executor, "_processes", None) or {}).values())
    spawned.extend(p for p in procs if p not in spawned)
    for proc in procs:
        if proc.is_alive():
            proc.terminate()
    executor.shutdown(wait=False, cancel_futures=True)
    for proc in spawned:  # includes any worker started while the pool was shutting down
        proc.join(timeout=2)
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=2)


class CodeScanner:
    name = "code"

    def __init__(
        self,
        rules: Sequence[Rule],
        *,
        parallel_threshold: int = PARALLEL_THRESHOLD,
        chunk_size: int = CHUNK_SIZE,
        max_workers: int | None = None,
        chunk_timeout: float = CHUNK_TIMEOUT_SECONDS,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        self.rule_errors: list[str] = []  # rules skipped at init, each with how to fix it
        usable: list[Rule] = []
        for rule in (r for r in rules if r.kind == "code"):
            problem = check_queries(rule)
            if problem is None:
                usable.append(rule)
            else:
                self.rule_errors.append(f"Rule {rule.id} was skipped: {problem}")
        self.rules = tuple(usable)
        self.known_ids = frozenset(r.id for r in rules)
        self.inline_warnings: list[str] = []  # e.g. unknown ids in `ignore[...]`
        self.parallel_threshold = parallel_threshold
        self.chunk_size = max(1, chunk_size)
        self.max_workers = max_workers or min(MAX_WORKERS, max(1, (os.cpu_count() or 2) // 2))
        self.chunk_timeout = chunk_timeout
        self.progress = progress
        self.stats = CodeScanStats()
        self.spawned: list[BaseProcess] = []  # every worker process started (for tests)

    def scan(self, files: Sequence[SourceFile]) -> list[Finding]:
        self.stats = CodeScanStats()
        self.inline_warnings = []
        langs = {lang for r in self.rules for lang in r.languages}
        candidates: list[_FileTuple] = [
            f for f in files if f.language is not None and (f.language in langs or "any" in langs)
        ]
        if len(candidates) > self.parallel_threshold:
            outcomes = self._scan_pool(candidates)
        else:
            outcomes = self._scan_inline(candidates)
        findings: list[Finding] = []
        for outcome in outcomes:
            self._count(outcome)
            findings.extend(outcome.findings)
            self.inline_warnings.extend(outcome.warnings)
        self.inline_warnings = sorted(set(self.inline_warnings))
        findings.sort(
            key=lambda f: (f.location.path, f.location.line, f.location.column, f.rule_id)
        )
        return findings

    def _count(self, outcome: _FileOutcome) -> None:
        stats = self.stats
        match outcome.status:
            case "scanned":
                stats.files_scanned += 1
            case "prefiltered":
                stats.files_prefiltered += 1
            case "parse-error":
                stats.parse_errors += 1
            case "timeout":
                stats.timeouts += 1
            case "crashed":
                stats.crashed += 1
            case _:
                stats.unreadable += 1

    def _tick(self, done: int, total: int) -> None:
        if self.progress is not None:
            self.progress(done, total)

    def _scan_inline(self, candidates: list[_FileTuple]) -> list[_FileOutcome]:
        # No timeout here: small scans run in-process (a hung rule regex would block).
        prepared = _Prepared(self.rules, self.known_ids)
        outcomes = []
        for i, file in enumerate(candidates, 1):
            outcomes.append(_safe_scan_file(prepared, file))
            self._tick(i, len(candidates))
        return outcomes

    def _new_pool(self, n_chunks: int) -> ProcessPoolExecutor:
        return ProcessPoolExecutor(
            max_workers=max(1, min(self.max_workers, n_chunks)),
            initializer=_init_worker,
            initargs=(self.rules, self.known_ids),
        )

    def _scan_pool(self, candidates: list[_FileTuple]) -> list[_FileOutcome]:
        """Chunks run in a pool with at most one chunk per worker in flight, so each
        in-flight chunk's wall-clock start is known. A chunk over `chunk_timeout` (or a
        crashed worker) kills the pool; unaffected in-flight chunks are re-queued and run
        in a fresh pool."""
        pending = [
            candidates[i : i + self.chunk_size] for i in range(0, len(candidates), self.chunk_size)
        ]
        pending.reverse()  # pop() from the end keeps chunk order
        outcomes: list[_FileOutcome] = []
        done_files = 0
        total = len(candidates)
        executor: ProcessPoolExecutor | None = None
        inflight: dict[Future[list[_FileOutcome]], tuple[list[_FileTuple], float]] = {}

        def fail(chunk: list[_FileTuple], status: str) -> None:
            nonlocal done_files
            outcomes.extend(_FileOutcome(f.relpath, status) for f in chunk)
            done_files += len(chunk)
            self._tick(done_files, total)

        try:
            while pending or inflight:
                if executor is None:
                    executor = self._new_pool(len(pending))
                while pending and len(inflight) < self.max_workers:
                    chunk = pending.pop()
                    inflight[executor.submit(_scan_chunk, chunk)] = (chunk, time.monotonic())
                finished, _ = wait(inflight, timeout=0.1, return_when=FIRST_COMPLETED)
                broken = False
                for future in finished:
                    chunk, _started = inflight.pop(future)
                    try:
                        outcomes.extend(future.result())
                        done_files += len(chunk)
                        self._tick(done_files, total)
                    except Exception:  # worker died (BrokenProcessPool) or chunk failed
                        fail(chunk, "crashed")
                        broken = True
                now = time.monotonic()
                expired = [f for f, (_, t) in inflight.items() if now - t > self.chunk_timeout]
                if broken or expired:
                    for future in expired:
                        fail(inflight.pop(future)[0], "timeout")
                    # surviving in-flight chunks were killed with the pool: run them again
                    # (after a crash they are lost with it: count them as crashed)
                    for future in list(inflight):
                        chunk, _t = inflight.pop(future)
                        if broken:
                            fail(chunk, "crashed")
                        else:
                            pending.append(chunk)
                    _terminate_pool(executor, self.spawned)
                    executor = None
            if executor is not None:
                self.spawned.extend(
                    p for p in getattr(executor, "_processes", {}).values() if p not in self.spawned
                )
                executor.shutdown(wait=True)
                executor = None
        except BaseException:
            if executor is not None:
                _terminate_pool(executor, self.spawned)
            raise
        return outcomes
