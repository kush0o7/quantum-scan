"""Tests for CodeScanner (T1.5)."""

from __future__ import annotations

import dataclasses
import os
import signal
import sys
import time
from concurrent.futures import Future
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import ClassVar

import pytest

from quantum_scan.engine.callsite import CallSite
from quantum_scan.models import Finding, Location
from quantum_scan.rule import MatchClause, Rule
from quantum_scan.rule_loader import load_rules
from quantum_scan.scanners import code as code_module
from quantum_scan.scanners.base import SourceFile
from quantum_scan.scanners.code import CodeScanner, fingerprint
from quantum_scan.walker import walk

RULES_DIR = Path(__file__).parent / "fixtures" / "rules_scan"
RSA = "from example import rsa\nk = rsa.generate_private_key(65537, 2048)\n"


@pytest.fixture(scope="module")
def rules() -> list[Rule]:
    return load_rules([RULES_DIR])


def write(root: Path, relpath: str, text: str) -> None:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def scan(root: Path, rules: list[Rule], **kw: object) -> tuple[list[Finding], CodeScanner]:
    scanner = CodeScanner(rules, **kw)  # type: ignore[arg-type]
    return scanner.scan(walk(root).files), scanner


def test_basic_finding_fields(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "tests/app.py", RSA)
    (f,), scanner = scan(tmp_path, rules)
    assert f.rule_id == "py.t.rsa-keygen"
    assert f.location == Location("tests/app.py", 2, 5, 2, 42)
    assert f.snippet == "k = rsa.generate_private_key(65537, 2048)"
    assert f.risk.key_size == 2048
    assert f.risk.path_kind == "test"
    assert f.risk.quantum_exposure == "harvest-now-decrypt-later"
    assert (f.language, f.library) == ("python", "example-lib")
    assert len(f.fingerprint) == 32
    assert f.accepted is None
    assert scanner.name == "code"
    assert scanner.stats.files_scanned == 1


def test_dedup_when_several_clauses_match(tmp_path: Path, rules: list[Rule]) -> None:
    # Both clauses of py.t.rsa-keygen match this call.
    write(tmp_path, "a.py", RSA)
    findings, _ = scan(tmp_path, rules)
    assert len(findings) == 1


def test_two_callsites_same_location_one_finding(
    tmp_path: Path, rules: list[Rule], monkeypatch: pytest.MonkeyPatch
) -> None:
    loc_a = Location("a.py", 2, 1, 2, 20)
    loc_b = Location("a.py", 3, 1, 3, 20)
    text = "lib.generate(1, 2048)"
    sites = [
        CallSite("Crypto.rsa.generate_private_key", (65537, 2048), location=loc_a, text=text),
        CallSite("Cryptodome.rsa.generate_private_key", (65537, 2048), location=loc_a, text=text),
        CallSite("Crypto.rsa.generate_private_key", (65537, 2048), location=loc_b, text=text),
    ]
    # a glob rule matching both alternative canonical names
    rule = next(r for r in rules if r.id == "py.t.rsa-keygen")
    from quantum_scan.rule import MatchClause

    glob_rule = Rule(
        **{
            **{s: getattr(rule, s) for s in rule.__slots__},
            "match": (MatchClause(call="Crypto*.rsa.generate_private_key", prefilter=("Crypto",)),),
            "exclude_if_file_matches": (),
        }
    )
    monkeypatch.setattr(code_module, "resolve_python", lambda data, relpath: sites)
    write(tmp_path, "a.py", "import Crypto\n# Crypto\n\n")
    findings, _ = scan(tmp_path, [glob_rule])
    assert len(findings) == 2  # loc_a once, loc_b once
    assert [f.location.line for f in findings] == [2, 3]
    # occurrence index counts distinct locations only
    assert findings[0].fingerprint == fingerprint(glob_rule.id, "a.py", text, 0)
    assert findings[1].fingerprint == fingerprint(glob_rule.id, "a.py", text, 1)


def test_prefilter_skips_without_resolving(
    tmp_path: Path, rules: list[Rule], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(code_module, "resolve_python", lambda d, r: calls.append(r) or [])
    write(tmp_path, "clean.py", "print('hello')\n")
    write(tmp_path, "notes.txt", "example\n")  # no language
    findings, scanner = scan(tmp_path, rules)
    assert findings == []
    assert calls == []
    assert scanner.stats.files_prefiltered == 1
    assert scanner.stats.files_scanned == 0
    write(tmp_path, "hit.py", RSA)
    scan(tmp_path, rules)
    assert calls == ["hit.py"]


def test_exclude_if_file_matches_hybrid(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "hybrid.py", RSA + "KEM = 'X25519MLKEM768'\n")
    write(tmp_path, "classic.py", RSA)
    findings, _ = scan(tmp_path, rules)
    assert [f.location.path for f in findings] == ["classic.py"]


def test_fingerprint_stable_across_line_shifts(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "a.py", RSA)
    (before,), _ = scan(tmp_path, rules)
    write(tmp_path, "a.py", "# new\n# comment\nimport os\n" + RSA)
    (after,), _ = scan(tmp_path, rules)
    assert after.location.line == before.location.line + 3
    assert after.fingerprint == before.fingerprint
    write(tmp_path, "b.py", RSA)  # other path -> other fingerprint
    both, _ = scan(tmp_path, rules)
    assert len({f.fingerprint for f in both}) == 2


def test_fingerprint_whitespace_normalised(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "a.py", RSA)
    (one,), _ = scan(tmp_path, rules)
    write(
        tmp_path,
        "a.py",
        "from example import rsa\nk = rsa.generate_private_key(65537,   2048)\n",
    )
    (two,), _ = scan(tmp_path, rules)
    assert one.fingerprint == two.fingerprint


def test_identical_calls_differ_by_occurrence(tmp_path: Path, rules: list[Rule]) -> None:
    src = "from example import rsa\nrsa.generate_private_key(65537, 2048)\n" * 1
    src += "rsa.generate_private_key(65537, 2048)\n"
    write(tmp_path, "a.py", src)
    first, second = scan(tmp_path, rules)[0]
    assert first.fingerprint != second.fingerprint
    # inserting lines above keeps both stable
    write(tmp_path, "a.py", "import os\n\n" + src)
    again = scan(tmp_path, rules)[0]
    assert [f.fingerprint for f in again] == [first.fingerprint, second.fingerprint]


def test_query_clause(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "a.py", "def legacy_rsa(x):\n    return x\n\nlegacy_rsa(1)\n")
    findings, _ = scan(tmp_path, rules)
    assert [(f.rule_id, f.location.line) for f in findings] == [("py.t.query", 4)]
    assert findings[0].snippet == "legacy_rsa(1)"


def test_javascript_and_typescript(tmp_path: Path, rules: list[Rule]) -> None:
    js = "const jwt = require('jsonwebtoken');\njwt.sign({a: 1}, k, {algorithm: 'RS256'});\n"
    write(tmp_path, "src/a.js", js)
    write(tmp_path, "src/b.ts", js.replace("require('jsonwebtoken')", "require('jsonwebtoken')"))
    write(tmp_path, "src/c.js", js.replace("RS256", "HS256"))
    findings, _ = scan(tmp_path, rules)
    assert [(f.location.path, f.language) for f in findings] == [
        ("src/a.js", "javascript"),
        ("src/b.ts", "typescript"),
    ]


def test_rule_language_filter(tmp_path: Path, rules: list[Rule]) -> None:
    # python rule text in a JS file must not produce python findings
    write(tmp_path, "a.js", "const rsa = require('example');\nrsa.generate_private_key(1, 2048);\n")
    assert scan(tmp_path, rules)[0] == []


def test_snippet_limits(tmp_path: Path, rules: list[Rule]) -> None:
    args = ", ".join(f"v{i}" for i in range(100))
    write(
        tmp_path,
        "a.py",
        f"from example import rsa\nrsa.generate_private_key(65537, 2048, {args})\n",
    )
    (f,), _ = scan(tmp_path, rules)
    assert len(f.snippet) == 200
    assert f.snippet.endswith("…")
    many = "from example import rsa\nrsa.generate_private_key(\n  65537,\n  2048,\n  a,\n  b,\n)\n"
    write(tmp_path, "a.py", many)
    (f,), _ = scan(tmp_path, rules)
    assert f.snippet.count("\n") <= 2


PEM_BODY = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
TOKEN = "sk_" + "live_51H8abcDEFghiJKLmnoPQRstu"


def test_secrets_never_reach_findings(tmp_path: Path, rules: list[Rule]) -> None:
    src = (
        "from example import rsa\n"
        "rsa.generate_private_key(\n"
        "  65537, 2048,\n"
        f'  "-----BEGIN RSA PRIVATE KEY-----\\n{PEM_BODY}\\n-----END RSA PRIVATE KEY-----",\n'
        f'  {TOKEN},\n  "{TOKEN}")\n'
        f"x = rsa.generate_private_key(65537, 2048, '{PEM_BODY}')\n"
    )
    write(tmp_path, "a.py", src)
    findings, _ = scan(tmp_path, rules)
    assert len(findings) == 2
    for f in findings:
        text = repr(f)
        assert PEM_BODY not in text
        assert TOKEN not in text
        assert "MIIEow" not in text


def test_redact_snippet_cases() -> None:
    from quantum_scan.redact import redact_snippet

    pem = "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----"
    assert "AAAA" not in redact_snippet(f"k = '''{pem}'''")
    assert "AAAA" not in redact_snippet("-----BEGIN EC PRIVATE KEY-----\nAAAA\n")  # no END
    assert redact_snippet('x = "' + "a b" * 20 + '"') == 'x = "…"'
    assert redact_snippet('x = "short"') == 'x = "short"'
    for secret in (
        "AKIA" + "IOSFODNN7EXAMPLE",
        "ghp_" + "a1B2" * 9,
        "xoxb" + "-123-456-abcDEF",
        "AIza" + "SyA1234567890abcdefghij",
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
        "github_" + "pat_11AAAA_bbbb",
        "A" * 45,
        "0123456789abcdef" * 2,
    ):
        assert secret not in redact_snippet(f"call({secret})"), secret
    assert redact_snippet("a.b.c(1, 2)") == "a.b.c(1, 2)"


def test_fingerprint_stable_across_secret_rotation(tmp_path: Path, rules: list[Rule]) -> None:
    head = "from example import rsa\n"
    write(tmp_path, "a.py", head + "rsa.generate_private_key(65537, 2048, 'old-secret')\n")
    (one,), _ = scan(tmp_path, rules)
    write(tmp_path, "a.py", head + "rsa.generate_private_key(65537, 2048, 'new-secret!')\n")
    (two,), _ = scan(tmp_path, rules)
    assert one.fingerprint == two.fingerprint
    assert fingerprint("r", "a.py", 'f("x", 1)', 0) == fingerprint("r", "a.py", "f('yy', 1)", 0)
    assert fingerprint("r", "a.py", 'f("x", 1)', 0) != fingerprint("r", "a.py", 'f("x", 2)', 0)


def test_exclude_regex_only_searches_prefix(tmp_path: Path, rules: list[Rule]) -> None:
    pad = "# " + "x" * 200 + "\n"
    write(tmp_path, "late.py", RSA + pad * 1500 + "# MLKEM768\n")  # > 256 KB before the hint
    write(tmp_path, "early.py", RSA + "# MLKEM768\n")
    findings, _ = scan(tmp_path, rules)
    assert [f.location.path for f in findings] == ["late.py"]


def test_pool_matches_in_process(tmp_path: Path, rules: list[Rule]) -> None:
    for i in range(45):
        write(tmp_path, f"pkg{i % 5}/m{i}.py", RSA + ("legacy_rsa(1)\n" if i % 4 == 0 else ""))
        write(tmp_path, f"pkg{i % 5}/clean{i}.py", "x = 1\n")
    write(tmp_path, "pkg0/same.py", RSA + RSA.split("\n", 1)[1])
    serial, s1 = scan(tmp_path, rules, parallel_threshold=10_000)
    pooled, s2 = scan(tmp_path, rules, parallel_threshold=0, chunk_size=7, max_workers=3)
    assert len(serial) > 40
    assert [(f.location, f.rule_id, f.fingerprint) for f in serial] == [
        (f.location, f.rule_id, f.fingerprint) for f in pooled
    ]
    assert serial == pooled
    assert s1.stats == s2.stats
    keys = [(f.location.path, f.location.line, f.location.column, f.rule_id) for f in pooled]
    assert keys == sorted(keys)


def test_per_file_errors_are_counted_not_fatal(
    tmp_path: Path, rules: list[Rule], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(data: bytes, relpath: str) -> list[CallSite]:
        if relpath == "bad.py":
            raise RuntimeError("boom")
        return []

    monkeypatch.setattr(code_module, "resolve_python", boom)
    write(tmp_path, "bad.py", RSA)
    write(tmp_path, "good.py", RSA)
    findings, scanner = scan(tmp_path, rules)
    assert findings == []
    assert scanner.stats.parse_errors == 1
    assert scanner.stats.files_scanned == 1
    assert scanner.stats.skipped == {"parse-error": 1}


def test_unreadable_file_is_counted(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "a.py", RSA)
    files = walk(tmp_path).files
    (tmp_path / "a.py").unlink()
    scanner = CodeScanner(rules)
    assert scanner.scan(files) == []
    assert scanner.stats.skipped == {"unreadable": 1}


def test_progress_callback(tmp_path: Path, rules: list[Rule]) -> None:
    for i in range(3):
        write(tmp_path, f"m{i}.py", RSA)
    seen: list[tuple[int, int]] = []
    scan(tmp_path, rules, progress=lambda d, t: seen.append((d, t)))
    assert seen == [(1, 3), (2, 3), (3, 3)]


def evil_rule(rules: list[Rule]) -> Rule:
    """Test-only rule whose exclude regex backtracks catastrophically on 'a'*45 + '!'."""
    base = next(r for r in rules if r.id == "py.t.rsa-keygen")
    return dataclasses.replace(base, id="py.t.evil", exclude_if_file_matches=("(a+)+$",))


def test_chunk_timeout_marks_files_and_kills_workers(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "evil.py", RSA + "# " + "a" * 45 + "!\n")
    for i in range(3):
        write(tmp_path, f"ok{i}.py", "x = 1\n")
    scanner = CodeScanner(
        [evil_rule(rules), *rules],
        parallel_threshold=0,
        chunk_size=1,
        max_workers=2,
        chunk_timeout=2.0,
    )
    started = time.monotonic()
    scanner.scan(walk(tmp_path).files)
    assert time.monotonic() - started < 30
    assert scanner.stats.timeouts == 1
    assert scanner.stats.skipped.get("timeout") == 1
    assert scanner.spawned
    deadline = time.monotonic() + 5
    while any(p.is_alive() for p in scanner.spawned) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not any(p.is_alive() for p in scanner.spawned)


def raise_interrupt(done: int, total: int) -> None:
    raise KeyboardInterrupt


def test_interrupt_terminates_workers(tmp_path: Path, rules: list[Rule]) -> None:
    for i in range(4):
        write(tmp_path, f"m{i}.py", RSA)
    scanner = CodeScanner(
        rules, parallel_threshold=0, chunk_size=1, max_workers=2, progress=raise_interrupt
    )
    with pytest.raises(KeyboardInterrupt):
        scanner.scan(walk(tmp_path).files)
    assert scanner.spawned
    deadline = time.monotonic() + 5
    while any(p.is_alive() for p in scanner.spawned) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not any(p.is_alive() for p in scanner.spawned)


def test_broken_pool_counts_crashed(
    tmp_path: Path, rules: list[Rule], monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakePool:
        _processes: ClassVar[dict[int, object]] = {}

        def __init__(self, *a: object, **k: object) -> None:
            pass

        def submit(self, fn: object, chunk: object) -> Future[object]:
            fut: Future[object] = Future()
            fut.set_exception(BrokenProcessPool("died"))
            return fut

        def shutdown(self, **k: object) -> None:
            pass

    monkeypatch.setattr(code_module, "ProcessPoolExecutor", FakePool)
    for i in range(3):
        write(tmp_path, f"m{i}.py", RSA)
    scanner = CodeScanner(rules, parallel_threshold=0, chunk_size=1, max_workers=2)
    assert scanner.scan(walk(tmp_path).files) == []
    assert scanner.stats.crashed == 3
    assert scanner.stats.parse_errors == 0
    assert scanner.stats.skipped == {"crashed": 3}


@pytest.mark.skipif(sys.platform == "win32", reason="FIFOs")
def test_fifo_is_unreadable_not_a_hang(tmp_path: Path, rules: list[Rule]) -> None:
    fifo = tmp_path / "pipe.py"
    os.mkfifo(fifo)
    file = SourceFile(path=fifo, relpath="pipe.py", size=0, language="python", path_kind="source")
    scanner = CodeScanner(rules)
    signal.alarm(10)
    try:
        assert scanner.scan([file]) == []
    finally:
        signal.alarm(0)
    assert scanner.stats.unreadable == 1


def query_rule(rules: list[Rule], rule_id: str, query: str) -> Rule:
    base = next(r for r in rules if r.id == "py.t.query")
    clause = MatchClause(query=query, prefilter=("legacy_rsa",))
    return dataclasses.replace(base, id=rule_id, match=(clause,))


def test_bad_queries_skip_the_rule_with_a_message(tmp_path: Path, rules: list[Rule]) -> None:
    too_long = query_rule(rules, "py.t.long", "(call) @match " + "; pad" * 500)
    broken = query_rule(rules, "py.t.broken", "((( @match")
    scanner = CodeScanner([too_long, broken, *rules])
    assert len(scanner.rule_errors) == 2
    assert "longer than 2048" in scanner.rule_errors[0]
    assert "does not compile" in scanner.rule_errors[1]
    assert {r.id for r in scanner.rules} == {r.id for r in rules}
    write(tmp_path, "a.py", "legacy_rsa(1)\n")
    findings = scanner.scan(walk(tmp_path).files)
    assert [f.rule_id for f in findings] == ["py.t.query"]


def test_fingerprint_stable_under_reformatting() -> None:
    a = fingerprint("r", "a.py", "rsa.generate_private_key( 65537,\n 2048, )", 0)
    b = fingerprint("r", "a.py", "rsa.generate_private_key(65537, 2048)", 0)
    assert a == b
    assert a != fingerprint("r", "a.py", "rsa.generate_private_key(65537, 4096)", 0)
    c = fingerprint("r", "a.py", "f(a = 1, b=[1,\n 2, ])", 0)
    assert c == fingerprint("r", "a.py", "f(a=1, b=[1, 2])", 0)


def test_default_worker_count(monkeypatch: pytest.MonkeyPatch, rules: list[Rule]) -> None:
    for cpus, expected in ((1, 1), (2, 1), (8, 4), (64, 8), (None, 1)):
        monkeypatch.setattr(os, "cpu_count", lambda c=cpus: c)
        assert CodeScanner(rules).max_workers == expected


def test_inline_ignore_end_to_end(tmp_path: Path, rules: list[Rule]) -> None:
    head = "from example import rsa\n"
    write(
        tmp_path,
        "multi.py",
        head + "rsa.generate_private_key(\n  65537,\n  2048,  # quantum-scan: ignore\n)\n",
    )
    write(
        tmp_path,
        "string.py",
        head + 'rsa.generate_private_key(65537, 2048, "# quantum-scan: ignore")\n',
    )
    write(
        tmp_path,
        "ignored.py",
        head + "rsa.generate_private_key(65537, 2048)  # quantum-scan: ignored\n",
    )
    write(
        tmp_path,
        "above_code.py",
        head + "x = 1  # quantum-scan: ignore\nrsa.generate_private_key(65537, 2048)\n",
    )
    write(
        tmp_path,
        "above_comment.py",
        head + "# quantum-scan: ignore\nrsa.generate_private_key(65537, 2048)\n",
    )
    findings, _ = scan(tmp_path, rules)
    got = {f.location.path: f.accepted for f in findings}
    assert got == {
        "above_code.py": None,
        "above_comment.py": "inline",
        "ignored.py": None,
        "multi.py": "inline",
        "string.py": None,
    }


def test_unknown_inline_ids_become_warnings(tmp_path: Path, rules: list[Rule]) -> None:
    src = (
        "from example import rsa\n"
        "rsa.generate_private_key(65537, 2048)  # quantum-scan: ignore[py.t.rsa-keygen, nope.id]\n"
    )
    write(tmp_path, "a.py", src)
    findings, scanner = scan(tmp_path, rules)
    assert findings[0].accepted == "inline"
    assert scanner.inline_warnings == [
        "Unknown rule id 'nope.id' in quantum-scan: ignore[...] at a.py:2"
    ]
    findings, scanner = scan(tmp_path, rules, parallel_threshold=0)
    assert len(scanner.inline_warnings) == 1
