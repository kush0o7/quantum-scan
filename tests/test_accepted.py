"""Tests for accepted-risk handling (T1.5)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from quantum_scan import accepted
from quantum_scan.accepted import (
    BaselineError,
    apply_ignore_and_baseline,
    inline_suppressed,
    load_baseline,
    write_baseline,
)
from quantum_scan.models import Confidence, CryptoInfo, Finding, Location, RiskContext, Severity
from quantum_scan.walker import load_ignore_spec

RID = "py.t.rsa-keygen"
FP_A, FP_B, FP_C, FP_X, FP_NEW = (c * 32 for c in "abcde")


def lines(*text: str) -> list[str]:
    return list(text)


def test_inline_all_rules_hash_slash_block() -> None:
    for comment in (
        "x()  # quantum-scan: ignore",
        "x()  // quantum-scan: ignore",
        "x()  /* quantum-scan: ignore */",
        "x()  #quantum-scan:ignore",
    ):
        assert inline_suppressed(lines(comment), 1, RID), comment


def test_inline_specific_ids() -> None:
    src = lines("x()  # quantum-scan: ignore[other.id, py.t.rsa-keygen]")
    assert inline_suppressed(src, 1, RID)
    assert inline_suppressed(src, 1, "other.id")
    assert not inline_suppressed(src, 1, "third.id")


def test_inline_wrong_id_and_empty_brackets_do_not_suppress() -> None:
    assert not inline_suppressed(lines("x()  # quantum-scan: ignore[nope]"), 1, RID)
    assert not inline_suppressed(lines("x()  # quantum-scan: ignore[]"), 1, RID)


def test_inline_line_above_only() -> None:
    src = lines("# quantum-scan: ignore", "x()", "y()")
    assert inline_suppressed(src, 2, RID)
    assert not inline_suppressed(src, 3, RID)  # two lines away
    assert not inline_suppressed(lines("x()", "y()"), 2, RID)
    assert not inline_suppressed([], 5, RID)  # out of range is safe


def finding(rule_id: str = RID, path: str = "a.py", fp: str = "f1") -> Finding:
    return Finding(
        rule_id=rule_id,
        title="t",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        location=Location(path, 1, 1, 1, 5),
        snippet="s",
        message="m",
        why="w",
        fix="f",
        references=(),
        compliance=(),
        crypto=CryptoInfo(),
        risk=RiskContext(quantum_exposure="harvest-now-decrypt-later"),
        language="python",
        library="lib",
        fingerprint=fp,
    )


def test_ignore_file_matches_relpath(tmp_path: Path) -> None:
    (tmp_path / ".quantum-scan-ignore").write_text("legacy/\n*.gen.py\n")
    spec = load_ignore_spec(tmp_path)
    fs = [finding(path="legacy/a.py"), finding(path="x.gen.py"), finding(path="src/a.py")]
    apply_ignore_and_baseline(fs, spec, None)
    assert [f.accepted for f in fs] == ["ignore-file", "ignore-file", None]


def test_baseline_round_trip_and_format(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "baseline.json"
    accepted = finding(fp=FP_B)
    accepted.accepted = "inline"
    write_baseline(path, [finding(path="z.py", fp=FP_C), accepted, finding(path="a.py", fp=FP_A)])
    data = json.loads(path.read_text())
    assert data["version"] == 1
    assert data["tool"] == "quantum-scan"
    assert [e["fingerprint"] for e in data["findings"]] == [FP_A, FP_B, FP_C]
    assert set(data["findings"][0]) == {"fingerprint", "rule_id", "path"}
    assert load_baseline(path) == {FP_A, FP_B, FP_C}
    fs = [finding(fp=FP_A), finding(fp=FP_NEW)]
    apply_ignore_and_baseline(fs, None, load_baseline(path))
    assert [f.accepted for f in fs] == ["baseline", None]


def test_precedence_inline_over_ignore_over_baseline(tmp_path: Path) -> None:
    (tmp_path / ".quantum-scan-ignore").write_text("a.py\n")
    spec = load_ignore_spec(tmp_path)
    inline = finding(fp=FP_X)
    inline.accepted = "inline"
    both = finding(fp=FP_X)
    only_baseline = finding(path="b.py", fp=FP_X)
    apply_ignore_and_baseline([inline, both, only_baseline], spec, {FP_X})
    assert inline.accepted == "inline"
    assert both.accepted == "ignore-file"
    assert only_baseline.accepted == "baseline"


@pytest.mark.parametrize(
    ("content", "needle"),
    [
        (None, "not found"),
        ("{nope", "not valid JSON"),
        (json.dumps({"version": 2, "findings": []}), "unsupported version"),
        (json.dumps([1]), "unsupported version"),
        (json.dumps({"version": 1}), "no `findings` list"),
        (json.dumps({"version": 1, "findings": [{"path": "a"}]}), "valid fingerprint"),
    ],
)
def test_baseline_errors_say_what_to_do(tmp_path: Path, content: str | None, needle: str) -> None:
    path = tmp_path / "b.json"
    if content is not None:
        path.write_text(content)
    with pytest.raises(BaselineError) as exc:
        load_baseline(path)
    assert needle in str(exc.value)
    assert "quantum-scan --write-baseline" in str(exc.value)


def test_baseline_rejects_bad_fingerprints_and_huge_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "b.json"
    for bad in ("zz" * 16, "A" * 32, "a" * 31, 5):
        path.write_text(json.dumps({"version": 1, "findings": [{"fingerprint": bad}]}))
        with pytest.raises(BaselineError, match="valid fingerprint"):
            load_baseline(path)
    path.write_text("[" * 200_000)  # RecursionError inside json
    with pytest.raises(BaselineError, match="not valid JSON"):
        load_baseline(path)
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(BaselineError, match="not valid JSON"):
        load_baseline(path)
    path.write_text(json.dumps({"version": 1, "findings": [{"fingerprint": FP_A}] * 3}))
    monkeypatch.setattr(accepted, "MAX_BASELINE_ENTRIES", 2)
    with pytest.raises(BaselineError, match="more than 2 entries"):
        load_baseline(path)
    monkeypatch.setattr(accepted, "MAX_BASELINE_BYTES", 10)
    with pytest.raises(BaselineError, match="Cannot read"):
        load_baseline(path)


def test_baseline_load_rejects_non_regular(tmp_path: Path) -> None:
    with pytest.raises(BaselineError):
        load_baseline(tmp_path)  # a directory


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX files")
def test_write_baseline_refuses_symlink_and_special_files(tmp_path: Path) -> None:
    target = tmp_path / "victim.txt"
    target.write_text("keep me")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(BaselineError, match="symlink or not a regular file"):
        write_baseline(link, [finding()])
    assert target.read_text() == "keep me"
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    with pytest.raises(BaselineError):
        write_baseline(fifo, [finding()])
    with pytest.raises(BaselineError):
        write_baseline(tmp_path, [finding()])  # a directory


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_write_baseline_atomic_and_mode(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    path.write_text("old")
    write_baseline(path, [finding(fp=FP_A)])
    assert load_baseline(path) == {FP_A}
    assert path.stat().st_mode & 0o777 == 0o644
    assert [p.name for p in tmp_path.iterdir()] == ["b.json"]  # no temp file left


@pytest.mark.parametrize(
    ("src", "line", "expected"),
    [
        ('x = "# quantum-scan: ignore"', 1, False),
        ("x = 1  # quantum-scan: ignored", 1, False),
        ("x = 1  # quantum-scan: ignore-me", 1, False),
        ("x = 1  quantum-scan: ignore", 1, False),  # no comment leader
        ("x = 1  # quantum-scan: ignore", 1, True),
        ("x = 1  // quantum-scan: ignore[py.t.rsa-keygen]", 1, True),
        (" * quantum-scan: ignore", 1, True),
        ("x = f(1)  # quantum-scan: ignore", 2, False),  # code line above does not count
    ],
)
def test_inline_strictness(src: str, line: int, expected: bool) -> None:
    lines = [src, "y = 2"] if line == 2 else [src]
    assert inline_suppressed(lines, line, RID) is expected


def test_inline_checks_every_line_of_a_multiline_call() -> None:
    src = ["f(", "  1,", "  2,  # quantum-scan: ignore", ")"]
    assert inline_suppressed(src, 1, RID, end_line=4)
    assert not inline_suppressed(src, 1, RID)  # single-line span: line 3 not examined
    assert not inline_suppressed(["f(", "  1, # quantum-scan: ignore[other]", ")"], 1, RID, 3)


def test_baseline_bom_bool_version_and_hint(tmp_path: Path) -> None:
    path = tmp_path / "b.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"version": 1, "findings": []}).encode())
    assert load_baseline(path) == set()
    path.write_text(json.dumps({"version": True, "findings": []}))
    with pytest.raises(BaselineError, match="unsupported version"):
        load_baseline(path)
    path.write_text("{")
    with pytest.raises(BaselineError, match="Fix the JSON, or regenerate it with"):
        load_baseline(path)
