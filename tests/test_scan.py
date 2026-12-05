"""Tests for run_scan orchestration (T1.5)."""

from __future__ import annotations

from pathlib import Path

import pytest

from quantum_scan import __version__
from quantum_scan.accepted import BaselineError, write_baseline
from quantum_scan.models import Finding
from quantum_scan.rule import Rule
from quantum_scan.rule_loader import load_rules
from quantum_scan.scan import rules_version, run_scan

RULES_DIR = Path(__file__).parent / "fixtures" / "rules_scan"
RSA = "from example import rsa\nk = rsa.generate_private_key(65537, 2048)\n"


@pytest.fixture(scope="module")
def rules() -> list[Rule]:
    return load_rules([RULES_DIR])


def write(root: Path, relpath: str, text: str) -> None:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_run_scan_result_and_stats(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "a.py", RSA)
    write(tmp_path, "clean.py", "x = 1\n")
    write(tmp_path, "node_modules/x.js", "1\n")
    (tmp_path / "blob.png").write_bytes(b"\x89PNG")
    seen: list[tuple[int, int]] = []
    result = run_scan(tmp_path, rules=rules, progress=lambda d, t: seen.append((d, t)))
    assert [f.rule_id for f in result.findings] == ["py.t.rsa-keygen"]
    assert result.tool_version == __version__
    assert len(result.rules_version) == 12
    assert result.rules_version == rules_version(rules)
    s = result.stats
    assert s.files_scanned == 1
    assert s.skipped_reasons == {"binary": 1, "ignored-dir": 1}
    assert s.files_skipped == 2
    assert s.files_seen == 4
    assert s.duration_seconds >= 0
    assert seen[-1] == (2, 2)


def test_rules_version_changes_with_rules(rules: list[Rule]) -> None:
    assert rules_version(rules) != rules_version(rules[:-1])
    assert rules_version(rules) == rules_version(list(reversed(rules)))


def test_default_rules_load(tmp_path: Path) -> None:
    assert run_scan(tmp_path).findings == []


def test_inline_ignore_file_precedence(tmp_path: Path, rules: list[Rule]) -> None:
    write(tmp_path, "inline.py", RSA.replace("2048)", "2048)  # quantum-scan: ignore"))
    write(tmp_path, "legacy/a.py", RSA)
    write(tmp_path, "active.py", RSA)
    write(tmp_path, ".quantum-scan-ignore", "legacy/\ninline.py\n")
    result = run_scan(tmp_path, rules=rules)
    by_path = {f.location.path: f.accepted for f in result.findings}
    assert by_path == {"active.py": None, "inline.py": "inline", "legacy/a.py": "ignore-file"}
    assert [f.location.path for f in result.active] == ["active.py"]
    assert len(result.accepted) == 2


def test_baseline_round_trip(tmp_path: Path, rules: list[Rule]) -> None:
    project = tmp_path / "proj"
    write(project, "a.py", RSA)
    write(project, "b.py", RSA.replace("2048", "4096") + "# quantum-scan: ignore\n")
    first = run_scan(project, rules=rules)
    baseline = tmp_path / "baseline.json"
    write_baseline(baseline, first.findings)  # active + accepted
    again = run_scan(project, rules=rules, baseline=baseline)
    assert again.active == []
    assert {f.accepted for f in again.findings} == {"baseline"}
    write(project, "c.py", "from example import rsa\nrsa.generate_private_key(1, 2048)\n")
    third = run_scan(project, rules=rules, baseline=baseline)
    assert [f.location.path for f in third.active] == ["c.py"]
    assert len(third.accepted) == 2


def test_baseline_survives_line_shifts(tmp_path: Path, rules: list[Rule]) -> None:
    project = tmp_path / "proj"
    write(project, "a.py", RSA)
    baseline = tmp_path / "baseline.json"
    write_baseline(baseline, run_scan(project, rules=rules).findings)
    write(project, "a.py", "import os\nimport sys\n" + RSA)
    assert run_scan(project, rules=rules, baseline=baseline).active == []


def test_baseline_error_raised_before_scanning(tmp_path: Path, rules: list[Rule]) -> None:
    with pytest.raises(BaselineError):
        run_scan(tmp_path, rules=rules, baseline=tmp_path / "missing.json")


def test_warnings_for_skipped_rules_and_timeouts(tmp_path: Path, rules: list[Rule]) -> None:
    import dataclasses

    from quantum_scan.rule import MatchClause

    broken = dataclasses.replace(
        rules[0], id="py.t.broken", match=(MatchClause(query="((( @match", prefilter=("x",)),)
    )
    write(tmp_path, "a.py", RSA)
    result = run_scan(tmp_path, rules=[*rules, broken])
    assert len(result.warnings) == 1
    assert result.warnings[0].startswith("Rule py.t.broken was skipped: query does not compile")
    assert run_scan(tmp_path, rules=rules).warnings == []


def test_warnings_for_crashed_and_timed_out_files(
    tmp_path: Path, rules: list[Rule], monkeypatch: pytest.MonkeyPatch
) -> None:
    from quantum_scan import scan as scan_module
    from quantum_scan.scanners.code import CodeScanner, CodeScanStats

    class Fake(CodeScanner):
        def scan(self, files: object) -> list[Finding]:  # type: ignore[override]
            self.stats = CodeScanStats(crashed=2, timeouts=3)
            return []

    monkeypatch.setattr(scan_module, "CodeScanner", Fake)
    result = run_scan(tmp_path, rules=rules)
    assert result.warnings == [
        "2 files could not be scanned because the parser crashed (they are listed as skipped)",
        "3 files took too long and were skipped",
    ]
    assert result.stats.skipped_reasons == {"crashed": 2, "timeout": 3}


def test_files_checked_is_walker_count_not_prefilter_count(
    tmp_path: Path, rules: list[Rule]
) -> None:
    write(tmp_path, "a.py", RSA)
    write(tmp_path, "b.py", "x = 1\n")
    write(tmp_path, "notes.md", "hi\n")
    stats = run_scan(tmp_path, rules=rules).stats
    assert stats.files_checked == 3
    assert stats.files_code == 2
    assert stats.files_scanned < stats.files_checked
