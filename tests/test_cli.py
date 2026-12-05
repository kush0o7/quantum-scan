"""CLI behaviour through typer's CliRunner."""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from quantum_scan import __version__
from quantum_scan.cli import app

runner = CliRunner()
VULN = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "k = rsa.generate_private_key(65537, 2048)\n"
)


@pytest.fixture
def cwd(tmp_path: Path) -> Iterator[Path]:
    old = Path.cwd()
    os.chdir(tmp_path)
    yield tmp_path
    os.chdir(old)


@pytest.fixture
def project(cwd: Path) -> Path:
    src = cwd / "proj"
    src.mkdir()
    (src / "keys.py").write_text(VULN, encoding="utf-8")
    return src


def test_no_args_scans_cwd(cwd: Path) -> None:
    (cwd / "keys.py").write_text(VULN, encoding="utf-8")
    result = runner.invoke(app, [])
    assert result.exit_code == 0, result.output
    assert "Post-quantum readiness" in result.output
    assert (cwd / "quantum-scan-report" / "report.html").is_file()
    assert (cwd / "quantum-scan-report" / ".gitignore").read_text() == "*\n"
    assert "keys.py:2" in result.output
    assert "generate_private_key" not in result.output  # no snippets in the terminal


def test_output_dir_is_relative_to_cwd_not_scanned_path(project: Path, cwd: Path) -> None:
    result = runner.invoke(app, ["scan", "proj"])
    assert result.exit_code == 0, result.output
    assert (cwd / "quantum-scan-report" / "report.html").is_file()
    assert not (project / "quantum-scan-report").exists()


def test_fail_on_high(project: Path) -> None:
    assert runner.invoke(app, ["scan", "proj", "--fail-on", "high"]).exit_code == 1
    assert runner.invoke(app, ["scan", "proj", "--fail-on", "critical"]).exit_code == 0


def test_missing_path(cwd: Path) -> None:
    result = runner.invoke(app, ["scan", "nope"])
    assert result.exit_code == 2
    assert "Error:" in result.output
    assert "What to do:" in result.output
    assert "Traceback" not in result.output


def test_bad_baseline(project: Path, cwd: Path) -> None:
    (cwd / "b.json").write_text("not json", encoding="utf-8")
    result = runner.invoke(app, ["scan", "proj", "--baseline", "b.json"])
    assert result.exit_code == 2
    assert "What to do:" in result.output


def test_out_is_a_file(project: Path, cwd: Path) -> None:
    (cwd / "out").write_text("x", encoding="utf-8")
    result = runner.invoke(app, ["scan", "proj", "--out", "out"])
    assert result.exit_code == 2
    assert "What to do:" in result.output


def test_out_is_a_symlink(project: Path, cwd: Path) -> None:
    (cwd / "real").mkdir()
    (cwd / "link").symlink_to(cwd / "real", target_is_directory=True)
    assert runner.invoke(app, ["scan", "proj", "--out", "link"]).exit_code == 2


def test_baseline_roundtrip(project: Path, cwd: Path) -> None:
    first = runner.invoke(app, ["scan", "proj", "--write-baseline", "base.json"])
    assert first.exit_code == 0, first.output
    assert "Baseline saved" in first.output
    second = runner.invoke(app, ["scan", "proj", "--baseline", "base.json", "--fail-on", "high"])
    assert second.exit_code == 0, second.output
    assert "accepted-risk" in second.output


def test_other_formats_friendly_line(project: Path) -> None:
    result = runner.invoke(app, ["scan", "proj", "--format", "html,md"])
    assert result.exit_code == 0
    assert "arrives in the next update" in result.output


def test_unknown_format(project: Path) -> None:
    assert runner.invoke(app, ["scan", "proj", "--format", "pdf"]).exit_code == 2


def test_clean_folder_is_happy(cwd: Path) -> None:
    (cwd / "ok.py").write_text("x = 1\n", encoding="utf-8")
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "100/100" in result.output
    assert "No quantum-vulnerable crypto found" in result.output
    assert "1 files checked" in result.output


def test_help_fits_one_screen() -> None:
    for args in (["--help"], ["scan", "--help"]):
        result = runner.invoke(app, args)
        assert result.exit_code == 0
        assert len(result.output.splitlines()) <= 24, result.output
    assert "Examples" in runner.invoke(app, ["--help"]).output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_explain_known() -> None:
    result = runner.invoke(app, ["explain", "py.cryptography.rsa-keygen"])
    assert result.exit_code == 0
    assert "Why it matters" in result.output
    assert "How to fix it" in result.output


def test_explain_unknown_suggests() -> None:
    result = runner.invoke(app, ["explain", "py.cryptography.rsa-keygn"])
    assert result.exit_code == 2
    assert "Did you mean: py.cryptography.rsa-keygen" in result.output


def test_stubs() -> None:
    assert "soon" in runner.invoke(app, ["init"]).output
    result = runner.invoke(app, ["fix", "--dry-run"])
    assert result.exit_code == 0
    assert "soon" in result.output


def test_empty_folder_shows_no_score(cwd: Path) -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "No code files found in" in result.output
    assert "quantum-scan path/to/project" in result.output
    assert "/100" not in result.output
    assert "/100" not in (cwd / "quantum-scan-report" / "report.html").read_text()


def test_only_markdown_shows_no_score(cwd: Path) -> None:
    (cwd / "README.md").write_text("# hi\n", encoding="utf-8")
    result = runner.invoke(app, [])
    assert "No Python, JavaScript or TypeScript files found" in result.output
    assert "/100" not in result.output


def test_count_line(project: Path) -> None:
    out = runner.invoke(app, ["scan", "proj"]).output
    assert "1 finding in 1 file" in out
    assert "* 1 high" in out


def test_bad_fail_on_says_what_to_do(project: Path) -> None:
    result = runner.invoke(app, ["scan", "proj", "--fail-on", "urgent"])
    assert result.exit_code == 2
    assert "What to do: Use one of: critical, high, medium, low." in result.output


def test_summary_fits_30_lines(project: Path) -> None:
    result = runner.invoke(app, ["scan", "proj"])
    assert len(result.output.splitlines()) <= 30


def test_help_mentions_more_options() -> None:
    assert "More options: quantum-scan scan --help" in runner.invoke(app, ["--help"]).output


@pytest.mark.skipif(sys.platform == "win32", reason="Windows forbids control chars in names")
def test_hostile_filenames_cannot_touch_the_terminal(cwd: Path) -> None:
    """File names are untrusted: escape codes and rich markup must print as plain text."""
    code = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(65537, 2048)\n"
    )
    (cwd / "x\x1b[2J\x1b]8;;evil\x07link.py").write_text(code)
    (cwd / "y[bold red]RED[link=file].py").write_text(code)
    result = CliRunner().invoke(app, ["scan", "."])
    assert result.exit_code == 0
    assert "\x1b" not in result.output
    assert "\x07" not in result.output
    assert "\\x1b" in result.output  # shown as visible text instead
    assert "[bold red]RED[link=file]" in result.output  # markup printed literally
