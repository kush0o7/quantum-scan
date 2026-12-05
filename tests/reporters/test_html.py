"""HTML report: escaping, offline-ness, structure."""

from __future__ import annotations

import re
from dataclasses import replace

from reporter_helpers import make

from quantum_scan.models import ScanResult, ScanStats
from quantum_scan.reporters.html import render_html

XSS_A = "<script>alert(1)</script>"
XSS_B = '"><img src=x onerror=alert(1)>'


def result(findings: list, warnings: list[str] | None = None) -> ScanResult:  # type: ignore[type-arg]
    return ScanResult(
        root="/some/where/my-app",
        findings=findings,
        stats=ScanStats(files_seen=40, files_checked=13, files_code=9, files_scanned=2),
        tool_version="9.9.9",
        rules_version="abc123abc123",
        warnings=warnings or [],
    )


def hostile() -> str:
    f = replace(
        make(),
        message=XSS_A + XSS_B,
        snippet=XSS_A + XSS_B,
        why=XSS_B,
        fix=XSS_A,
        title=XSS_A,
        references=("javascript:alert(1)", "https://example.org/ref"),
    )
    f.location = replace(f.location, path=f"{XSS_A}{XSS_B}.py")
    accepted = replace(make(accepted=True), title=XSS_A)
    return render_html(result([f, accepted], warnings=[XSS_A]))


def test_xss_is_escaped() -> None:
    page = hostile()
    assert XSS_A not in page
    assert XSS_B not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<img" not in page
    # the only <script> is our own tiny copy-button script
    assert page.count("<script>") == 1


def test_unsafe_reference_scheme_is_dropped() -> None:
    page = hostile()
    assert "javascript:" not in page
    assert 'href="https://example.org/ref"' in page


def test_csp_and_offline() -> None:
    page = render_html(result([make()]))
    assert (
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:\">"
    ) in page
    without_links = re.sub(r'<a [^>]*href="[^"]*"[^>]*>.*?</a>', "", page, flags=re.S)
    assert "http://" not in without_links
    assert "https://" not in without_links
    assert not re.search(r"(src|href)=[\"']?(https?:)?//", page)
    assert "@import" not in page
    assert "url(" not in page


def test_content_and_privacy() -> None:
    page = render_html(result([make()]))
    for text in (
        "Executive summary",
        "Fix these first",
        "Generated locally; nothing was uploaded.",
        "9.9.9",
        "abc123abc123",
        "score version 1",
        "my-app",
        "13 files checked",
        "2030",
        "2035",
    ):
        assert text in page
    assert "/some/where" not in page


def test_zero_findings() -> None:
    page = render_html(result([]))
    assert "100" in page
    assert "Nothing to fix" in page
    assert "Accepted risk" not in page
    assert "Scan notes" not in page


def test_accepted_section_and_notes() -> None:
    page = render_html(result([make(accepted=True)], warnings=["Skipped one rule."]))
    assert "Accepted risk" in page
    assert "already in the baseline" in page
    assert "Scan notes" in page
    assert "Skipped one rule." in page


def test_not_the_prefilter_count() -> None:
    page = render_html(result([make()]))
    assert "13 files checked" in page
    assert "We checked 13 files" in page
    assert "2 files" not in page


def test_no_files_shows_message_not_score() -> None:
    empty = ScanResult(
        root="/x/empty-dir",
        findings=[],
        stats=ScanStats(),
        tool_version="1",
        rules_version="r",
    )
    page = render_html(empty)
    assert "No code files found in empty-dir." in page
    assert "/100" not in page
    assert "Executive summary" not in page


def test_only_non_code_files_shows_message() -> None:
    docs = ScanResult(
        root="/x/docs",
        findings=[],
        stats=ScanStats(files_checked=4, files_code=0),
        tool_version="1",
        rules_version="r",
    )
    page = render_html(docs)
    assert "No Python, JavaScript or TypeScript files found" in page
    assert "/100" not in page


def test_one_card_per_rule_lists_every_location() -> None:
    findings = [make(line=3), make(line=9), make(path="b.py", line=1), make(rule="r.b")]
    page = render_html(result(findings))
    assert page.count("<article") == 2
    assert page.count('class="copy"') == 2
    for where in ("a.py:3", "a.py:9", "b.py:1"):
        assert where in page
    assert "3 findings" in page


def test_accepted_header_counts_by_reason() -> None:
    page = render_html(result([make(accepted=True), make(line=2, accepted=True)]))
    assert "2 accepted-risk findings (2 baseline)" in page
