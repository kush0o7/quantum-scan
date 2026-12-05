"""ADR 0005 score examples and summaries."""

from __future__ import annotations

from reporter_helpers import make

from quantum_scan.models import Confidence, Severity
from quantum_scan.scoring import counts_by_severity, grade, score, top_fixes


def test_empty_is_100() -> None:
    assert score([]) == 100


def test_adr_examples() -> None:
    assert score([make()]) == 82
    assert score([make(path=f"f{i}.py") for i in range(5)]) == 37
    assert score([make(severity=Severity.CRITICAL)]) == 61


def test_same_rule_same_file_counts_once() -> None:
    assert score([make(line=i) for i in range(1, 51)]) == 82


def test_same_pair_uses_highest_weight() -> None:
    mixed = [make(severity=Severity.LOW), make(line=2, severity=Severity.HIGH)]
    assert score(mixed) == 82


def test_other_rule_same_file_counts_again() -> None:
    assert score([make(rule="r.a"), make(rule="r.b")]) == round(100 * 2.718281828**-0.4)


def test_confidence_factor() -> None:
    assert score([make(confidence=Confidence.MEDIUM)]) == round(100 * 2.718281828**-0.14)


def test_accepted_excluded() -> None:
    assert score([make(accepted=True)]) == 100
    assert counts_by_severity([make(accepted=True)])[Severity.HIGH] == 0


def test_grade_bands() -> None:
    cases = {100: "A", 90: "A", 89: "B", 75: "B", 74: "C", 50: "C", 49: "D", 25: "D", 24: "F"}
    for value, letter in cases.items():
        assert grade(value) == letter


def test_counts_by_severity() -> None:
    counts = counts_by_severity([make(), make(line=2), make(severity=Severity.LOW)])
    assert counts[Severity.HIGH] == 2
    assert counts[Severity.LOW] == 1
    assert counts[Severity.CRITICAL] == 0


def test_top_fixes_order_and_limit() -> None:
    findings = [make(rule="med", severity=Severity.MEDIUM, line=i) for i in range(1, 6)] + [
        make(rule="hi.one"),
        make(rule="hi.two", line=1),
        make(rule="hi.two", line=2),
        make(rule="low", severity=Severity.LOW),
        make(rule="gone", severity=Severity.CRITICAL, accepted=True),
    ]
    fixes = top_fixes(findings)
    assert [f.rule_id for f in fixes] == ["hi.two", "hi.one", "med"]
    assert fixes[0].count == 2
    assert fixes[0].fix_line == "Do this:"
    assert len(top_fixes(findings, n=1)) == 1


def test_findings_summary() -> None:
    from quantum_scan.scoring import accepted_summary, findings_summary

    assert findings_summary([make()]) == "1 finding, all high-risk"
    mixed = [make(), make(line=2), make(severity=Severity.MEDIUM), make(severity=Severity.LOW)]
    assert findings_summary(mixed) == "4 findings: 2 high-risk, 1 medium, 1 low"
    assert accepted_summary([make()]) == ""
    both = [make(accepted=True), make(line=2, accepted=True)]
    assert accepted_summary(both) == "2 accepted-risk findings (2 baseline)"
