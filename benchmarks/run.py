"""Benchmark: scan benchmarks/cases and print precision / recall (overall and per rule).

Each case file is labelled in labels.yaml: a true positive names one rule id; a look-alike
(similar code that is NOT vulnerable) has no ids. Exit code 1 if below the v0.1 targets.

    .venv/bin/python benchmarks/run.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

from quantum_scan.scan import run_scan

HERE = Path(__file__).resolve().parent
TARGET_PRECISION = 0.90
TARGET_RECALL = 0.85


def _ratio(num: int, den: int) -> float:
    return num / den if den else 1.0


def main() -> int:
    labels = yaml.safe_load((HERE / "labels.yaml").read_text(encoding="utf-8"))
    expected: set[tuple[str, str]] = set()
    for path, rule in labels.items():
        if rule:
            expected.add((path, rule))
    result = run_scan(HERE / "cases")
    found = {(f.location.path, f.rule_id) for f in result.active}
    rules = sorted({r for _, r in expected} | {r for _, r in found})
    print(f"{'rule':38} {'TP':>3} {'FP':>3} {'FN':>3}  precision recall")
    total = [0, 0, 0]
    for rule in rules:
        exp = {p for p, r in expected if r == rule}
        got = {p for p, r in found if r == rule}
        tp, fp, fn = len(exp & got), len(got - exp), len(exp - got)
        total = [total[0] + tp, total[1] + fp, total[2] + fn]
        print(
            f"{rule:38} {tp:>3} {fp:>3} {fn:>3}  "
            f"{_ratio(tp, tp + fp):9.2f} {_ratio(tp, tp + fn):6.2f}"
        )
    tp, fp, fn = total
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    print(
        f"\n{len(labels)} labelled files ({len(expected)} true positives, "
        f"{len(labels) - len(expected)} look-alikes)"
    )
    print(
        f"OVERALL precision {precision:.2f} (target {TARGET_PRECISION})  "
        f"recall {recall:.2f} (target {TARGET_RECALL})"
    )
    for path, rule in sorted(expected - found):
        print(f"  MISSED  {path} ({rule})")
    for path, rule in sorted(found - expected):
        print(f"  EXTRA   {path} ({rule})")
    ok = precision >= TARGET_PRECISION and recall >= TARGET_RECALL
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
