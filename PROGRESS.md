# Progress

## Success metrics (v0.1)
| Metric | Target | Actual | Evidence |
|---|---|---|---|
| Benchmark precision | ≥ 0.90 | 1.00 | `benchmarks/run.py` (20 hand-written cases, 10 rules; author knew the rules, so real-world precision on OSS repos is still to measure) |
| Benchmark recall | ≥ 0.85 | 1.00 | same |
| Speed (10k files) | < 10 s | 1.5 s | 10k files, 5% with a finding, incl. key-file scan |
| Network calls during scan | 0 | — | no-network test |
| Nothing → report | ≤ 60 s, ≤ 3 commands | — | ux-tester timing |
| Findings with plain English + fix | 100% | — | rule schema + meta-test |
| Non-technical persona understands exec summary | yes | — | ux-tester |

## Log
### 2026-12-03 — Phase 0 + Phase 1 plan
- Repo, CLAUDE.md, six subagents, planning docs, ADRs 0001–0006.
- tree-sitter bet checked: prebuilt wheels install with no compiler (tree-sitter 0.27.0);
  ~0.6 ms to parse a 100-line Python file.
- Name check: `quantum-scan` free on PyPI and github.com/kush0o7.
- Waiting for approval of the v0.1 plan.

### 2026-12-05 — MVP slice shipped locally
- `quantum-scan` runs end to end: terminal summary + report.html, 3 rules, exit 0 by default.
- Clean-wheel check: example app scanned in 1.7 s wall; 5 expected findings found, 11 look-alikes ignored.
- Realistic 10k-file scan (5% crypto files): 0.7–1.0 s (reviewer-measured, 8 CPUs). Worst case (every file has a hit): ~9 s.
- 514 tests, ruff + mypy strict clean.
