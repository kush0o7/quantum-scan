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

### 2026-12-05 — v0.1.0 candidate (lean mode)
- Terminal redesign, report.html (traffic light, bank statement, PDF), 10 rules + key-file scanner, MCP server (`quantum-scan mcp`), README.
- Benchmark: 20 hand-written cases, P 1.00 / R 1.00 (self-graded; real-world precision deferred to v0.2). 10k-file scan 1.5 s. 534 tests, ruff + mypy clean.
- Reviewer pass: 1 blocker (hang reading hostile `.git/HEAD`), 2 majors (legacy encrypted PEM missed, MCP errors swallowed): all fixed.
- Release checklist: bump version to 0.1.0, regenerate `docs/assets/terminal.svg`, then ask before GitHub push / PyPI.

### 2026-12-05 — v0.1.0 released
- PyPI quantum-scan 0.1.0 (Trusted Publishing); GitHub release v0.1.0; CI green on 3 OS x 3 Python; sample report on GitHub Pages; demo GIF in README.

### 2026-12-05 — v0.2.0 released
- PyPI quantum-scan 0.2.0 (Trusted Publishing); GitHub release v0.2.0; CI green on 3 OS x 3 Python.
- New: dependency inventory (never scored), config scanner (8 rules), certificate scanner, trust-store handling (vendored CA bundles are info-only), grouped reports, `scripts/realworld.py`.
- Benchmark: 52 labelled files (31 TP, 21 look-alikes), P 1.00 / R 1.00 (self-graded). 607 tests.
- Reviewer pass: 3 blockers (non-string names in manifests, RecursionError on deep nesting, config-regex slowdown), all fixed with regression tests.
- Real-world dataset (local only, not published): 203 public fintech repos, 14 (7%) with a quantum-vulnerable crypto use; precision not yet measured (labeling pending).

### 2026-12-06 — v0.2.1 released
- PyPI quantum-scan 0.2.1; GitHub release v0.2.1; CI green on 3 OS x 3 Python (PR #2).
- Fixes: dependency findings no longer "also locked in" their own lockfile; code findings in test/example paths rank one level lower (listed, not hidden).
- Added SECURITY.md (private reporting, 0.2.x supported, 7-day response), CONTRIBUTING.md, issue templates. 612 tests, benchmark P/R 1.00 (52 files, self-graded).
- Next: label labeling_v2.csv (67 rows), research report, Show HN. See TASKS.md handoff.
