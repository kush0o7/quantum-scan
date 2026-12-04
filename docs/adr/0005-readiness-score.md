# ADR 0005: Readiness score formula (v1)

- Status: Accepted (2026-12-03)
- Date: 2026-12-03

## Context
A CTO and a compliance manager need one number they can understand and track. It must be
explainable in one sentence, stable across runs, and not punish a clean repo for its size.

## Options
1. % of crypto call-sites that are PQC-safe: needs PQC detection we don't have yet.
2. Linear 100 − Σ penalties, floored at 0: one big repo hits 0 fast; no differentiation.
3. **Exponential decay over weighted findings**: always 0–100, diminishing penalty.
4. Mosca-based risk: needs data shelf-life input; planned for v0.3.

## Decision
Option 3. `score = round(100 × e^(−P / 50))`, where
`P = Σ weight(severity) × factor(confidence)` over **unique (rule id, file) pairs** among
active findings (accepted-risk findings excluded). If a pair has several locations, it
counts once, at its highest severity × confidence.

Why unique pairs (amended 2026-12-03): one helper called 50 times in one file is one
migration task, not 50. Counting every location would let call-site density, not risk,
drive the grade, and would punish good code (one central wrapper used everywhere). The
same rule in a different file is counted again: that is a separate place to migrate.
Every location is still listed in the reports.

| Severity | Weight |  | Confidence | Factor |
|---|---|---|---|---|
| critical | 25 | | high | 1.0 |
| high | 10 | | medium | 0.7 |
| medium | 4 | | low | 0.4 |
| low | 1 | | | |
| info | 0 | | | |

Examples: one high = 82; five highs = 37; one critical = 61. Bands: A ≥ 90, B ≥ 75,
C ≥ 50, D ≥ 25, F < 25. No findings = 100. Outputs carry `score_version: 1`.
Plain-English: "100 means we found no quantum-vulnerable crypto; each finding lowers the
score, serious ones more."

## Consequences
- + Simple, monotonic, explainable; same result every run.
- − Not normalised by repo size (intentional: risk is absolute, not a ratio).
- − Will be superseded by a Mosca-aware v2 (new ADR) in v0.3; versioned to avoid confusion.
