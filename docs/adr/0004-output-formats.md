# ADR 0004: Output formats

- Status: Accepted (2026-12-03)
- Date: 2026-12-03

## Context
Three audiences: developers (terminal, PR annotations), CTOs (one-glance summary),
compliance (a document they can forward). Plus machines (crypto inventory, CI).

## Options
Custom JSON only · HTML only · **open standards + human reports**.

## Decision
| Output | File | Standard | Audience | Default |
|---|---|---|---|---|
| Terminal summary | — | rich | developer, CTO | always |
| HTML report | `report.html` | single self-contained file, no network, CSP | everyone, esp. compliance | **yes** |
| Markdown | `report.md` | GFM | PRs, wikis | `--format md` |
| CBOM | `cbom.json` | CycloneDX 1.6 `cryptographic-asset` components | auditors, inventory tools | `--format cbom` |
| SARIF | `results.sarif` | SARIF 2.1.0 | GitHub code scanning | `--format sarif` |

`--format all` writes everything. Default output dir: `./quantum-scan-report/`
(`--out` to change). The tool writes a `.gitignore` containing `*` inside the output dir
so reports are never committed by accident.

**Exit codes** (amended 2026-12-03): default is **0** even with findings: a local scan
reports, it doesn't "fail". `--fail-on <severity>` is opt-in → exit 1 when an *active*
finding is at/above it. 2 = tool error, 130 = Ctrl+C. The workflow written by `init`
passes `--fail-on high`.

**Accepted risk** (amended 2026-12-03): findings suppressed inline
(`quantum-scan: ignore[rule-id]`), by `.quantum-scan-ignore`, or present in a baseline
(`--baseline <file>`; created with `--write-baseline <file>`) never trigger `--fail-on`,
and are excluded from the score, but still appear in every report under "Accepted risk"
with the reason (inline / ignore file / baseline). Baselines match on `Finding.fingerprint`
(stable across line shifts), so CI fails only on NEW findings. CBOM and SARIF are validated against vendored official JSON schemas
in tests (offline). HTML uses Jinja2 with autoescape; all CSS/JS inline.

## Consequences
- + Plugs into GitHub code scanning and SBOM/CBOM tooling with zero glue.
- + Default run produces exactly one file to open; no flags to learn.
- − Four renderers to keep in sync: all render from one `ScanResult`, with snapshot tests.
