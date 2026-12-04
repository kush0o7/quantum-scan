# ADR 0004: Output formats

- Status: Proposed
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
(`--out` to change). CBOM and SARIF are validated against vendored official JSON schemas
in tests (offline). HTML uses Jinja2 with autoescape; all CSS/JS inline.

## Consequences
- + Plugs into GitHub code scanning and SBOM/CBOM tooling with zero glue.
- + Default run produces exactly one file to open; no flags to learn.
- − Four renderers to keep in sync: all render from one `ScanResult`, with snapshot tests.
