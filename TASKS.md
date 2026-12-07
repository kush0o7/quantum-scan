# Tasks

Status: **v0.1 approved 2026-12-03 with 9 changes (Decisions.md) — building M1**. Owners are subagents in `.claude/agents/`.
Every task: engineer → reviewer (+ security-auditor where marked 🔒) → PASS + green checks → commit.

## Doing
- [ ] M2: remaining rules (≈ 9 more Python, ≈ 13 more JS/TS, private-key file rule), benchmark corpus + P/R gate, blind adversarial cases
- [ ] M3: report.md, cbom.json, results.sarif; HTML filters
- [ ] M4: init, explain polish, fix --dry-run, UX pass
- [ ] M5: harden, perf test, CI workflow, docs, install paths, real-world precision

## Done (MVP slice, 2026-12-05)
- [x] M1 engine: loader, walker, Python + JS/TS resolvers, matcher, code scanner, accepted risk, redaction (all reviewed; commits 98f1617…67279dd)
- [x] Slice: 3 rules, scoring, terminal summary, report.html, CLI, examples/vulnerable-app (commit e977621)
- [x] Verified from a clean wheel install: `quantum-scan` in examples/vulnerable-app → 5/5 findings, 0/11 look-alikes, 1.7 s
- Slice security audit was interrupted by the usage limit; manager re-ran its top checks (hostile filenames, symlinked outputs, no-network, broken pipe) and fixed the one real finding (terminal escape codes in file names)

## Follow-ups (logged, not blocking: no crash, hang or secret leak)
- (next release) Reword "NIST plans to deprecate…" in all rule `why` texts (src/quantum_scan/rules/**/*.yaml) and the executive summary + bank statement in src/quantum_scan/reporters/html.py to "NIST's transition plan (IR 8547) deprecates … after 2030 and disallows … after 2035"; regenerate examples/sample-output with scripts/make_sample_report.sh.
- (reviewer 2026-12-05) MCP `scan` accepts any existing path (`/`, `~`) with no cap or timeout; consider a root restriction.
- (reviewer) Key scanner: >256 KB files skipped silently; PuTTY/PGP/PKCS#12 keys not detected; README says "private keys" (PEM/OpenSSH).
- (reviewer) Keygen fix headline is generic for `rsa-pss` (sign-only); body branches correctly.
- (reviewer) Claims in rule fix text to re-verify at release: Node 24.6/24.7 versions, `cryptography>=48` has mlkem/mldsa (verified on 51.0.1), OpenSSH 10 default mlkem768x25519-sha256 (paramiko rule).
- JS: block scoping treated as function scope; `.then` callback params unbound; global `crypto` disabled file-wide by any binding
- Python: tuple-unpacking aliasing (`a, b = x, y`), `y = x` aliasing of imports
- Matcher: CallRef `endswith` match for arg `call:` could match a look-alike local module path
- Resolver perf on pathological minified files (~1 s for a 500 KB single line): consider skipping *.min.js / very long lines
- Scans of ≤ 32 candidate files run in-process with no chunk timeout: a hostile regex in a user rule dir can still hang a small scan (trust boundary documented)
- After a worker crash, retry the chunk file by file (today: counted as "crashed" and warned)
- `--no-inline-ignore` / `--no-ignore-file` for auditing third-party repos
- Perf: reviewer saw ~18 s / 10k files with a hit in EVERY file under load; measure the realistic 10k fixture (5% hits) on an idle machine in T5.2 and optimise if > 10 s
- ScanStats: add files_prefiltered/files_unmatched so scanned + skipped + unmatched == files_seen
- Slice security audit not completed by an auditor: still unchecked — copy-button JS, bidi chars in HTML, CLI argument-rewriting edge cases; run in M5 full audit
- HTML report filters (CLAUDE.md spec) → M3 T3.3
- JS/Python: passing a const to an unknown mutating function (`tweak(O)`) still substitutes the literal (static-analysis limit; document)

## Done
- [x] P0.1 Repo skeleton, Apache-2.0 LICENSE, .gitignore, README stub, pyproject
- [x] P0.2 CLAUDE.md (mission, principles, standards, team, ASK ME)
- [x] P0.3 Six subagents (researcher, engineer, reviewer, security-auditor, ux-tester, tech-writer)
- [x] P0.4 TASKS/PROGRESS/ROADMAP/ARCHITECTURE, ADR 0001
- [x] P1.1 v0.1 plan (this file) + ADRs 0002–0006
- [x] P1.3 Plan approved with changes; ADRs 0002–0005 accepted, ADR 0007 severity policy
- [x] P1.2 Name check: `quantum-scan` is free on PyPI and as github.com/kush0o7/quantum-scan

## Todo — v0.1 plan

### M1 · Engine core
| ID | Task | Owner | Acceptance criteria |
|---|---|---|---|
| T1.1 | Models + rule loader | engineer | `Rule`/`Finding`/`ScanResult` dataclasses; YAML `safe_load`; unknown key / bad value → error naming file, field and fix; mypy strict clean |
| T1.2 | File walker 🔒 | engineer | Skips .git, node_modules, .venv, venv, dist, build, vendor, `__pycache__`, binaries (NUL-byte sniff), files > 2 MB; no symlink escape; `.quantum-scan-ignore` honoured; unreadable files counted, not fatal |
| T1.3 | Parse + resolver (Python) | engineer | Canonical names through `import x`, `import x as y`, `from x import y as z`, `from x import *` (known modules), attribute chains; tests for each |
| T1.4 | Parse + resolver (JS/TS) | engineer | ESM `import`/`import * as`/default/named+alias, CJS `require` + destructuring, `node:` prefix, `.js/.mjs/.cjs/.ts/.tsx`; type-only imports ignored |
| T1.5 | Matcher + prefilter + parallelism + suppression | engineer | `call`, `args` (literal/regex/same-file const), `capture`, raw `query`; ProcessPool; deterministic ordering; stable `Finding.fingerprint` (survives line shifts); inline `quantum-scan: ignore[...]` + `.quantum-scan-ignore` + baseline → finding marked accepted risk with reason (not dropped) |
| T1.6 | `scan` CLI skeleton 🔒 | engineer | `quantum-scan` (no args) = `scan .`; flags `--format --fail-on --out --baseline --write-baseline`; exit **0 by default even with findings**, 1 only with `--fail-on` and an active finding at/above it, 2 tool error; accepted-risk findings never trigger `--fail-on`; output dir gets `.gitignore` with `*`; clean Ctrl+C (exit 130, no traceback); progress bar > 500 files; every error says what to do next |
| T1.7 | No-network test 🔒 | engineer | Test blocks `socket.connect`/`getaddrinfo` and runs a full scan + all reporters; also asserts no networking modules imported by the package |

### M2 · Rules + benchmark
| ID | Task | Owner | Acceptance criteria |
|---|---|---|---|
| T2.1 | Research brief: Python libs | researcher | cryptography, pycryptodome, PyJWT, python-jose, paramiko: exact APIs, FP traps, edge cases, PQC fix + lib availability, references; UNVERIFIED marked |
| T2.2 | Research brief: JS/TS libs | researcher | node:crypto, jsonwebtoken, jose, node-forge: same contents as T2.1 |
| T2.3 | Python rules | engineer → tech-writer (text) | ≥ 12 rules covering RSA/EC/DH/Ed25519/X25519 keygen, sign, encrypt, key load; JWT RS*/ES*/PS*; paramiko RSA/ECDSA keys; each with message/why/fix/refs/compliance |
| T2.4 | JS/TS rules | engineer → tech-writer (text) | ≥ 8 rules: generateKeyPair[Sync] rsa/ec/dh/ed25519/x25519, publicEncrypt/privateDecrypt, createSign/sign, createECDH/createDiffieHellman, jsonwebtoken + jose RS*/ES*/PS*, node-forge rsa |
| T2.5 | Private key file rule 🔒 | engineer | RSA/EC/DSA/OPENSSH/PKCS#8 PEM headers in any text file; output = path, line, key type, `sha256:` fingerprint; body never stored or printed; test/fixture paths downgraded one severity level |
| T2.7 | Hybrid-PQC look-alikes | engineer | `qs-ok` cases proving X25519MLKEM768 / ML-KEM / ML-DSA / hybrid usage is NOT flagged (ADR 0007), Python + JS |
| T2.8 | Blind adversarial cases | reviewer | Written from the rule *descriptions* only, without reading rule YAML or engine code; kept in `benchmarks/cases/adversarial/`; counted in P/R |
| T2.6 | Benchmark corpus + runner | engineer, cases attacked by reviewer | ≥ 40 labelled cases (aim 100+); `benchmarks/run.py` prints per-rule + overall P/R; meta-test: every rule has TP + look-alike + edge case; exits non-zero below P 0.90 / R 0.85 |

### M3 · Reports
| ID | Task | Owner | Acceptance criteria |
|---|---|---|---|
| T3.1 | Score, counts, migration plan | engineer | ADR 0005 formula + unit tests; migration plan groups findings by fix, ordered by severity × count |
| T3.2 | Terminal summary | engineer | First screen: score + grade, "X high-risk findings", top 3 fixes, next command, report path; details below; `NO_COLOR` respected |
| T3.3 | report.html 🔒 | engineer → tech-writer (exec summary) | One offline file; CSP meta; autoescape; score, exec summary, findings grouped by risk, why + copy-paste fix (copy button), filters; XSS test with crafted filename/code |
| T3.4 | report.md, cbom.json, results.sarif | engineer | CBOM validates against CycloneDX 1.6 schema, SARIF against 2.1.0 schema (vendored, offline); snapshot tests |

### M4 · Commands, examples, UX
| ID | Task | Owner | Acceptance criteria |
|---|---|---|---|
| T4.1 | `explain <rule-id>` | engineer | Prints message, why, fix, references; unknown id → "did you mean …" + `quantum-scan rules` hint |
| T4.2 | `init` 🔒 | engineer | Writes `.github/workflows/quantum-scan.yml` (+ optional pre-commit) after a confirmation prompt; never overwrites without asking; `--yes` for CI |
| T4.3 | `fix --dry-run` stub | engineer | Lists suggested changes per finding; says real auto-fix arrives in v0.4 |
| T4.4 | `--help` | engineer → tech-writer | Fits one 80×24 screen with 3 examples |
| T4.5 | examples/vulnerable-app + sample-output | engineer | Realistic fintech-style Python + JS app with true positives AND look-alikes; outputs committed to `examples/sample-output/` |
| T4.6 | Milestone UX pass | ux-tester | All three personas PASS |

### M5 · Harden & ship-ready (local only)
| ID | Task | Owner | Acceptance criteria |
|---|---|---|---|
| T5.1 | Full security audit | security-auditor | PASS; all HIGH fixed |
| T5.2 | Perf test | engineer | Generated 10k-file fixture scanned < 10 s; recorded in PROGRESS.md |
| T5.3 | CI workflow | engineer | `.github/workflows/ci.yml`: ruff, mypy, pytest, benchmark gate; matrix macOS/Linux/Windows × py3.11–3.13; not pushed |
| T5.4 | Docs | tech-writer | README (≤ 3-command quickstart first), ARCHITECTURE, CONTRIBUTING ("add a rule in 5 min"), SECURITY, CHANGELOG v0.1.0 |
| T5.5 | Install paths | engineer | Built wheel works via `uvx --from dist/*.whl`, `pipx run --spec`, `pip install` in a clean venv |
| T5.7 | Real-world precision | reviewer (labels), manager | Scan 5 OSS repos (pyjwt, python-jose, a Node auth server, a fintech SDK, one more), hand-label 50 findings, report real-world precision separately in PROGRESS.md |
| T5.6 | Final metrics + UX pass | ux-tester, manager | All six metrics measured, target vs actual in PROGRESS.md |

## Top risks
| # | Risk | Impact | Mitigation |
|---|---|---|---|
| 1 | Benchmark is self-graded (we write rules and cases) → inflated P/R | False confidence; noisy tool | Reviewer writes blind adversarial cases (T2.8); real-world precision on 5 OSS repos reported separately (T5.7); corpus size next to every number |
| 2 | `uvx quantum-scan` / `pipx run` can't truly be measured until published to PyPI (needs your OK) | Ease metric partly unverified | Measure with the built wheel locally; publish only after you approve |
| 3 | Alias/import resolution misses cross-file re-exports and dynamic code | False negatives | Documented gap; edge-case tests; dataflow in v0.3 |
| 4 | PQC library support is immature (no stable ML-KEM/ML-DSA in some languages; no standard PQ JWT algorithms yet) | Fix advice could be wrong or unusable | Researcher cites primary sources; fixes state "hybrid / crypto-agility now, swap when lib X ships"; UNVERIFIED claims never reach users |
| 5 | Committed-key rule floods results with test fixtures | Noise → uninstall | Downgrade test/fixture/example paths; inline + file ignores |
| 6 | Grammar wheel missing for some OS/Python combo | `pip install` fails | CI matrix across 3 OSes × 3 Pythons; pin compatible ranges |

## v0.2 reviewer follow-ups (non-blocking)
- Strip or visibly escape ESC/bidi characters in report.html text (terminal already does).
- `score()` and MCP counts rely on dependency rules being `severity: info`; filter on `kind` too.
- Wrap each scanner in `run_scan` so one scanner bug becomes a warning, not a failed scan.
- `scripts/realworld.py` worker uses `python -I`, which ignores PYTHONPATH: needs quantum-scan installed.
- `_line_of` in dependencies.py splits the whole file per finding (quadratic on huge manifests).

## Handoff (2026-12-06, after v0.2.1)
**Done:** v0.2.1 released: [PyPI](https://pypi.org/project/quantum-scan/0.2.1/) ·
[GitHub release](https://github.com/kush0o7/quantum-scan/releases/tag/v0.2.1). SECURITY.md,
CONTRIBUTING.md, issue templates, private vulnerability reporting enabled.

**Next, in order:**
1. Kush labels `~/quantum-scan-research/labeling_v2.csv` (67 rows) so real-world precision can be stated.
2. Research report "How ready is fintech for quantum?" (aggregates only, no company table).
3. Show HN with the report.
4. GitHub Action + score badge.
5. MCP registry listing.
6. Python 3.15 install failure (`pip install quantum-scan` fails on a 3.15 venv).
7. Java and Go rules.

**Open:** hyperswitch `encryption.rs` private-key check (non-test path, no fixture hints; disclosure
decision is Kush's); Windows walker 7-vs-6 root cause (files-seen count differs on Windows).
