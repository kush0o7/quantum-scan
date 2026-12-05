# Tasks

Status: **v0.1 approved 2026-12-03 with 9 changes (Decisions.md) — building M1**. Owners are subagents in `.claude/agents/`.
Every task: engineer → reviewer (+ security-auditor where marked 🔒) → PASS + green checks → commit.

## Doing
- [x] M1 contracts (models, Rule, CallSite, Scanner): manager, committed
- [x] T1.1 + T1.2 rule loader + walker: reviewer PASS, security fixes verified (FIFO/symlink/alias-bomb), committed
- [x] T1.3 Python resolver: reviewer PASS after 2 rounds (per-scope bindings, compat imports), committed
- [x] T1.4 JS/TS resolver: reviewer PASS after 3 rounds (CallRef naming, .default interop, tsc/esbuild output, const budget), committed
- [ ] T1.5 matcher + prefilter + parallelism + accepted risk/baseline: built (55 tests); in review + security audit (known HIGH: swap temp reader to walker.read_source)
- [x] T2.1 / T2.2 research briefs → verified, docs/research/2026-12-pqc-library-brief.md
- Note T1.2: `.quantum-scan-ignore` is applied as accepted risk in T1.5 (ADR 0004), not as a walker skip

## Next (CEO call 2026-12-03): thin vertical slice, after T1.4 + T1.5 PASS
- [ ] S1 3 real rules: py RSA keygen (cryptography), PyJWT RS*/ES*/PS*, node:crypto generateKeyPair rsa
- [ ] S2 minimal `quantum-scan` CLI (T1.6 core): scan . by default, exit 0, terminal summary
- [ ] S3 basic report.html (escaped, offline) + output-dir .gitignore
- [ ] S4 examples/vulnerable-app (true positives + look-alikes); show terminal + report to CEO
Then M2–M5 as planned.

## Follow-ups (logged, not blocking: no crash, hang or secret leak)
- JS: block scoping treated as function scope; `.then` callback params unbound; global `crypto` disabled file-wide by any binding
- Python: tuple-unpacking aliasing (`a, b = x, y`), `y = x` aliasing of imports
- Matcher: CallRef `endswith` match for arg `call:` could match a look-alike local module path
- Resolver perf on pathological minified files (~1 s for a 500 KB single line): consider skipping *.min.js / very long lines
- Scans of ≤ 32 candidate files run in-process with no chunk timeout: a hostile regex in a user rule dir can still hang a small scan (trust boundary documented)
- After a worker crash, retry the chunk file by file (today: counted as "crashed" and warned)
- `--no-inline-ignore` / `--no-ignore-file` for auditing third-party repos
- Perf: reviewer saw ~18 s / 10k files with a hit in EVERY file under load; measure the realistic 10k fixture (5% hits) on an idle machine in T5.2 and optimise if > 10 s
- ScanStats: add files_prefiltered/files_unmatched so scanned + skipped + unmatched == files_seen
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
