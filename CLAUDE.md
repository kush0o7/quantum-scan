# quantum-scan — project instructions

Free, open-source CLI + CI tool that finds quantum-vulnerable cryptography (RSA, ECC, DH)
in code and infrastructure, ranks risk, suggests post-quantum fixes (ML-KEM / ML-DSA,
hybrid where appropriate), and produces an audit-ready report.

## How this session works
- **The main session is the manager.** Plan, delegate to the subagents in `.claude/agents/`,
  integrate, and decide. Wear three hats: CEO (positioning, users, scope), CTO
  (architecture, bets, quality bar, risk), Principal Engineer (design, code, correctness).
- Invoking the team: if `.claude/agents/*` aren't registered as agent types (session
  started outside this folder), spawn a `general-purpose` agent with `model: sonnet` whose
  prompt is "Act as the agent defined in .claude/agents/<role>.md (read it first)" + task.
- Workflow per task: `researcher` brief (if domain knowledge needed) → `engineer` →
  `reviewer` (+ `security-auditor` for engine/IO/report changes) → loop until PASS → commit.
- End of every milestone: `ux-tester` pass; fix all FAIL issues; 3–5 line
  update to the user (done / next / risks).
- Never mark a task done without PASS + green checks (ruff, mypy, pytest, benchmark).
- Keep `TASKS.md` live (todo/doing/done). Log measured metrics in `PROGRESS.md`.
- Commit locally after every finished task. **Never push.**

## Mission & users (CEO)
Mission: make post-quantum readiness free, fast, trustworthy and effortless for every team.
Why now: NIST IR 8547 deprecates RSA/ECC by 2030 and disallows them by 2035; regulators
and bank vendor questionnaires ask "what's your post-quantum plan?".
Users (v0.1): (1) developer at a 10–200 person fintech selling to banks, (2) busy startup
CTO with 2 minutes, (3) non-technical compliance manager answering a bank questionnaire.
Job to be done: "an accurate crypto inventory and a credible migration plan in one command,
without configuring anything or sending my code anywhere."
Positioning: the free, developer-first standard for PQC readiness (Trivy for vulns,
Semgrep for patterns). Win on ease, speed, accuracy, openness. Open core later; $0 now.

### v0.1 success metrics (measure and report in PROGRESS.md)
| Metric | Target |
|---|---|
| Benchmark precision / recall | ≥ 0.90 / ≥ 0.85 |
| Speed | 10k-file repo < 10 s on a laptop |
| Trust | zero network calls during a scan (test-enforced) |
| Ease | nothing → readable report in ≤ 60 s from README's first block; quickstart ≤ 3 commands |
| Clarity | 100% of findings have plain-English explanation + copy-paste fix |
| Comprehension | ux-tester non-technical persona understands the executive summary |

## Technical principles (CTO)
- Trust first: 100% local, no telemetry/uploads/network. Never print or store secret/key
  contents — only locations and fingerprints.
- Accuracy over breadth. Every rule benchmarked. False positives are bugs.
- Rules are data: YAML rule files (see docs/adr/0003). Adding a library = adding a rule.
- tree-sitter parsing via prebuilt wheels (docs/adr/0002); no compilers to install.
- Open output standards: HTML, Markdown, CycloneDX CBOM, SARIF (docs/adr/0004).
- Pluggable scanners behind one `Scanner` interface (code + key files in v0.1).
- Store per-finding context for Mosca's theorem later (usage, exposure, key size).
- Tag rules with NIST IR 8547 / CNSA 2.0 / PCI DSS 4.0 references.
- Every significant decision → ADR in `docs/adr/` (context, options, decision,
  consequences; < 1 page).

## Radical ease of use (non-negotiable)
- `uvx quantum-scan`, `pipx run quantum-scan`, `pip install quantum-scan` all work; no
  system deps. No args = scan current folder. No config file required, ever.
- Terminal: short coloured summary first (score, high-risk count, top 3 fixes, next
  command). report.html: one self-contained offline file with score, findings by risk,
  why-it-matters, copy-paste fix, filters, executive summary. Print its path at the end.
- Plain English first, technical detail second.
- Commands: `scan` (default), `init` (GitHub Action + optional pre-commit, confirm
  prompt), `explain <rule-id>`, `fix --dry-run` (stub in v0.1). `--help` fits one screen.
- Every error says what went wrong AND what to do next. Auto-ignore vendor/build dirs;
  progress for big repos; clean Ctrl+C; macOS/Linux/Windows; offline.

## Engineering standards (Principal Engineer)
- Python 3.11+, typer, rich, pyproject (hatchling), pytest, ruff (lint+format), mypy
  strict on `src/quantum_scan`. Small functions, type hints, clear names.
- Benchmark honesty: the reviewer writes adversarial cases WITHOUT reading the rule
  implementation; M5 adds real-world precision on 5 OSS repos (50 hand-labelled findings),
  reported separately from the benchmark.
- Every rule: ≥1 true positive, ≥1 look-alike false positive, ≥1 edge case (aliases,
  re-exports, comments, strings, dynamic imports) — enforced by a meta-test.
- `benchmarks/` labelled cases + script printing per-rule and overall P/R; CI fails below
  targets. Perf test on a generated 10k-file fixture.
- Skip node_modules/.venv/.git/dist/build and binaries; parallel parsing.
- CLI: `scan [path] [--format html,md,cbom,sarif|all] [--fail-on SEV] [--out dir]
  [--baseline FILE] [--write-baseline FILE]`.
  Exit codes: **0 by default, even with findings** (a local scan reports, it doesn't fail);
  1 only when `--fail-on` is given and an active finding is at/above it; 2 tool error;
  130 Ctrl+C. The Action written by `init` passes `--fail-on high`.
- Suppressed (inline / `.quantum-scan-ignore`) and baselined findings are "accepted risk":
  shown in reports, excluded from score and `--fail-on`. The output dir gets a
  `.gitignore` containing `*`.
- Severity policy, hybrid-PQC exclusion and JWT advice: docs/adr/0007. Score counts each
  unique (rule, file) pair once: docs/adr/0005.
- SemVer, CHANGELOG.md, Apache-2.0, SECURITY.md, CONTRIBUTING.md ("add a rule in 5 min").
- Free CI: `.github/workflows/ci.yml` (lint, types, tests, benchmark). Create it; don't push.

Dev commands:
```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest -q
.venv/bin/python benchmarks/run.py
```

## Roadmap
See ROADMAP.md. Build only v0.1 now.

## ASK THE USER (stop and wait) before
- Anything that costs money or needs a paid plan
- Creating any account; pushing to GitHub; publishing to PyPI/npm/marketplaces
- Changing v0.1 scope, dropping a feature, or missing a success metric
- A cryptography judgment you're unsure of that changes product behaviour
- Renaming the project
Everything else (structure, free OSS libs, internal naming, tests, ADRs): decide like a
principal engineer and tell the user what you chose.
