# Architecture

Status: v0.1 design, approved 2026-12-03; M1 in progress. Decisions behind it are in `docs/adr/`.

## One-screen view

```
quantum-scan scan [path]
        │
        ▼
  cli.py (typer) ── smart defaults, no config needed ──┐
        │                                              │
        ▼                                              │
  walker.py        list files: skip .git, node_modules,│ .venv, dist, build, vendor,
                   binaries, files > 2 MB; never follow symlinks out of the root
        │
        ▼
  scanners/        one interface: Scanner.scan(files) -> list[Finding]
   ├─ code.py      Python + JS/TS via the rule engine below
   └─ keyfile.py   committed private keys (any file) -> location + fingerprint only
        │
        ▼
  engine/          (code scanner internals, mypy strict)
   ├─ prefilter    cheap byte search for each rule's trigger words; most files stop here
   ├─ parse        tree-sitter parse (prebuilt grammar wheels), ProcessPool across files
   ├─ resolve      imports/aliases/requires -> canonical names
   │               `from cryptography.hazmat.primitives.asymmetric import rsa as r`
   │               `r.generate_private_key(...)` -> `cryptography...rsa.generate_private_key`
   └─ match        rule `match` (canonical call + argument constraints) -> Finding
        │
        ▼
  scoring.py       readiness score 0–100, unique (rule, file) pairs (ADR 0005), counts, prioritised migration plan
        │
        ▼
  reporters/       terminal (rich) · report.html · report.md · cbom.json · results.sarif
```

## Key types (`models.py`)

| Type | Fields (abridged) |
|---|---|
| `Rule` | id, title, languages, severity, confidence, crypto{algorithm, primitive, usage}, match, message, why, fix, references, compliance |
| `Finding` | rule_id, severity, confidence, location{path, line, col, end_line, end_col}, snippet (redacted for key material), message, why, fix, references, compliance, crypto{algorithm, primitive, usage, key_size?, curve?}, library, language, fingerprint, risk_context |
| `risk_context` | quantum_exposure (`harvest-now-decrypt-later` \| `future-forgery`), path_kind (`source` \| `test` \| `example`), data_shelf_life (null in v0.1), migration_effort (null in v0.1). Stored so Mosca scoring (v0.3) needs no re-scan. |
| `ScanResult` | findings, score, counts, files_scanned, files_skipped, duration, tool/rule versions |

`Finding.fingerprint` = stable hash of rule id + path + normalised matched text. It lets
SARIF/CI de-duplicate across runs. For key files it is `sha256` of the decoded key body
(not reversible; the body itself is never stored).

## Rules are data

Rules live in `src/quantum_scan/rules/<language>/*.yaml` and are packaged with the
wheel. Format: ADR 0003. Authors describe **what** to match by canonical name; the
engine handles **how** (aliases, imports, tree-sitter). A raw tree-sitter `query:` escape
hatch exists for patterns the canonical matcher can't express.

## Accuracy

- `benchmarks/cases/` holds annotated source files: `# qs-expect: <rule-id>` above a line
  that must be found, `# qs-ok: <rule-id>` above a look-alike that must not be.
- `benchmarks/run.py` prints precision/recall per rule and overall; CI fails below
  P ≥ 0.90, R ≥ 0.85. The same files drive per-rule pytest cases.
- A meta-test requires each rule to have ≥1 TP, ≥1 look-alike and ≥1 edge case.

## Speed

Prefilter (bytes `in` check, no parsing) → only candidate files are parsed → parse +
match runs in a `ProcessPoolExecutor` (chunked). Measured: ~0.6 ms to parse a 100-line
Python file. A perf test generates a 10k-file fixture; target < 10 s.

## Trust and safety

- No network code in the package. A test blocks `socket` and DNS and runs a full scan.
- Key material: the key-file scanner reads, fingerprints and drops the body; snippets for
  those findings are replaced by `-----BEGIN … PRIVATE KEY----- [redacted]`.
- YAML via `safe_load` only. HTML via Jinja2 with autoescape + strict CSP, no external
  resources. Symlinks are not followed; per-file size cap; parse errors are skipped and
  counted, never fatal.
- Accepted risk: inline `quantum-scan: ignore[<rule-id>]`, `.quantum-scan-ignore`
  (gitignore syntax), or `--baseline <file>` (made with `--write-baseline`, matched on
  fingerprint). Such findings stay in every report under "Accepted risk" but don't count
  toward the score or `--fail-on`. All optional.
- Exit code 0 by default; `--fail-on` is opt-in (ADR 0004). The output dir gets a
  `.gitignore` containing `*`.

## Extending

- New library → new YAML rule + annotated benchmark cases. No code.
- New language → add the grammar wheel + a `resolve` adapter (imports → canonical names).
- New scanner (dependencies, TLS, certificates, cloud KMS…) → implement `Scanner`.
