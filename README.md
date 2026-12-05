<p align="center">
  <img src="docs/assets/logo-a.svg" alt="quantum-scan logo" width="96">
</p>

<h1 align="center">quantum-scan</h1>

<p align="center"><b>Find the cryptography that quantum computers will break, and get a plan to fix it, in one command.</b></p>

<p align="center">
  <a href="https://pypi.org/project/quantum-scan/"><img alt="PyPI" src="https://img.shields.io/pypi/v/quantum-scan"></a>
  <a href="https://github.com/kush0o7/quantum-scan/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/kush0o7/quantum-scan/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/pypi/l/quantum-scan"></a>
  <img alt="Python versions" src="https://img.shields.io/pypi/pyversions/quantum-scan">
  <a href="https://pypi.org/project/quantum-scan/"><img alt="Downloads" src="https://img.shields.io/pypi/dm/quantum-scan"></a>
</p>

<p align="center">
  <img src="docs/assets/demo.gif" alt="quantum-scan scanning an example app and showing a score of 41/100 with the top fixes" width="820">
</p>

## Quickstart

```bash
pipx install quantum-scan      # or: pip install quantum-scan
quantum-scan                   # scans the current folder
open quantum-scan-report/report.html      # macOS; xdg-open on Linux, start on Windows
```

No config, no account, no setup. [See a sample report](https://kush0o7.github.io/quantum-scan/) first if you like. The terminal shows your score and the top fixes; the HTML
report has the plain-English explanation, copy-paste fixes, and a short paragraph you can
paste into a bank's security questionnaire.

![quantum-scan terminal output](docs/assets/terminal.svg)

## What it finds

| Where | What |
|---|---|
| Python | RSA and elliptic-curve key generation (`cryptography`, PyCryptodome), SSH keys (`paramiko`), JWTs signed with RS/ES/PS (`PyJWT`) |
| JavaScript / TypeScript | RSA and EC/ECDH keys (`node:crypto`), JWTs signed with RS/ES/PS (`jsonwebtoken`, `jose`) |
| Dependencies | RSA/ECC libraries declared in `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (inventory only: direct or transitive, never scored) |
| Config files | nginx and Apache TLS groups, `sshd_config` / `ssh_config` key exchange and host keys, cert-manager `privateKey.algorithm`, Terraform key specs (AWS KMS and ACM, Google KMS, Azure Key Vault), `JWT_ALGORITHM=RS256`-style settings |
| Certificates | `.pem`, `.crt`, `.cer`, `.der` files: key type, size and expiry (RSA/ECC certificates valid past 2030 rank higher; private material is never printed) |
| Any file | Private keys committed to the repository (location and a short fingerprint only; the key is never shown) |

Each finding says what it is, why it matters (NIST's transition plan, IR 8547, deprecates RSA and
elliptic curves after 2030 and disallows them after 2035), and how to move to ML-KEM or ML-DSA. Code already
using post-quantum or hybrid algorithms is not flagged.

**Not checked:** live TLS connections (nothing is probed over the network) and languages other than
Python and JS/TS. The report says so.
Scores are a prioritisation aid, not a compliance certificate.

## Why this matters now

- **The deadline is set.** NIST's final transition plan, [IR 8547](https://doi.org/10.6028/NIST.IR.8547)
  (October 2026), deprecates RSA and elliptic-curve cryptography after 2030 and disallows
  them after 2035.
- **Data stolen today is at risk.** "Harvest now, decrypt later": encrypted traffic and
  backups recorded now can be decrypted once a large quantum computer exists. Anything that
  must stay secret past ~2030 is already exposed.
- **Customers are asking.** Banks and enterprise buyers now ask vendors for a post-quantum
  plan, and PCI DSS 4.0 (req. 12.3.3) already expects an inventory of the cipher suites and
  protocols you use.
- **Migration takes years, and step one is knowing where your crypto is.** Most teams
  can't answer that today. quantum-scan answers it in seconds.

Nobody has broken RSA-2048 yet. The point is that the migration has to start before
anyone does.

## Why not just grep, or ask an AI agent?

| | `grep -r RSA` | Ask an AI agent | General SAST tools | Enterprise PQC tools | **quantum-scan** |
|---|---|---|---|---|---|
| Understands code (imports, aliases, arguments) | ❌ text only | ⚠️ sometimes | ✅ | ✅ | ✅ tree-sitter AST |
| Same answer every run | ✅ | ❌ | ✅ | ✅ | ✅ deterministic |
| Reads every file in a large repo | ✅ | ❌ context-limited | ✅ | ✅ | ✅ ~1.5 s / 10k files |
| Post-quantum rules + fixes included | ❌ | ⚠️ may invent versions | ⚠️ few PQC-specific rules | ✅ | ✅ sourced, test-checked |
| Code stays on your machine | ✅ | ❌ usually sent to a provider | ✅ | varies | ✅ no network (test-enforced) |
| Report a bank or auditor can read | ❌ | ❌ | ⚠️ developer-focused | ✅ | ✅ HTML + "what to tell your bank" |
| CI gate + baselines for accepted risk | ❌ | ❌ | ✅ | ✅ | ✅ `--fail-on`, `--baseline` |
| Cost | free | per-token | free / paid | paid | **free, Apache-2.0** |

**AI agents and quantum-scan work best together.** The agent is good at changing code;
quantum-scan is the repeatable source of truth it can call through MCP, before and after
the change.

## How it works

```text
files ─▶ walker ─▶ prefilter ─▶ tree-sitter parse ─▶ import resolver ─▶ rule matcher ─▶ findings ─▶ score + reports
         skips      cheap byte     Python, JS/TS;       aliases, from-      YAML rules:      redacted
         vendor,    search; most   parallel across      imports, require,   call + argument  snippets,
         binaries,  files stop     CPU cores            destructuring →     constraints      stable
         symlinks   here                                canonical names                      fingerprints
```

- **Accurate, not noisy.** `from cryptography.hazmat.primitives.asymmetric import rsa as r;
  r.generate_private_key(...)` is found; `# rsa.generate_private_key(...)` in a comment is
  not. `jwt.encode(..., algorithm="RS256")` is flagged; `"HS256"` is not. Files that already
  use ML-KEM / ML-DSA / hybrid X25519MLKEM768 aren't flagged.
- **Rules are data.** Each rule is a YAML file (what to match, why it matters, the fix,
  references). Adding a library means adding a rule, not code.
- **Safe on untrusted repos.** No network, symlinks not followed, size caps, secrets in
  code snippets redacted with an allow-list, private keys reported by fingerprint only.
- **CI-friendly.** Exit 0 by default; `--fail-on high` gates builds; `--baseline` and inline
  `quantum-scan: ignore[rule-id] reason` record accepted risk without hiding it.

## Use it from Claude Code (and other AI tools)

quantum-scan ships an [MCP](https://modelcontextprotocol.io) server so an assistant can scan
a folder and explain the results.

```bash
pipx install "quantum-scan[mcp]"
claude mcp add quantum-scan -- quantum-scan mcp
```

Then ask: *"How quantum-ready is this repo?"* or *"Explain the top finding and fix it."*

Cursor (`~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project):

```json
{
  "mcpServers": {
    "quantum-scan": { "command": "quantum-scan", "args": ["mcp"] }
  }
}
```

**Example** (illustrative; numbers are from the bundled `examples/vulnerable-app`):

```text
$ claude mcp add quantum-scan -- quantum-scan mcp

> Is this repo quantum-safe?

● quantum-scan - scan(path: ".")

  Not yet: it scores 41/100 (grade D), with 5 findings in 5 files (4 high, 1 medium).
  Fix first: RSA key generation in payments_api/keys.py and web/server.js (use ML-KEM-768
  to encrypt, ML-DSA-65 to sign). Then make the JWT algorithm in payments_api/auth.py configurable.
```

Tools: `scan(path)` (score, grade, counts, top fixes, findings with redacted snippets) and
`explain(rule_id)`. Read-only and local: it writes nothing and uses no network.

## Your code never leaves your machine

quantum-scan makes no network calls and has no telemetry. Findings never include key
material: snippets are redacted and committed keys are reported by location and fingerprint
only. The report is one self-contained HTML file you can open offline.

## CI

```bash
quantum-scan --fail-on high     # exit 1 if there is an active high-risk finding
```

By default the exit code is 0 even with findings. Accept a known finding with a
`quantum-scan: ignore` comment, a `.quantum-scan-ignore` file, or a baseline
(`--write-baseline` / `--baseline`).

## Roadmap

HTML report today. Coming next: Markdown, CycloneDX CBOM and SARIF output, more libraries,
`init` (GitHub Action) and `fix`. See [ROADMAP.md](ROADMAP.md).

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q && .venv/bin/python benchmarks/run.py
```

Adding a rule is adding a YAML file: see [src/quantum_scan/rules/README.md](src/quantum_scan/rules/README.md).

## License

Apache-2.0

---

<p align="center">If quantum-scan saved you time, a star on GitHub helps other teams find it.<br>
<a href="https://github.com/kush0o7/quantum-scan">github.com/kush0o7/quantum-scan</a></p>
