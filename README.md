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
| Any file | Private keys committed to the repository (location and a short fingerprint only; the key is never shown) |

Each finding says what it is, why it matters (NIST's transition plan, IR 8547, deprecates RSA and
elliptic curves after 2030 and disallows them after 2035), and how to move to ML-KEM or ML-DSA. Code already
using post-quantum or hybrid algorithms is not flagged.

**Not checked in v0.1:** dependencies, TLS settings, config files. The report says so.
Scores are a prioritisation aid, not a compliance certificate.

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
