# quantum-scan

**Find the cryptography that quantum computers will break, and get a plan to fix it, in one command.**

![quantum-scan terminal output](docs/assets/terminal.svg)

## Quickstart

```bash
pipx install quantum-scan      # or: pip install quantum-scan
quantum-scan                   # scans the current folder
open quantum-scan-report/report.html      # macOS; xdg-open on Linux, start on Windows
```

No config, no account, no setup. The terminal shows your score and the top fixes; the HTML
report has the plain-English explanation, copy-paste fixes, and a short paragraph you can
paste into a bank's security questionnaire.

## What it finds

| Where | What |
|---|---|
| Python | RSA and elliptic-curve key generation (`cryptography`, PyCryptodome), SSH keys (`paramiko`), JWTs signed with RS/ES/PS (`PyJWT`) |
| JavaScript / TypeScript | RSA and EC/ECDH keys (`node:crypto`), JWTs signed with RS/ES/PS (`jsonwebtoken`, `jose`) |
| Any file | Private keys committed to the repository (location and a short fingerprint only; the key is never shown) |

Each finding says what it is, why it matters (NIST plans to deprecate RSA and elliptic curves
after 2030 and disallow them after 2035), and how to move to ML-KEM or ML-DSA. Code already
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
