# Roadmap

Only v0.1 is being built now. Later items are direction, not commitments.

| Version | Theme | Scope |
|---|---|---|
| **v0.1** | Core | Rule engine (tree-sitter), Python + JS/TS rules, committed private keys, HTML/MD/CBOM/SARIF, readiness score, benchmark + CI gate, `init` / `explain` / `fix --dry-run` (stub) |
| v0.2 | Reach | Java, Go, C#, Rust; dependency scanning; TLS/domain scanner; free web page (paste a public GitHub URL or domain → report; Vercel free tier; public data only); GitHub Action with PR annotations; pre-commit hook; Homebrew formula |
| v0.3 | Intelligence | Mosca risk scoring (data shelf-life + migration time vs. quantum threat horizon); dataflow/reachability; compliance mapping; PDF readiness report for bank questionnaires; VS Code extension with inline warnings |
| v0.4 | Fix | Auto-fix PRs; hybrid migration guides per library; crypto-agility score; real `fix` command |
| v1.0 | Launch | Public benchmark results; "State of Quantum Readiness in Fintech" research report; docs site; Docker image |
| Beyond | Platform | Runtime discovery; container/binary scanning; team dashboard (paid tier, open core) |

## Competitive landscape (checked 2026-12-03)

| Project | What it is | Our edge |
|---|---|---|
| anvilsecure/pqcutils (~130★) | Scans SSH/TLS servers and PCAPs for PQC support | We scan code; TLS scanning comes in v0.2 |
| OWASP/openshield (~70★) | Azure CSPM including quantum-unsafe crypto | We're cloud-agnostic and code-first |
| Quantum-Migration-Toolkit (~20★) | Multi-language scanner with AI remediation | Benchmarked accuracy, zero network, standard outputs (CBOM/SARIF) |
| IBM Quantum Safe Explorer, other enterprise tools | Paid enterprise discovery | Free, one command, developer-first |
