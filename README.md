# quantum-scan

**Find the cryptography that quantum computers will break, and get a plan to fix it, in one command.**

> 🚧 Pre-release (v0.1 in development). The quickstart below is the target experience.

```bash
uvx quantum-scan          # scan the current folder, no install
open quantum-scan-report/report.html
```

- 100% local: your code never leaves your machine. No telemetry.
- Finds RSA, ECC and Diffie-Hellman use in Python and JavaScript/TypeScript, plus committed private keys.
- Plain-English explanations and copy-paste fixes (ML-KEM / ML-DSA, hybrid where it makes sense).
- Outputs: HTML report, Markdown, CycloneDX CBOM, SARIF (GitHub code scanning).

License: Apache-2.0.
