# ADR 0003: YAML rule format

- Status: Accepted (2026-12-03)
- Date: 2026-12-03

## Context
"Rules are data, not code." Adding a library must be a YAML file plus test cases, writable
in 5 minutes by someone who doesn't know tree-sitter.

## Options
1. Raw tree-sitter queries per rule: powerful, but per-language and hard to write.
2. Semgrep-compatible syntax: familiar, but needs a pattern compiler we'd have to build.
3. **Canonical-name matching + argument constraints, with a raw-query escape hatch.**

## Decision
Option 3. Example:
```yaml
id: py.cryptography.rsa-keygen
title: RSA key generation
languages: [python]
library: cryptography
severity: high            # ADR 0007
confidence: high
crypto: {algorithm: RSA, primitive: keygen, usage: unknown}
quantum_exposure: harvest-now-decrypt-later
match:
  any:
    - call: cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key
      capture: {key_size: {name: key_size, position: 1}}
# JWT-style constraint: args: [{name: algorithm, position: 2, regex: "^(RS|ES|PS)\\d{3}$"}]
# JS options object:    args: [{position: 2, path: [algorithm], regex: ...}]
# escape hatch:         - {query: "(call) @match", prefilter: [token]}
exclude_if_file_matches: ["(?i)ml[-_]?kem|kyber"]   # ADR 0007 hybrid exclusion
message: This creates an RSA key that future quantum computers can break.
why: Anything this key encrypts or signs can be recorded today and broken later ...
fix: |
  Plan a move to ML-KEM-768 (encryption) or ML-DSA-65 (signatures) ...
references: [https://csrc.nist.gov/pubs/ir/8547/ipd]
compliance: [NIST-IR-8547, CNSA-2.0, PCI-DSS-4.0-12.3.3]
```
The full field reference is the docstring of `src/quantum_scan/rule.py` (source of truth).
```
Loaded with `yaml.safe_load`, validated by a typed loader with errors that name the file,
field and fix. Unknown keys are errors. Test cases live in `benchmarks/cases/` as
annotated source: `# qs-expect: <rule-id>` / `# qs-ok: <rule-id>` on the line above.

## Consequences
- + Rules are readable by security reviewers, not just engineers.
- + One rule can cover Python and JS when canonical names differ only by import path.
- − The matcher only sees literal or same-file-constant arguments in v0.1; a non-literal
  `algorithm=var` won't match (documented false negative, prefer it over noise).
