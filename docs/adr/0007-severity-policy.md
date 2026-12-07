# ADR 0007: Severity policy, hybrid-PQC exclusion, and signature/JWT advice

- Status: Accepted (2026-12-03)
- Date: 2026-12-03

## Context
Severity drives the score, the terminal's top 3 and `--fail-on`. It must reflect real
quantum risk: harvest-now-decrypt-later (HNDL) for confidentiality, and the long life of
signatures that anchor trust. CNSA 2.0 puts software/firmware signing first in its timeline.

## Decision
| Use | Severity | Why |
|---|---|---|
| Committed private key (any type) | critical (high in test/fixture/example paths) | Exploitable today, not just later |
| Encryption, key exchange/agreement (RSA-OAEP/PKCS1, ECDH, DH, X25519) | high | HNDL: traffic recorded now can be decrypted later |
| Key generation, use unknown (RSA, EC, DH, DSA) | high | Key may protect confidentiality |
| Key generation, signature-only algorithm (Ed25519, Ed448) | medium | Use is known: signing |
| Private-key load (use unknown) | medium | Key may decrypt or sign; inventory |
| CSR signing (a request, not issuance) | medium | Not a trust anchor itself |
| Long-lived signatures: CA/certificate issuance, code signing, firmware signing | high | Trust anchors live for years; CNSA 2.0 prioritises signing |
| Other signatures, signature use unknown (incl. JWT RS*/ES*/PS*/EdDSA) | medium | Forgery needs a quantum computer at signing time; text says the rule could not tell the use and to raise priority if the key is long-lived |
| Verify-only (incl. JWT verify), public-key load | low | Dependency on someone else's keys; inventory value |

Ed25519 / X25519 / Ed448 / X448 are quantum-vulnerable (elliptic-curve discrete log) and are flagged.

**Not flagged:** hybrid or pure post-quantum usage, e.g. `X25519MLKEM768`,
`SecP256r1MLKEM768`, any ML-KEM / ML-DSA / SLH-DSA (and draft hybrid composite) API. A
classical primitive used *as a component of a hybrid construction* is not a finding.
Benchmark cases prove both directions (`qs-ok` for hybrids). When the engine can't tell
whether a classical call is part of a hybrid, it does not raise severity above medium.

**JWT/JOSE fix text** (amended 2026-12-03 after source check): ML-DSA for JOSE/COSE is
now RFC 9964 (May 2026); hybrid/composite JOSE signatures are still an IETF draft
(draft-ietf-jose-pq-composite-sigs); mainstream JWT libraries (PyJWT, jsonwebtoken) don't
support ML-DSA yet. Advise crypto-agility now (algorithm in config, key IDs, rotation
path) and a crypto inventory; swap to ML-DSA when your JWT library ships it.

## Consequences
- + Severity tracks real-world urgency; fewer "everything is high" reports.
- − Use detection is heuristic in v0.1 (e.g. `x509.CertificateBuilder().sign()` → CA
  issuance → high); unknown use stays medium and says so.

Update (v0.2.1): code findings in test and example paths are also ranked one level lower
(still listed), matching config, certificate and key-file findings.
