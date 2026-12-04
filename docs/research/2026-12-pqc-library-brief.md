# PQC library brief: Python + JS/TS (T2.1, T2.2)

Date: 2026-12-03. Sources: researcher briefs, then a manager verification pass.
Status key: **V** = verified at a primary source or by running the code. **S** = secondary
sources only. **U** = UNVERIFIED (must not reach user-facing text until checked).

## 1. Facts used in finding text

| Claim | Status | Source |
|---|---|---|
| NIST IR 8547 is **final** (2026-10-27) | V | https://csrc.nist.gov/pubs/ir/8547/final |
| IR 8547: quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035 | S | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf (PDF not machine-readable to our tools); CSA research note |
| Hybrid modes reportedly not targeted by the 2035 disallowance | S | secondary coverage; do not state as fact |
| ML-DSA for JOSE/COSE is **RFC 9964** (May 2026); `alg` = `ML-DSA-44/65/87`, key type `AKP` | V | https://www.rfc-editor.org/info/rfc9964 ; listed in panva/jose README |
| Hybrid/composite ML-DSA for JOSE is still a draft (`draft-ietf-jose-pq-composite-sigs-07`) | V | https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/ |
| PyJWT has no ML-DSA algorithm | V | https://pyjwt.readthedocs.io/en/stable/algorithms.html |
| panva/jose implements ML-DSA | U (README lists the RFC as a spec; no `alg` found) | https://github.com/panva/jose |
| CNSA 2.0 software/firmware signing: prefer by 2025, exclusive by 2030 | S (NSA PDF returns 403) | NSA CNSA 2.0 FAQ, as quoted by Entrust |
| PCI DSS 4.0.1 req. 12.3.3: inventory of cipher suites/protocols, reviewed every 12 months; mandatory since 2025-03-31; does not name PQC | S | vendor quotes of the standard. Tag as **inventory support**, never "PCI requires PQC" |

## 2. Post-quantum APIs that exist today (never flagged; used in fix text)

| Ecosystem | API | Status |
|---|---|---|
| Python `cryptography` ≥ 48 (PyPI wheels, OpenSSL ≥ 3.5) | `from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa`; `mlkem.MLKEM768PrivateKey.generate()`, `.public_key().encapsulate()`, `.decapsulate(ct)`; `mldsa.MLDSA65PrivateKey.generate().sign(data)`; also MLKEM1024, MLDSA44/87, `MLDSAMuHasher` | **V: ran on 51.0.1** (2026-12-03) |
| Python `cryptography` 51 | `serialization.MLDSA44Ed25519PrivateKey` (composite, OpenSSH) | V (changelog) |
| Python `cryptography` 49 | ML-DSA signing of X.509 certs, CSRs, CRLs | V (changelog) |
| liboqs-python | `oqs.KeyEncapsulation(...)`, `oqs.Signature(...)` | prototyping only per its README; needs a compiler if liboqs missing |
| pycryptodome 4.7 | ML-KEM, ML-DSA, SLH-DSA, X-Wing listed on PyPI | U (module names) |
| Node.js | `generateKeyPair('ml-dsa-44/65/87')` v24.6; `'ml-kem-512/768/1024'` + `crypto.encapsulate/decapsulate` v24.7; `'slh-dsa-*'` v24.8 | V (type strings in docs; versions from docs history, extracted) |
| Node.js TLS | `ecdhCurve` default `'auto'`; docs give `X25519MLKEM768` as an example value | V |
| @noble/post-quantum | `ml_kem768`, `ml_dsa65`, `slh_dsa*` | U (versions/audit) |

Hybrid exclusion regex for rules (ADR 0007):
`(?i)ml[-_]?kem|mlkem|ml[-_]?dsa|mldsa|slh[-_]?dsa|kyber|dilithium|x25519mlkem|x-?wing|\boqs\b`

## 3. Library behaviour that shapes rules (verified)

| Library | Fact | Consequence |
|---|---|---|
| jsonwebtoken | `alg: options.algorithm \|\| 'HS256'`; asymmetric key with HS* throws | Omitted `algorithm` → no finding |
| PyJWT | `jwt.encode(..., algorithm="HS256")` default | Omitted → no finding |
| python-jose | `ALGORITHMS.RS256` constants are attributes | Matcher compares a CallRef's last segment for value constraints |
| cryptography x509 | builders chain: `CertificateBuilder().subject_name(...)...sign(...)` | Matcher supports `*` in `call` patterns |

## 4. Rule plan (M2)

Python (20, from T2.1 §4): rsa/ec/edwards/x25519/dh-dsa keygen; rsa-encrypt; sign; ecdh-exchange;
verify + public load; private-key load; x509 issue; CSR sign; PyJWT sign/verify; python-jose;
pycryptodome keygen / encrypt-sign (`Crypto.*` + `Cryptodome.*`); paramiko; `ecdsa` / `rsa`
packages; PyNaCl.

JS/TS (16, from T2.2 §8): node:crypto rsa / ec-dh-dsa / eddsa keygen, rsa-encrypt, sign, verify,
key-exchange, key-load; WebCrypto asymmetric; TLS classical-only `ecdhCurve`; jsonwebtoken
sign/verify; jose sign / encrypt; node-forge keygen / cert-issuance / rsa-encrypt; node-rsa,
elliptic, tweetnacl, @noble/curves.

Every rule: library facts marked U above are confirmed (docs or installed package) by the
engineer before the rule ships, or the clause is dropped.

## 5. Known gaps (documented false negatives)

- Receivers the resolver can't name (`def f(key): key.sign(...)`): rules key on creation/load sites.
- Cross-file re-exports and wrappers.
- File-level hybrid exclusion also hides genuine classical use in the same file (accepted, ADR 0007).
- `jsonwebtoken.verify` without `algorithms` infers from the key: not flagged (too noisy).
