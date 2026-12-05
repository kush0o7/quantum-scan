# Expected scan result (ground truth for the demo)

Run `quantum-scan examples/vulnerable-app`. It must report exactly these 5 findings
and nothing else. Line numbers are 1-based. If you edit a file, update this table.

## Findings (true positives)

| File:line | Rule id | Severity | Why it fires |
|---|---|---|---|
| `payments_api/keys.py:9` | `py.cryptography.rsa-keygen` | high | Creates an RSA key |
| `payments_api/crypto_utils.py:14` | `py.cryptography.rsa-keygen` | high | Same call through an alias (`rsa as _rsa`) |
| `payments_api/auth.py:11` | `py.pyjwt.asymmetric-sign` | medium | JWT signed with RS256 |
| `web/server.js:6` | `js.node-crypto.rsa-keygen` | high | `generateKeyPairSync('rsa', ...)` |
| `web/token.ts:5` | `js.node-crypto.rsa-keygen` | high | `generateKeyPair('rsa-pss', ...)` in TypeScript |

## Look-alikes (must NOT fire)

| File:line | What it is | Why it is safe |
|---|---|---|
| `payments_api/auth.py:18` | `jwt.encode(..., algorithm="HS256")` | Shared-secret signing, not a public-key algorithm |
| `payments_api/crypto_utils.py:19` | `AESGCM.generate_key` | Symmetric key |
| `payments_api/crypto_utils.py:22` | `AESGCM(...).encrypt` | Symmetric encryption |
| `payments_api/crypto_utils.py:27` | `Fernet.generate_key` | Symmetric key |
| `payments_api/crypto_utils.py:32` | `hashlib.sha256` | Hash, not a key |
| `payments_api/pq_ready.py:8` | `mlkem.MLKEM768PrivateKey.generate()` | Post-quantum (ML-KEM) |
| `payments_api/legacy.py:5` | Commented-out `rsa.generate_private_key` | A comment is not code |
| `payments_api/legacy.py:8` | String containing `generate_private_key` | A string is not a call |
| `web/server.js:10` | `crypto.createHash('sha256')` | Hash, not a key |
| `web/server.js:14` | Commented-out `generateKeyPairSync('rsa', ...)` | A comment is not code |
| `web/pq.js:5` | `generateKeyPairSync('ml-kem-768')` | Post-quantum (ML-KEM) |

## Notes

- The ML-KEM look-alikes live in their own files (`pq_ready.py`, `pq.js`). Packaged rules
  skip a whole file that mentions ML-KEM or ML-DSA (ADR 0007), so mixing them into a file
  with an RSA call would hide that call.
- `# expected:` / `// expected:` and `# not-a-finding` comments are for people. The
  scanner ignores them.
- No real keys or secrets are in this folder.
