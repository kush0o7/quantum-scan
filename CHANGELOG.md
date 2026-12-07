# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/); versions follow SemVer.

## [0.2.1] - 2026-12-06

### Changed
- Code findings in test and example paths now rank one level lower (still listed), like config,
  certificate and key-file findings (ADR 0007).

### Fixed
- Dependency findings no longer say "also locked in" about their own lockfile when a package
  appears with several versions in one lockfile.

### Added
- `SECURITY.md` (private reporting, supported versions), `CONTRIBUTING.md`, and GitHub issue
  templates (false positive, missed finding, feature request).

## [0.2.0] - 2026-12-05

"Reach": find quantum-vulnerable crypto where most of it lives, without adding noise.

### Added
- **Dependency inventory.** Reads `requirements*.txt`, `pyproject.toml` (PEP 621, Poetry,
  dependency groups), `Pipfile`, `package.json`, and the lockfiles `poetry.lock`, `uv.lock`,
  `Pipfile.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`. Reports RSA/ECC
  libraries as direct or transitive, linked to the code that uses them. Inventory only: never
  scored (ADR 0008).
- **Config scanner** with 8 rules: nginx and Apache TLS groups, `sshd_config` / `ssh_config`
  key exchange and host keys, cert-manager `privateKey.algorithm`, Terraform key specs (AWS
  KMS, AWS ACM, Google KMS, Azure Key Vault), `JWT_ALGORITHM=RS256`-style settings. Hybrid
  ML-KEM / sntrup setups are not flagged.
- **Certificate scanner** for PEM and DER files: key type, size and expiry. RSA/ECC
  certificates valid past 2030 rank higher; expired ones are informational. Private
  material is never printed.
- Reports (terminal, HTML) group findings into Code and keys, Configuration files,
  Certificates and Dependencies. The terminal lists direct libraries and collapses
  transitive ones into one line.
- `scripts/realworld.py`: shallow-clones public repos into a cache outside the repository,
  scans them offline and writes per-repo JSON plus a CSV sample for hand labeling.
- **Trust stores.** Vendored CA bundles (cacert.pem, certifi, files with more than 20
  certificates) are listed as one info-level "trust store (public CA certs)" entry per file,
  never scored, and collapsed to one line in the terminal.
- Benchmark grew to 52 labelled files (31 true positives, 21 look-alikes); precision and
  recall 1.00 on it.

### Changed
- "Checked / Not checked" now reads: checked Python, JS/TS, dependencies, config files,
  certificates, private keys; not checked live TLS connections and other languages.
- Wording: "NIST's transition plan (IR 8547) deprecates RSA and elliptic curves after 2030 and
  disallows them after 2035" replaces "NIST plans to deprecate".

## [0.1.0] - 2026-12-05

First release: Python and JS/TS rules (RSA/EC key generation, JWT signing), committed
private-key detection, score and grade, terminal summary, self-contained HTML report,
accepted-risk handling (inline, ignore file, baseline), MCP server.
