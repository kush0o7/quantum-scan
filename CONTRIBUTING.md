# Contributing

Thanks for helping. The most useful contributions are new rules and false-positive reports.

## Set up

```bash
git clone https://github.com/kush0o7/quantum-scan && cd quantum-scan
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
```

Python 3.11+. No system packages needed.

## Check your change

```bash
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest -q
.venv/bin/python benchmarks/run.py     # precision >= 0.90, recall >= 0.85
```

CI runs the same on Linux, macOS and Windows (Python 3.11 to 3.13).

## Add a rule (about 5 minutes)

Rules are YAML files in `src/quantum_scan/rules/`, not code. Copy a similar one
(for example `rules/python/cryptography-rsa-keygen.yaml`) and change:

- `id` (`py.`, `js.`, `cfg.`, `dep.` or `any.` prefix), `title`, `severity`, `languages`
- `match`: a `call:` / `query:` clause for code, `package:` for dependencies, or `config:`
  (file globs plus a line regex) for config files
- `message`, `why` and `fix` in plain English; the fix must start with one complete sentence
  and contain something to copy
- `references` and `compliance` (NIST IR 8547 and so on)

Format details: `src/quantum_scan/rules/README.md` and `docs/adr/0003-yaml-rule-format.md`.

## Add benchmark cases (required)

Every rule needs at least one **true positive** and one **look-alike** that must not match
(a comment, a string, the symmetric version of the API, a post-quantum use):

1. Put each file under `benchmarks/cases/<name>/` (one folder per case).
2. Label it in `benchmarks/labels.yaml`: `<folder>/<file>: <rule id>` for a true positive,
   `<folder>/<file>: []` for a look-alike.
3. Run `.venv/bin/python benchmarks/run.py`; a new rule must keep precision and recall above
   the targets.

Never commit real keys or certificates with private parts. Generate throwaway public
certificates and discard the private key.

## Pull requests

Keep them small, add tests, and note any user-visible change in `CHANGELOG.md`. Scans must stay
offline and must never print key material.

## Reporting problems

Use the issue templates. For security issues see [SECURITY.md](SECURITY.md).
