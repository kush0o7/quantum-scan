# ADR 0002: Parse source code with tree-sitter (prebuilt wheels)

- Status: Accepted (2026-12-03)
- Date: 2026-12-03

## Context
Regex scanning for crypto APIs is noisy (comments, strings, look-alike names) and can't
follow aliases (`import rsa as r`). Python's `ast` only covers Python. We need Python and
JS/TS now, and Java/Go/C#/Rust in v0.2, with no compiler at install time
(`uvx quantum-scan` must just work).

## Options
| Option | Multi-language | Install | Accuracy | Notes |
|---|---|---|---|---|
| Regex | yes | trivial | low | FP-heavy; violates "accuracy over breadth" |
| Python `ast` + esprima etc. | per-language libs | mixed | high | N parsers, N APIs |
| **tree-sitter + grammar wheels** | yes, one API | prebuilt abi3 wheels | high | error-tolerant |
| Embed Semgrep | yes | large binary, LGPL engine | high | heavy; not our product |

## Decision
tree-sitter (`tree-sitter>=0.23`) with official grammar wheels (`tree-sitter-python`,
`-javascript`, `-typescript`). Verified 2026-12-03 on macOS arm64 / Python 3.12:
`pip install --only-binary=:all:` succeeds (tree-sitter 0.27.0); ~0.6 ms to parse a
100-line file. A language-specific **resolver** maps imports/aliases to canonical names
so rules stay language-agnostic data (ADR 0003).

## Consequences
- + One engine for all languages; error-tolerant parsing of broken/partial files.
- + Adding a language = one wheel + one resolver adapter.
- − We own the alias/import resolver (intra-file in v0.1; cross-file re-exports are a
  known gap, documented as low-confidence/edge cases).
- − Grammar wheels must exist for every OS/Python we support; CI matrix covers
  macOS/Linux/Windows × 3.11–3.13.
