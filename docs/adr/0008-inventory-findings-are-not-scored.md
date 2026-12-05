# ADR 0008: Inventory findings are shown but never scored

Status: accepted (v0.2, 2026-12-05)

## Context
v0.2 adds a dependency scanner. A library such as `cryptography` or `rsa` in a lockfile says
the project *can* do RSA/ECC, not that it does, and many are transitive (pulled in by another
package). Scoring them would punish teams for things they cannot act on, and would make the
score noisy.

## Options
1. Score declared libraries like code findings. Noisy, unfair for transitive dependencies.
2. Hide them. Loses the inventory that auditors and banks ask for.
3. Show them as inventory (severity `info`, weight 0) and score only real uses.

## Decision
Option 3. Dependency findings have `kind="dependency"` and severity `info`; the score weight
for `info` is 0 (ADR 0005), so they never change the score, the grade, or `--fail-on`. They are
listed separately (terminal "Inventory" line, report "Dependencies" group), one per
(folder, ecosystem, package), marked direct, transitive or unknown. When the same library is used
in code, the code finding is scored and the inventory entry links to it ("used in code: file:line").

## Consequences
- A project with only declared dependencies keeps 100/100 and still lists them.
- The Checked line says "dependencies" (declared in manifests and lockfiles; offline, no registry).
- Config and certificate findings (later in v0.2) are real findings and are scored.
