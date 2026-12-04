# ADR 0001: Record architecture decisions

- Status: Accepted
- Date: 2026-12-03

## Context
quantum-scan is a security tool that others must trust. Contributors and users need to
see why we chose what we chose, not just the result.

## Options
1. No formal record (decisions live in chat and commit messages).
2. Lightweight ADRs in the repo (Michael Nygard format).
3. RFC process with review periods.

## Decision
Option 2. Every significant technical decision gets an ADR in `docs/adr/NNNN-title.md`
with Context, Options, Decision, Consequences, under one page. ADRs are immutable once
accepted; a change is a new ADR that supersedes the old one.

## Consequences
- Small cost per decision; big gain in reviewability and onboarding.
- ADR titles are listed in the docs index.
