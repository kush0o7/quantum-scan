# ADR 0006: License — Apache-2.0

- Status: Accepted
- Date: 2026-12-03

## Context
Target users are fintechs selling to banks; their legal teams review every dependency.
We plan an open-core model later (free CLI forever, paid dashboard).

## Options
| License | Patent grant | Enterprise-friendly | Open core compatible |
|---|---|---|---|
| MIT | no explicit grant | yes | yes |
| **Apache-2.0** | **yes** | **yes (default-approved at most companies)** | yes |
| GPL-3.0 / AGPL | yes | often blocked by legal | complicates paid tier |
| BSL / SSPL | — | not OSI open source | contradicts "free, open" positioning |

## Decision
Apache-2.0 for code and rules. Contributions under inbound=outbound (no CLA for now).

## Consequences
- + Explicit patent grant and termination clause: banks' legal teams accept it.
- + Compatible with all our dependencies (MIT/BSD/Apache).
- − Others may fork commercially; we compete on quality, rules and the hosted product.
