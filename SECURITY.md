# Security policy

## Reporting a vulnerability

Please report security issues **privately**, not in a public issue:

1. Go to the [Security tab](https://github.com/kush0o7/quantum-scan/security) of this repository.
2. Choose **Report a vulnerability** (GitHub private vulnerability reporting).

Include what you found, how to reproduce it (a small input file is ideal) and the quantum-scan
version (`quantum-scan --version`). Please do not include real secrets or customer data.

You will get a first response **within 7 days**. We will tell you whether we can reproduce it,
agree a fix and a disclosure date with you, and credit you if you wish.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| 0.1.x | no, please upgrade |

## What counts

quantum-scan scans untrusted repositories, so reports about crashes, hangs, excessive
resource use, leaked secrets or key material in output, terminal or HTML injection from
scanned file contents, or any network access during a scan are all in scope.

A wrong or missing finding (false positive or false negative) is not a security issue: please
use the issue templates for those.
