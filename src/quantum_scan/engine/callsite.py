"""Resolver output: language-neutral call sites with canonical names.

Each language resolver (python.py, javascript.py) parses one file and returns a list of
`CallSite`. The matcher only ever sees `CallSite`s, so rules stay language-agnostic.

Canonical names
---------------
Python:  full import path + attribute chain.
    `from cryptography.hazmat.primitives.asymmetric import rsa as r; r.generate_private_key()`
    -> "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"
JS/TS:   module specifier WITHOUT a `node:` prefix + member chain.
    `const { generateKeyPairSync: g } = require('node:crypto'); g('rsa')`
    -> "crypto.generateKeyPairSync"
    `import jwt from 'jsonwebtoken'; jwt.sign(...)` -> "jsonwebtoken.sign"
    (default import and `import * as` both resolve to the module itself)
    `new forge.pki.rsa.KeyPair()` style `new X()` is a call to X.
Variables assigned from a call (flow-insensitive, same file):
    `k = rsa.generate_private_key(...); k.sign(...)`
    -> "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key().sign"
Unresolvable callees (local functions, unknown receivers) are not emitted.
Alternative imports of one name (`try: from Cryptodome.X import RSA` /
`except ImportError: from Crypto.X import RSA`) yield ONE CallSite PER canonical name,
at the same location. Consumers must deduplicate findings per (rule, location).
`text` may be truncated for very long expressions; don't rely on it beyond snippets and
fingerprints.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Union

from quantum_scan.models import Location


@dataclass(frozen=True, slots=True)
class Unknown:
    """An argument whose value can't be determined statically (variable, expression)."""

    text: str = ""


@dataclass(frozen=True, slots=True)
class CallRef:
    """An argument that is itself a resolved call, e.g. `ec.SECP256R1()`."""

    name: str  # canonical name of the callee


# Literal values, lists/tuples of values, dicts (JS object literals / Python dict
# literals with string keys), nested calls, or Unknown. Same-file constants
# (`ALG = "RS256"` at module level / `const ALG = 'RS256'`) are substituted.
ArgValue = Union[  # noqa: UP007 - recursive alias needs Union
    str, int, float, bool, None, Unknown, CallRef, list["ArgValue"], dict[str, "ArgValue"]
]


@dataclass(frozen=True, slots=True)
class CallSite:
    name: str  # canonical callee name
    args: tuple[ArgValue, ...]  # positional arguments in order (spread -> Unknown)
    kwargs: dict[str, ArgValue] = field(default_factory=dict)  # Python keyword args
    location: Location = field(default_factory=lambda: Location("", 0, 0, 0, 0))
    text: str = ""  # source text of the whole call expression (for snippet/fingerprint)
