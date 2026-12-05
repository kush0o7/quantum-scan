"""Rule data model (ADR 0003). Loading/validation lives in `rule_loader.py`.

YAML shape (all keys shown; unknown keys are errors):

    id: py.cryptography.rsa-keygen          # lowercase, dot/dash separated, unique
    title: RSA key generation
    languages: [python]                     # python | javascript | typescript | any
    library: cryptography
    severity: high                          # ADR 0007
    confidence: high
    crypto: {algorithm: RSA, primitive: keygen, usage: unknown}
    quantum_exposure: harvest-now-decrypt-later   # | future-forgery | exposed-now
    match:
      any:                                  # a CallSite matching ANY clause is a finding
        - call: cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key
          args:                             # optional; ALL constraints must hold
            - {name: key_size, position: 1, regex: "^\\d+$"}
          capture:                          # optional; fills RiskContext fields
            key_size: {name: key_size, position: 1}
        - query: "(call) @match"            # raw tree-sitter escape hatch (+ prefilter)
          prefilter: [some_literal]
    exclude_if_file_matches:                # optional; ADR 0007 hybrid exclusion
      - "(?i)ml[-_]?kem|mlkem|kyber"
    message: ...                            # plain English (required, non-empty)
    why: ...
    fix: ...                                # must include a copy-paste snippet/command
    references: [https://...]
    compliance: [NIST-IR-8547, CNSA-2.0, PCI-DSS-4.0-12.3.3]

Argument constraint semantics (`ArgConstraint`):
- The argument is looked up by `name` (Python kwarg) first, then by `position` (0-based).
- `path` walks into dict values (JS options objects): e.g. position 2, path [algorithm]
  for `jwt.sign(p, k, {algorithm: 'RS256'})`.
- Exactly one of `equals`, `one_of`, `regex`, `call` (value is a CallRef whose canonical
  name equals this, or ends with `.<this>` for dotted patterns) may be given; none means
  "argument must be present".
- List values match if ANY element satisfies the constraint.
- Missing argument: no match, unless `if_missing: match`.
- `Unknown` values never satisfy a value constraint (prefer a false negative to noise).
- A `CallRef` value (a resolved constant/attribute/call such as `ALGORITHMS.RS256` or
  `ec.SECP256R1`) is compared by its LAST name segment for equals/one_of/regex
  ("RS256", "SECP256R1"); `call:` compares its canonical name exactly, plus suffix matching
  (`ec.SECP256R1` matches `...asymmetric.ec.SECP256R1`) only when the pattern has two or
  more segments; a bare `OAEP` never matches `evil.OAEP`.

Trust boundary: rule files are code-equivalent configuration. Packaged rules are reviewed;
extra rule dirs are trusted like any config the user chooses to run. Regexes are not
sandboxed (keep them linear: no nested quantifiers such as `(a+)+`).

`exclude_if_file_matches` regexes search the raw file text, comments included, and only its
first 256 KB. `query` clauses must contain an `@match` capture, be at most 2 KB and may not
use regex predicates (#match? etc.; use `args.regex`). They are validated at load time.

Dependency rules (scanners/dependencies.py) use `package` clauses instead of `call`:

        - package: {ecosystem: pypi, names: [cryptography, "pyjwt[crypto]", rsa]}

They have no `args`/`capture`/`query`. Severity `info` means "inventory": shown in
reports, never counted in the score (ADR 0008).

Config rules (scanners/config.py) use `config` clauses; each match is one finding at its line:

        - config:
            files: ["sshd_config", "**/sshd_config.d/*.conf"]
            pattern: '^\\s*KexAlgorithms\\s+(?![+^-])(?!.*(?:mlkem|sntrup))'
            when_file: "(?i)optional regex the whole file must contain"

Matching is per line, so a "without X" condition is a negative lookahead in `pattern`.

Call patterns:
- `call` is an exact canonical name, or a glob where `*` matches any characters
  (including dots and `()`), e.g. `cryptography.x509.CertificateBuilder()*.sign` matches
  `cryptography.x509.CertificateBuilder().subject_name().issuer_name().sign`. The first
  segment must be literal, with no `*` (it is the prefilter token); the loader rejects it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from quantum_scan.models import Confidence, CryptoInfo, QuantumExposure, Severity

Language = Literal["python", "javascript", "typescript", "any"]


@dataclass(frozen=True, slots=True)
class ArgConstraint:
    name: str | None = None
    position: int | None = None
    path: tuple[str, ...] = ()
    equals: str | int | bool | None = None
    one_of: tuple[str | int, ...] = ()
    regex: str | None = None
    call: str | None = None
    if_missing: Literal["match", "no-match"] = "no-match"


@dataclass(frozen=True, slots=True)
class Capture:
    name: str | None = None
    position: int | None = None
    path: tuple[str, ...] = ()


def normalize_name(ecosystem: str, name: str) -> str:
    """Canonical package name: lowercase; for pypi also `_` and `.` become `-` (PEP 503)."""
    name = name.strip().lower()
    if ecosystem == "pypi":
        head, bracket, extra = name.partition("[")
        head = head.replace("_", "-").replace(".", "-")
        return head + bracket + extra
    return name


@dataclass(frozen=True, slots=True)
class PackageMatch:
    """A dependency clause: any of `names` declared in an `ecosystem`'s manifest or lockfile.

    Names are compared normalised (lowercase; `_` and `.` become `-` for pypi). A pypi name
    may carry one extra, e.g. `pyjwt[crypto]`, which matches only when that extra is requested.
    """

    ecosystem: Literal["pypi", "npm"]
    names: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ConfigMatch:
    """A config clause: `pattern` matches a line of a file whose path matches one of `files`.

    `files` are globs on the scan-relative POSIX path: `*` stays inside one folder, `**/` spans
    folders, and a glob with no `/` matches the file name in any folder. `when_file` (optional)
    is a regex the whole file must also contain, e.g. to tell cert-manager YAML from other YAML.
    """

    files: tuple[str, ...]
    pattern: str
    when_file: str | None = None


@dataclass(frozen=True, slots=True)
class MatchClause:
    """Exactly one of `call` (canonical-name match), `query` (raw tree-sitter), `package`
    (dependency) or `config` (config-file line)."""

    config: ConfigMatch | None = None
    package: PackageMatch | None = None
    call: str | None = None
    args: tuple[ArgConstraint, ...] = ()
    capture: dict[str, Capture] = field(default_factory=dict)  # key_size, curve
    query: str | None = None
    prefilter: tuple[str, ...] = ()  # required with `query`; auto-derived for `call`


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    languages: tuple[Language, ...]
    library: str
    severity: Severity
    confidence: Confidence
    crypto: CryptoInfo
    quantum_exposure: QuantumExposure
    match: tuple[MatchClause, ...]
    message: str
    why: str
    fix: str
    references: tuple[str, ...]
    compliance: tuple[str, ...]
    exclude_if_file_matches: tuple[str, ...] = ()
    source_file: str = ""  # path of the YAML file, for error messages

    @property
    def kind(self) -> Literal["code", "dependency", "config"]:
        """Which scanner runs this rule (all clauses of a rule are of one kind)."""
        if any(c.package is not None for c in self.match):
            return "dependency"
        if any(c.config is not None for c in self.match):
            return "config"
        return "code"

    def prefilter_tokens(self) -> frozenset[str]:
        """Strings at least one of which must appear in a file for this rule to apply.

        For `call` clauses it is the root package (first segment of the canonical name):
        any import that resolves to it must spell it out in the file.
        """
        tokens: set[str] = set()
        for clause in self.match:
            if clause.call:
                tokens.add(clause.call.split(".", 1)[0])
            tokens.update(clause.prefilter)
        return frozenset(tokens)
