"""Certificate scanner: X.509 certificates committed to the repository.

Reads only the public part of a certificate (key type, size or curve, expiry, subject) with a
small bounds-checked DER reader, so it needs no crypto library. It never reads or prints private
material: private keys are the key-file scanner's job. Post-quantum certificates are not flagged.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import PurePosixPath

from quantum_scan.models import CryptoInfo, Finding, Location, RiskContext, Severity
from quantum_scan.rule import Rule
from quantum_scan.scanners.base import SourceFile
from quantum_scan.walker import read_source

RULE_ID = "any.certificate.classical-key"
TRUST_STORE_RULE_ID = "any.certificate.trust-store"
TRUST_STORE_MIN_CERTS = 21  # more than 20 certificates in one file: a bundle, not a deployment
_TRUST_NAME = re.compile(
    r"^(cacerts?|ca[-_]?bundles?|ca[-_]certificates?|curl-ca-bundle|tls-ca-bundle|roots?"
    r"|trusted[-_]roots?|ca-root-nss|cert[-_]?bundle)(\.[a-z0-9]+)?\.(pem|crt|cer|cert)$",
    re.IGNORECASE,
)
_TRUST_DIRS = frozenset({"certifi", "ca-certificates", "truststore", "truststores", "trust-store"})
_TRUST_PATHS = ("etc/ssl/certs/", "pki/tls/certs/", "usr/share/ca-certificates/")


def is_trust_store(relpath: str, cert_count: int) -> bool:
    """A vendored CA bundle: well-known name or folder, or a file with over 20 certificates."""
    if cert_count >= TRUST_STORE_MIN_CERTS:
        return True
    path = PurePosixPath(relpath.lower())
    if _TRUST_NAME.match(path.name) or any(part in _TRUST_DIRS for part in path.parts[:-1]):
        return True
    return any(marker in "/" + relpath.lower() for marker in _TRUST_PATHS)


MAX_BYTES = 256 * 1024
MAX_CERTS_PER_FILE = 50
CERT_EXTENSIONS = frozenset({".pem", ".crt", ".cer", ".cert", ".der"})
PAST_2030 = datetime(2031, 1, 1, tzinfo=UTC)  # NIST IR 8547: deprecated after 2030

_PEM = re.compile(
    rb"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]{40,%d})-----END CERTIFICATE-----" % MAX_BYTES
)
_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA",  # RSASSA-PSS
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10046.2.1": "DH",
}
_CURVES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
}
_ALGORITHM = {
    "RSA": "RSA",
    "EC": "EC",
    "Ed25519": "EdDSA",
    "Ed448": "EdDSA",
    "X25519": "X25519",
    "X448": "X448",
    "DSA": "DSA",
    "DH": "DH",
}


class DerError(ValueError):
    pass


def _tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(tag, content_start, content_end) of the element at `pos`; raises DerError."""
    if pos + 2 > end:
        raise DerError("truncated")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > end:
            raise DerError("bad length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    if pos + length > end:
        raise DerError("length past end")
    return tag, pos, pos + length


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, pos = [], start
    while pos < end:
        tag, s, e = _tlv(data, pos, end)
        out.append((tag, s, e))
        pos = e
        if len(out) > 64:
            raise DerError("too many children")
    return out


def _oid(data: bytes, s: int, e: int) -> str:
    if e <= s:
        raise DerError("empty oid")
    first = data[s]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in data[s + 1 : e]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _time(data: bytes, tag: int, s: int, e: int) -> datetime:
    text = data[s:e].decode("ascii", errors="strict")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        year = int(text[:2])
        year += 2000 if year < 50 else 1900
        rest = text[2:12]
    elif tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        year, rest = int(text[:4]), text[4:14]
    else:
        raise DerError("not a time")
    return datetime(
        year,
        int(rest[0:2]),
        int(rest[2:4]),
        int(rest[4:6]),
        int(rest[6:8]),
        int(rest[8:10]),
        tzinfo=UTC,
    )


def _cn(data: bytes, s: int, e: int) -> str:
    """Common name from a Name, or '' (best effort)."""
    try:
        for _t, rs, re_ in _children(data, s, e):  # RDNs (SET)
            for _t2, as_, ae in _children(data, rs, re_):  # AttributeTypeAndValue
                kids = _children(data, as_, ae)
                if len(kids) == 2 and _oid(data, kids[0][1], kids[0][2]) == "2.5.4.3":
                    return data[kids[1][1] : kids[1][2]].decode("utf-8", errors="replace")[:80]
    except (DerError, IndexError):
        return ""
    return ""


@dataclass(frozen=True, slots=True)
class CertInfo:
    key_type: str  # RSA, EC, Ed25519 ...
    detail: str  # "2048-bit" or a curve name
    key_bits: int | None
    not_after: datetime
    subject: str
    fingerprint: str  # SHA-256 of the certificate (public), first 16 hex


def parse_certificate(der: bytes) -> CertInfo | None:
    """Parse one DER certificate; None for key types we do not flag; DerError if malformed."""
    tag, s, e = _tlv(der, 0, len(der))
    if tag != 0x30:
        raise DerError("not a sequence")
    tbs_tag, ts, te = _tlv(der, s, e)
    if tbs_tag != 0x30:
        raise DerError("no tbsCertificate")
    kids = _children(der, ts, te)
    index = 1 if kids and kids[0][0] == 0xA0 else 0  # optional [0] version
    # serial, sigAlg, issuer, validity, subject, spki
    if len(kids) < index + 6:
        raise DerError("short tbsCertificate")
    validity, subject, spki = kids[index + 3], kids[index + 4], kids[index + 5]
    vkids = _children(der, validity[1], validity[2])
    if len(vkids) != 2:
        raise DerError("bad validity")
    not_after = _time(der, vkids[1][0], vkids[1][1], vkids[1][2])
    sp = _children(der, spki[1], spki[2])
    if len(sp) != 2:
        raise DerError("bad spki")
    alg = _children(der, sp[0][1], sp[0][2])
    algorithm = _OIDS.get(_oid(der, alg[0][1], alg[0][2]))
    if algorithm is None:
        return None
    bits: int | None = None
    detail = ""
    if algorithm == "RSA":
        bits = _rsa_bits(der, sp[1])
        detail = f"{bits}-bit" if bits else ""
    elif algorithm == "EC" and len(alg) > 1 and alg[1][0] == 0x06:
        detail = _CURVES.get(_oid(der, alg[1][1], alg[1][2]), "")
    return CertInfo(
        key_type=algorithm,
        detail=detail,
        key_bits=bits,
        not_after=not_after,
        subject=_cn(der, subject[1], subject[2]),
        fingerprint=hashlib.sha256(der).hexdigest()[:16],
    )


def _rsa_bits(der: bytes, bitstring: tuple[int, int, int]) -> int | None:
    tag, s, e = bitstring
    if tag != 0x03 or e - s < 2:
        return None
    seq_tag, ss, se = _tlv(der, s + 1, e)  # skip the unused-bits byte
    if seq_tag != 0x30:
        return None
    parts = _children(der, ss, se)
    if not parts or parts[0][0] != 0x02:
        return None
    modulus = der[parts[0][1] : parts[0][2]].lstrip(b"\x00")
    return (len(modulus) - 1) * 8 + modulus[0].bit_length() if modulus else None


def certificates_in(data: bytes, relpath: str) -> list[tuple[CertInfo, int]]:
    """Certificates found in a PEM bundle or a DER file, each with its 1-based line (PEM)."""
    found: list[tuple[CertInfo, int]] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        for match in _PEM.finditer(data):
            if len(found) >= MAX_CERTS_PER_FILE:
                break
            try:
                der = base64.b64decode(b"".join(match.group(1).split()), validate=True)
                info = parse_certificate(der)
            except (binascii.Error, DerError, ValueError, UnicodeDecodeError, IndexError):
                continue
            if info is not None:
                found.append((info, data.count(b"\n", 0, match.start()) + 1))
        return found
    if PurePosixPath(relpath).suffix.lower() in CERT_EXTENSIONS and data[:1] == b"\x30":
        try:
            info = parse_certificate(data)
        except (DerError, ValueError, UnicodeDecodeError, IndexError):
            return []
        if info is not None:
            found.append((info, 1))
    return found


def severity_for(info: CertInfo, now: datetime) -> Severity:
    """Expired: info. Valid past 2030 (after NIST's deprecation date): medium. Else low."""
    if info.not_after < now:
        return Severity.INFO
    return Severity.MEDIUM if info.not_after >= PAST_2030 else Severity.LOW


class CertificateScanner:
    name = "certificate"

    def __init__(self, rules: Sequence[Rule], *, now: datetime | None = None) -> None:
        self.rule = next((r for r in rules if r.id == RULE_ID), None)
        self.trust_rule = next((r for r in rules if r.id == TRUST_STORE_RULE_ID), None)
        self.now = now or datetime.now(UTC)

    def scan(self, files: Sequence[SourceFile]) -> list[Finding]:
        if self.rule is None:
            return []
        out: list[Finding] = []
        for file in files:
            if file.size > MAX_BYTES:
                continue
            suffix = PurePosixPath(file.relpath).suffix.lower()
            if file.language is not None and suffix not in CERT_EXTENSIONS:
                continue  # source code: certificates inside strings are the key scanner's turf
            data = read_source(file, MAX_BYTES)
            if data is None:
                continue
            found = certificates_in(data, file.relpath)
            if found and self.trust_rule and is_trust_store(file.relpath, len(found)):
                out.append(self._trust_store(self.trust_rule, file, len(found), found[0][1]))
                continue
            for index, (info, line) in enumerate(found):
                out.append(self._finding(self.rule, file, info, line, index))
        return out

    @staticmethod
    def _trust_store(rule: Rule, file: SourceFile, count: int, line: int) -> Finding:
        shown = f"{count}+" if count >= MAX_CERTS_PER_FILE else str(count)
        return Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=Severity.INFO,
            confidence=rule.confidence,
            location=Location(file.relpath, line, 0, line, 0),
            snippet=f"trust store (public CA certs): {shown} certificates",
            message=rule.message,
            why=rule.why,
            fix=rule.fix,
            references=rule.references,
            compliance=rule.compliance,
            crypto=CryptoInfo("unknown", "key-material", "authentication"),
            risk=RiskContext(quantum_exposure=rule.quantum_exposure, path_kind=file.path_kind),
            language="any",
            library=rule.library,
            fingerprint=hashlib.sha256(f"{rule.id}\0{file.relpath}".encode()).hexdigest()[:32],
            kind="certificate",
        )

    def _finding(
        self, rule: Rule, file: SourceFile, info: CertInfo, line: int, index: int
    ) -> Finding:
        severity = severity_for(info, self.now)
        if file.path_kind != "source":
            severity = severity.downgraded()
        expiry = info.not_after.date().isoformat()
        size = f" {info.detail}" if info.detail else ""
        who = f", subject CN={info.subject}" if info.subject else ""
        state = "expired" if info.not_after < self.now else f"valid until {expiry}"
        return Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=severity,
            confidence=rule.confidence,
            location=Location(file.relpath, line, 0, line, 0),
            snippet=f"{info.key_type}{size} certificate, {state}{who}, "
            f"SHA-256 {info.fingerprint} (public certificate only)",
            message=rule.message,
            why=rule.why,
            fix=rule.fix,
            references=rule.references,
            compliance=rule.compliance,
            crypto=CryptoInfo(_ALGORITHM[info.key_type], "key-material", "authentication"),  # type: ignore[arg-type]
            risk=RiskContext(
                quantum_exposure=rule.quantum_exposure,
                path_kind=file.path_kind,
                key_size=info.key_bits,
                curve=info.detail if info.key_type == "EC" else None,
            ),
            language="any",
            library=rule.library,
            fingerprint=hashlib.sha256(
                f"{rule.id}\0{file.relpath}\0{info.fingerprint}\0{index}".encode()
            ).hexdigest()[:32],
            kind="certificate",
        )
