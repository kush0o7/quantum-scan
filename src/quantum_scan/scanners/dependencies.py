"""Dependency scanner: which RSA/ECC libraries does the project declare or lock?

Offline only: it reads manifests and lockfiles, never a registry. Findings are inventory
(severity info, never scored, ADR 0008). One finding per (folder, ecosystem, package), placed
at the manifest when there is one, else at the lockfile. Direct vs transitive is shown.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

import yaml

from quantum_scan.models import CryptoInfo, Finding, Location, RiskContext
from quantum_scan.rule import Rule, normalize_name
from quantum_scan.scanners.base import SourceFile
from quantum_scan.walker import read_source

MAX_BYTES = 20_000_000
LOCKFILES = frozenset(
    {"poetry.lock", "uv.lock", "pipfile.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"}
)
MANIFESTS = frozenset({"pyproject.toml", "package.json", "pipfile"})
_Parsed = list[tuple[str, tuple[str, ...], str]]
_REQ_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[([^\]]*)\])?")


@dataclass(frozen=True, slots=True)
class Dep:
    ecosystem: str  # pypi | npm
    name: str  # normalised
    version: str
    direct: bool | None  # None: a lockfile with no manifest beside it, so unknown
    file: SourceFile
    is_lock: bool
    extras: tuple[str, ...] = ()


def is_dependency_file(name: str) -> bool:
    low = name.lower()
    return (
        low in LOCKFILES
        or low in MANIFESTS
        or (low.startswith("requirements") and low.endswith(".txt"))
    )


# --- manifests -------------------------------------------------------------------------


def _req_line(line: str) -> tuple[str, tuple[str, ...], str] | None:
    line = line.split(" #", 1)[0].strip()
    if not line or line.startswith(("#", "-", ".", "/", "git+", "http")):
        return None
    m = _REQ_NAME.match(line)
    if m is None:
        return None
    extras = tuple(e.strip().lower() for e in (m.group(2) or "").split(",") if e.strip())
    ver = re.search(r"==\s*([A-Za-z0-9.+!_-]+)", line)
    return m.group(1), extras, ver.group(1) if ver else ""


def _parse_requirements(text: str) -> _Parsed:
    out: _Parsed = []
    for line in text.splitlines():
        parsed = _req_line(line)
        if parsed:
            out.append(parsed)
    return out


def _pep508_list(items: Any) -> list[tuple[str, tuple[str, ...], str]]:
    out: _Parsed = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, str):
            parsed = _req_line(item.split(";", 1)[0])
            if parsed:
                out.append(parsed)
    return out


def _parse_pyproject(text: str) -> _Parsed:
    data = tomllib.loads(text)
    out = _pep508_list(data.get("project", {}).get("dependencies"))
    for group in (data.get("project", {}).get("optional-dependencies") or {}).values():
        out += _pep508_list(group)
    for group in (data.get("dependency-groups") or {}).values():
        out += _pep508_list(group)
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [g.get("dependencies") for g in (poetry.get("group") or {}).values()]
    for table in tables:
        for name, spec in (table or {}).items():
            if name.lower() == "python":
                continue
            extras: tuple[str, ...] = ()
            if isinstance(spec, dict):
                extras = tuple(str(e).lower() for e in spec.get("extras", []))
            out.append((name, extras, ""))
    return out


def _parse_pipfile(text: str) -> _Parsed:
    data = tomllib.loads(text)
    out: _Parsed = []
    for section in ("packages", "dev-packages"):
        for name, spec in (data.get(section) or {}).items():
            extras = (
                tuple(str(e).lower() for e in spec.get("extras", []))
                if isinstance(spec, dict)
                else ()
            )
            out.append((name, extras, ""))
    return out


def _parse_package_json(text: str) -> _Parsed:
    data = json.loads(text)
    out: _Parsed = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name in data.get(section) or {}:
            out.append((name, (), ""))
    return out


# --- lockfiles -------------------------------------------------------------------------


def _toml_packages(text: str) -> _Parsed:
    data = tomllib.loads(text)
    return [
        (p["name"], (), str(p.get("version", "")))
        for p in data.get("package", [])
        if isinstance(p, dict) and "name" in p
    ]


def _uv_direct(text: str) -> set[str]:
    """Names the root project depends on, per its own uv.lock entry."""
    data = tomllib.loads(text)
    out: set[str] = set()
    for p in data.get("package", []):
        source = p.get("source") or {}
        if source.get("virtual") == "." or source.get("editable") == ".":
            for key in ("dependencies",):
                out |= {normalize_name("pypi", d["name"]) for d in p.get(key, []) if "name" in d}
            for group in (p.get("optional-dependencies") or {}).values():
                out |= {normalize_name("pypi", d["name"]) for d in group if "name" in d}
            for group in (p.get("dev-dependencies") or {}).values():
                out |= {normalize_name("pypi", d["name"]) for d in group if "name" in d}
    return out


def _parse_pipfile_lock(text: str) -> _Parsed:
    data = json.loads(text)
    out: _Parsed = []
    for section in ("default", "develop"):
        for name, spec in (data.get(section) or {}).items():
            ver = str(spec.get("version", "")).lstrip("=") if isinstance(spec, dict) else ""
            out.append((name, (), ver))
    return out


def _parse_package_lock(text: str) -> _Parsed:
    data = json.loads(text)
    out: _Parsed = []
    for path, spec in (data.get("packages") or {}).items():
        if not path or not isinstance(spec, dict):
            continue
        name = spec.get("name") or path.rsplit("node_modules/", 1)[-1]
        out.append((name, (), str(spec.get("version", ""))))
    for name, spec in (data.get("dependencies") or {}).items():  # lockfile v1
        if isinstance(spec, dict):
            out.append((name, (), str(spec.get("version", ""))))
    return out


def _pnpm_name(key: str) -> tuple[str, str]:
    key = key.lstrip("/").split("(", 1)[0]
    name, _, ver = key.rpartition("@")
    return (name, ver) if name else (key, "")


def _parse_pnpm(text: str) -> tuple[_Parsed, set[str]]:
    data = yaml.safe_load(text) or {}
    out: _Parsed = []
    for key in list((data.get("packages") or {}).keys()):
        name, ver = _pnpm_name(str(key))
        out.append((name, (), ver))
    direct: set[str] = set()
    importers = data.get("importers") or {".": data}
    for imp in importers.values():
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            direct |= set((imp.get(section) or {}).keys())
    return out, {normalize_name("npm", d) for d in direct}


_YARN_HEADER = re.compile(r"^(\"?[^\s\"][^:]*\"?):\s*$")
_YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?')


def _parse_yarn(text: str) -> _Parsed:
    out: _Parsed = []
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if not line.startswith(" "):
            m = _YARN_HEADER.match(line)
            current = None
            if m:
                first = m.group(1).split(",")[0].strip().strip('"')
                name, _, _ = first.rpartition("@")
                current = name or None
            continue
        v = _YARN_VERSION.match(line)
        if v and current:
            out.append((current, (), v.group(1)))
            current = None
    return out


# --- scanner ---------------------------------------------------------------------------


def _line_of(text: str, name: str) -> int:
    pattern = re.compile(r"(?<![A-Za-z0-9_.@/-])" + re.escape(name) + r"(?![A-Za-z0-9_.-])", re.I)
    for number, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return number
    return 1


def _clean(entries: _Parsed) -> _Parsed:
    """Drop entries whose name is not a string (malformed manifests); coerce versions."""
    return [
        (name, extras, ver if isinstance(ver, str) or ver is None else str(ver))
        for name, extras, ver in entries
        if isinstance(name, str) and name.strip()
    ]


class DependencyScanner:
    name = "dependencies"

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules = [r for r in rules if r.kind == "dependency"]

    def scan(self, files: Sequence[SourceFile]) -> list[Finding]:
        if not self.rules:
            return []
        deps, texts = self._collect(files)
        return self._findings(deps, texts)

    def _collect(self, files: Sequence[SourceFile]) -> tuple[list[Dep], dict[str, str]]:
        by_dir: dict[str, list[SourceFile]] = defaultdict(list)
        for f in files:
            if is_dependency_file(PurePosixPath(f.relpath).name):
                by_dir[str(PurePosixPath(f.relpath).parent)].append(f)
        deps: list[Dep] = []
        texts: dict[str, str] = {}
        for folder_files in by_dir.values():
            deps.extend(self._folder(folder_files, texts))
        return deps, texts

    def _folder(self, folder_files: list[SourceFile], texts: dict[str, str]) -> list[Dep]:
        direct: dict[str, set[str]] = {"pypi": set(), "npm": set()}
        manifest_deps: list[Dep] = []
        lock_entries: list[tuple[SourceFile, str, _Parsed, set[str] | None]] = []
        for f in folder_files:
            name = PurePosixPath(f.relpath).name.lower()
            data = read_source(f, MAX_BYTES)
            if data is None:
                continue
            text = data.decode("utf-8", errors="replace")
            texts[f.relpath] = text
            try:
                parsed = self._parse(name, text)
            except (
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                RecursionError,
                MemoryError,
                yaml.YAMLError,
            ):
                continue  # malformed file: skip, never crash the scan
            if parsed is None:
                continue
            eco, entries, extra_direct, is_lock = parsed
            if is_lock:
                lock_entries.append((f, eco, entries, extra_direct))
            else:
                for pname, extras, ver in _clean(entries):
                    n = normalize_name(eco, pname)
                    direct[eco].add(n)
                    manifest_deps.append(Dep(eco, n, ver, True, f, False, extras))
        out = list(manifest_deps)
        have_manifest = {eco: bool(direct[eco]) for eco in direct}
        for f, eco, entries, extra_direct in lock_entries:
            known = direct[eco] | (extra_direct or set())
            for pname, extras, ver in _clean(entries):
                n = normalize_name(eco, pname)
                if known:
                    is_direct: bool | None = n in known
                else:
                    is_direct = None if not have_manifest[eco] else False
                out.append(Dep(eco, n, ver, is_direct, f, True, extras))
        return out

    @staticmethod
    def _parse(name: str, text: str) -> tuple[str, _Parsed, set[str] | None, bool] | None:
        if name.startswith("requirements"):
            return "pypi", _parse_requirements(text), None, False
        if name == "pyproject.toml":
            return "pypi", _parse_pyproject(text), None, False
        if name == "pipfile":
            return "pypi", _parse_pipfile(text), None, False
        if name == "package.json":
            return "npm", _parse_package_json(text), None, False
        if name == "poetry.lock":
            return "pypi", _toml_packages(text), None, True
        if name == "uv.lock":
            return "pypi", _toml_packages(text), _uv_direct(text), True
        if name == "pipfile.lock":
            return "pypi", _parse_pipfile_lock(text), None, True
        if name == "package-lock.json":
            return "npm", _parse_package_lock(text), None, True
        if name == "pnpm-lock.yaml":
            entries, direct = _parse_pnpm(text)
            return "npm", entries, direct, True
        if name == "yarn.lock":
            return "npm", _parse_yarn(text), None, True
        return None

    def _findings(self, deps: Iterable[Dep], texts: dict[str, str]) -> list[Finding]:
        findings: list[Finding] = []
        groups: dict[tuple[str, str, str, str], list[Dep]] = defaultdict(list)
        for d in deps:
            folder = str(PurePosixPath(d.file.relpath).parent)
            groups[(folder, d.ecosystem, d.name, "")].append(d)
            for extra in d.extras:  # `pyjwt[crypto]` is a distinct, matchable identity
                groups[(folder, d.ecosystem, f"{d.name}[{extra}]", d.name)].append(d)
        for (_folder, eco, ident, _base), items in sorted(groups.items()):
            rule = self._rule_for(eco, ident)
            if rule is None:
                continue
            findings.append(self._finding(rule, ident, items, texts))
        return findings

    def _rule_for(self, ecosystem: str, ident: str) -> Rule | None:
        for rule in self.rules:
            for clause in rule.match:
                pkg = clause.package
                if pkg and pkg.ecosystem == ecosystem and ident in pkg.names:
                    return rule
        return None

    def _finding(self, rule: Rule, ident: str, items: list[Dep], texts: dict[str, str]) -> Finding:
        manifest = [d for d in items if not d.is_lock]
        primary = (manifest or items)[0]
        locks = sorted(
            {d.file.relpath for d in items if d.is_lock and d.file.relpath != primary.file.relpath}
        )
        versions = sorted({d.version for d in items if d.version})
        direct = any(d.direct is True for d in items)
        unknown = all(d.direct is None for d in items)
        role = "direct" if direct else ("unknown" if unknown else "transitive")
        text = texts.get(primary.file.relpath, "")
        line = _line_of(text, ident.split("[", 1)[0])
        parts = [f"{ident} {', '.join(versions[:3])}".strip(), f"{role} dependency"]
        if locks:
            parts.append("also locked in " + ", ".join(locks[:2]))
        loc = Location(primary.file.relpath, line, 0, line, 0)
        return Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            confidence=rule.confidence,
            location=loc,
            snippet=" · ".join(parts),
            message=rule.message,
            why=rule.why,
            fix=rule.fix,
            references=rule.references,
            compliance=rule.compliance,
            crypto=CryptoInfo(rule.crypto.algorithm, rule.crypto.primitive, rule.crypto.usage),
            risk=RiskContext(
                quantum_exposure=rule.quantum_exposure, path_kind=primary.file.path_kind
            ),
            language="any",
            library=ident.split("[", 1)[0],
            fingerprint=_fp(rule.id, primary.file.relpath, ident),
            kind="dependency",
        )


def _fp(rule_id: str, relpath: str, ident: str) -> str:
    import hashlib

    return hashlib.sha256(f"{rule_id}\0{relpath}\0{ident}".encode()).hexdigest()[:32]


def link_to_code(dep_findings: Iterable[Finding], code_findings: Iterable[Finding]) -> None:
    """Add 'used in code: file:line' to a dependency finding whose library the code uses."""
    by_lib: dict[str, list[Finding]] = defaultdict(list)
    for f in code_findings:
        if f.kind == "code":
            by_lib[f.library.lower().replace("_", "-")].append(f)
    alias = {"pycryptodomex": "pycryptodome"}
    for dep in dep_findings:
        lib = dep.library.lower().replace("_", "-")
        used = by_lib.get(lib) or by_lib.get(alias.get(lib, "")) or []
        if used:
            places = [f"{f.location.path}:{f.location.line}" for f in used[:3]]
            more = f" (+{len(used) - 3} more)" if len(used) > 3 else ""
            dep.snippet += " · used in code: " + ", ".join(places) + more
