"""Load and strictly validate YAML rule files (ADR 0003).

Only `yaml.safe_load` is used. Every field is checked against the schema documented in
`rule.py`; all problems in a file are collected and reported together.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from importlib import resources
from pathlib import Path
from typing import Any, Literal, get_args

import yaml

from quantum_scan.engine.matcher import dialects_for_languages, query_problem
from quantum_scan.models import (
    Algorithm,
    Confidence,
    CryptoInfo,
    Primitive,
    QuantumExposure,
    Severity,
    Usage,
)
from quantum_scan.rule import (
    ArgConstraint,
    Capture,
    ConfigMatch,
    Language,
    MatchClause,
    PackageMatch,
    Rule,
    normalize_name,
)
from quantum_scan.walker import read_bounded

_ID_RE = re.compile(r"[a-z0-9]+(\.[a-z0-9-]+)+")
MAX_RULE_BYTES = 256 * 1024
_URL_RE = re.compile(r"https?://\S+")
_RULE_KEYS = {
    "id",
    "title",
    "languages",
    "library",
    "severity",
    "confidence",
    "crypto",
    "quantum_exposure",
    "match",
    "exclude_if_file_matches",
    "message",
    "why",
    "fix",
    "references",
    "compliance",
}
_REQUIRED_KEYS = _RULE_KEYS - {"exclude_if_file_matches"}
_CRYPTO_KEYS = {"algorithm", "primitive", "usage"}
_CLAUSE_KEYS = {"call", "args", "capture", "query", "prefilter", "package", "config"}
_ARG_KEYS = {"name", "position", "path", "equals", "one_of", "regex", "call", "if_missing"}
_VALUE_KEYS = ("equals", "one_of", "regex", "call")
_CAPTURE_KEYS = {"name", "position", "path"}
_CAPTURE_NAMES = ("key_size", "curve")
_LANGUAGES: tuple[str, ...] = get_args(Language)
_EXPOSURES: tuple[str, ...] = get_args(QuantumExposure)
_IF_MISSING = ("match", "no-match")


class RuleError(Exception):
    """A rule file is invalid. The message says which file, rule, field and how to fix it."""


def _short(value: Any) -> str:
    """Safe-to-print summary: never calls repr on a container (alias bombs)."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        text = repr(value) if not isinstance(value, str) else repr(value[:200])
        return text if len(text) <= 40 else text[:37] + "..."
    size = len(value) if hasattr(value, "__len__") else 0
    return f"a {type(value).__name__} with {size} items"


class _NoAliasLoader(yaml.SafeLoader):
    """SafeLoader without anchors/aliases and with duplicate-key detection."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            event = self.peek_event()  # type: ignore[no-untyped-call]
            raise yaml.constructor.ConstructorError(
                None, None, "rule files can't use YAML anchors/aliases (&, *)", event.start_mark
            )
        event = self.peek_event()  # type: ignore[no-untyped-call]
        if getattr(event, "anchor", None) is not None:
            raise yaml.constructor.ConstructorError(
                None, None, "rule files can't use YAML anchors/aliases (&, *)", event.start_mark
            )
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                key = key_node.value
                if key in seen:
                    raise yaml.constructor.ConstructorError(
                        None,
                        None,
                        f"duplicate key '{key[:40]}' (remove one of them)",
                        key_node.start_mark,
                    )
                seen.add(key)
        return super().construct_mapping(node, deep)


def _one_of(values: Sequence[str]) -> str:
    return ", ".join(values)


class _Checker:
    """Collects errors for one file."""

    def __init__(self, display: str) -> None:
        self.display = display
        self.rule_id: str | None = None
        self.errors: list[str] = []

    def err(self, field: str, problem: str, fix: str) -> None:
        who = f"rule '{self.rule_id}'" if self.rule_id else "rule"
        self.errors.append(f"{self.display}: {who}: field '{field}' {problem}; {fix}")

    def unknown_keys(self, where: str, data: Mapping[Any, Any], allowed: set[str]) -> None:
        for key in data:
            if key not in allowed:
                prefix = f"{where}." if where else ""
                self.err(
                    f"{prefix}{key}",
                    "is not a known key",
                    f"remove it or fix the spelling; allowed keys: {_one_of(sorted(allowed))}",
                )

    def text(self, where: str, value: Any) -> str | None:
        if not isinstance(value, str) or not value.strip():
            self.err(where, f"is {_short(value)}", "use a non-empty string")
            return None
        return value

    def choice(self, where: str, value: Any, options: Sequence[str]) -> str | None:
        if not isinstance(value, str) or value not in options:
            self.err(where, f"is {_short(value)}", f"use one of: {_one_of(options)}")
            return None
        return value

    def str_list(self, where: str, value: Any, *, url: bool = False) -> tuple[str, ...] | None:
        if not isinstance(value, list):
            self.err(where, f"is {_short(value)}", "use a list of strings, e.g. [a, b]")
            return None
        out: list[str] = []
        ok = True
        for i, item in enumerate(value):
            if not isinstance(item, str) or not item.strip():
                self.err(f"{where}[{i}]", f"is {_short(item)}", "use a non-empty string")
                ok = False
            elif url and not _URL_RE.fullmatch(item):
                self.err(f"{where}[{i}]", f"is {_short(item)}", "use an http:// or https:// URL")
                ok = False
            else:
                out.append(item)
        return tuple(out) if ok else None

    def regex(self, where: str, value: Any) -> str | None:
        pattern = self.text(where, value)
        if pattern is None:
            return None
        try:
            re.compile(pattern)
        except re.error as exc:
            self.err(where, f"is not a valid regex ({exc})", "fix the regular expression")
            return None
        except (RecursionError, MemoryError, ValueError, OverflowError) as exc:
            self.err(where, f"cannot be compiled ({type(exc).__name__})", "simplify the regex")
            return None
        return pattern

    def mapping(self, where: str, value: Any) -> Mapping[str, Any] | None:
        if not isinstance(value, dict):
            self.err(where, f"is {_short(value)}", "use a mapping (key: value)")
            return None
        return value

    def position(self, where: str, value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            self.err(where, f"is {_short(value)}", "use a whole number >= 0 (0-based)")
            return None
        return value

    def path(self, where: str, value: Any) -> tuple[str, ...]:
        got = self.str_list(where, value)
        return got if got is not None else ()


def _check_crypto(c: _Checker, raw: Any) -> CryptoInfo:
    data = c.mapping("crypto", raw)
    if data is None:
        return CryptoInfo()
    c.unknown_keys("crypto", data, _CRYPTO_KEYS)
    fields: dict[str, Any] = {}
    options: dict[str, tuple[str, ...]] = {
        "algorithm": get_args(Algorithm),
        "primitive": get_args(Primitive),
        "usage": get_args(Usage),
    }
    for key, allowed in options.items():
        if key in data:
            got = c.choice(f"crypto.{key}", data[key], allowed)
            if got is not None:
                fields[key] = got
    return CryptoInfo(**fields)


def _check_arg(c: _Checker, where: str, raw: Any) -> ArgConstraint | None:
    data = c.mapping(where, raw)
    if data is None:
        return None
    before = len(c.errors)
    c.unknown_keys(where, data, _ARG_KEYS)
    if data.get("name") is None and data.get("position") is None:
        c.err(where, "has neither 'name' nor 'position'", "add `name: <kwarg>` or `position: <n>`")
    given = [k for k in _VALUE_KEYS if k in data]
    if len(given) > 1:
        c.err(
            where, f"has several of {_one_of(given)}", "keep only one of equals/one_of/regex/call"
        )
    kw: dict[str, Any] = {}
    if "name" in data:
        kw["name"] = c.text(f"{where}.name", data["name"])
    if "position" in data:
        kw["position"] = c.position(f"{where}.position", data["position"])
    if "path" in data:
        kw["path"] = c.path(f"{where}.path", data["path"])
    if "equals" in data:
        value = data["equals"]
        if isinstance(value, (str, int, bool)):
            kw["equals"] = value
        else:
            c.err(f"{where}.equals", f"is {_short(value)}", "use a string, number or true/false")
    if "one_of" in data:
        value = data["one_of"]
        if (
            isinstance(value, list)
            and value
            and all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in value)
        ):
            kw["one_of"] = tuple(value)
        else:
            c.err(
                f"{where}.one_of",
                f"is {_short(value)}",
                "use a non-empty list of strings or numbers",
            )
    if "regex" in data:
        kw["regex"] = c.regex(f"{where}.regex", data["regex"])
    if "call" in data:
        kw["call"] = c.text(f"{where}.call", data["call"])
    if "if_missing" in data:
        kw["if_missing"] = c.choice(f"{where}.if_missing", data["if_missing"], _IF_MISSING)
    if len(c.errors) > before:
        return None
    return ArgConstraint(**kw)


def _check_capture(c: _Checker, where: str, raw: Any) -> Capture | None:
    data = c.mapping(where, raw)
    if data is None:
        return None
    before = len(c.errors)
    c.unknown_keys(where, data, _CAPTURE_KEYS)
    if data.get("name") is None and data.get("position") is None:
        c.err(where, "has neither 'name' nor 'position'", "add `name: <kwarg>` or `position: <n>`")
    kw: dict[str, Any] = {}
    if "name" in data:
        kw["name"] = c.text(f"{where}.name", data["name"])
    if "position" in data:
        kw["position"] = c.position(f"{where}.position", data["position"])
    if "path" in data:
        kw["path"] = c.path(f"{where}.path", data["path"])
    return None if len(c.errors) > before else Capture(**kw)


def _check_package_clause(c: _Checker, where: str, data: Mapping[Any, Any]) -> MatchClause | None:
    before = len(c.errors)
    extra = sorted(set(data) - {"package"})
    if extra:
        c.err(where, f"mixes 'package' with {extra}", "a package clause stands alone")
    spec = c.mapping(f"{where}.package", data["package"])
    if spec is None:
        return None
    c.unknown_keys(f"{where}.package", spec, {"ecosystem", "names"})
    chosen = c.choice(f"{where}.package.ecosystem", spec.get("ecosystem"), ["pypi", "npm"])
    ecosystem: Literal["pypi", "npm"] | None = (
        "pypi" if chosen == "pypi" else "npm" if chosen == "npm" else None
    )
    names = c.str_list(f"{where}.package.names", spec.get("names")) if "names" in spec else None
    if not names:
        c.err(f"{where}.package.names", "is missing or empty", "list the package names to flag")
    if len(c.errors) > before or ecosystem is None or not names:
        return None
    return MatchClause(
        package=PackageMatch(
            ecosystem=ecosystem,
            names=tuple(normalize_name(ecosystem, n) for n in names),
        )
    )


def _check_config_clause(c: _Checker, where: str, data: Mapping[Any, Any]) -> MatchClause | None:
    before = len(c.errors)
    extra = sorted(set(data) - {"config"})
    if extra:
        c.err(where, f"mixes 'config' with {extra}", "a config clause stands alone")
    spec = c.mapping(f"{where}.config", data["config"])
    if spec is None:
        return None
    c.unknown_keys(f"{where}.config", spec, {"files", "pattern", "when_file"})
    files = c.str_list(f"{where}.config.files", spec.get("files")) if "files" in spec else None
    if not files:
        c.err(f"{where}.config.files", "is missing or empty", "list file globs, e.g. [sshd_config]")
    pattern = c.text(f"{where}.config.pattern", spec["pattern"]) if "pattern" in spec else None
    if pattern is None:
        c.err(f"{where}.config.pattern", "is missing", "add a regex that matches one line")
    else:
        c.regex(f"{where}.config.pattern", pattern)
    when_file = None
    if "when_file" in spec:
        when_file = c.text(f"{where}.config.when_file", spec["when_file"])
        if when_file is not None:
            c.regex(f"{where}.config.when_file", when_file)
    if len(c.errors) > before or not files or pattern is None:
        return None
    return MatchClause(config=ConfigMatch(tuple(files), pattern, when_file))


def _check_clause(c: _Checker, where: str, raw: Any) -> MatchClause | None:
    data = c.mapping(where, raw)
    if data is None:
        return None
    before = len(c.errors)
    c.unknown_keys(where, data, _CLAUSE_KEYS)
    has_call, has_query, has_package = "call" in data, "query" in data, "package" in data
    if has_package:
        return _check_package_clause(c, where, data)
    if "config" in data:
        return _check_config_clause(c, where, data)
    if has_call == has_query:
        c.err(where, "must have exactly one of 'call', 'query' or 'package'", "keep only one")
    call = c.text(f"{where}.call", data["call"]) if has_call else None
    if call is not None and "*" in call.split(".", 1)[0]:
        c.err(
            f"{where}.call",
            f"has a wildcard in its first segment ({call!r})",
            "start with a literal package name, e.g. `cryptography.x509.Builder()*.sign`",
        )
    query = c.text(f"{where}.query", data["query"]) if has_query else None
    prefilter: tuple[str, ...] = ()
    if "prefilter" in data:
        prefilter = c.str_list(f"{where}.prefilter", data["prefilter"]) or ()
    if has_query and not prefilter:
        c.err(
            f"{where}.prefilter",
            "is missing or empty but 'query' needs it",
            "add literal strings that must appear in a file, e.g. prefilter: [generate_key]",
        )
    args: list[ArgConstraint] = []
    if "args" in data:
        raw_args = data["args"]
        if not isinstance(raw_args, list):
            c.err(f"{where}.args", f"is {_short(raw_args)}", "use a list of argument constraints")
        else:
            for i, item in enumerate(raw_args):
                arg = _check_arg(c, f"{where}.args[{i}]", item)
                if arg is not None:
                    args.append(arg)
    captures: dict[str, Capture] = {}
    if "capture" in data:
        raw_cap = c.mapping(f"{where}.capture", data["capture"])
        for key, value in (raw_cap or {}).items():
            if key not in _CAPTURE_NAMES:
                c.err(
                    f"{where}.capture.{key}",
                    "is not a capturable value",
                    f"use one of: {_one_of(_CAPTURE_NAMES)}",
                )
                continue
            cap = _check_capture(c, f"{where}.capture.{key}", value)
            if cap is not None:
                captures[key] = cap
    if len(c.errors) > before:
        return None
    return MatchClause(
        call=call, args=tuple(args), capture=captures, query=query, prefilter=prefilter
    )


def _check_match(c: _Checker, raw: Any) -> tuple[MatchClause, ...]:
    data = c.mapping("match", raw)
    if data is None:
        return ()
    c.unknown_keys("match", data, {"any"})
    if "any" not in data:
        c.err("match", "has no 'any' list", "write `match: {any: [{call: pkg.func}]}`")
        return ()
    clauses = data["any"]
    if not isinstance(clauses, list) or not clauses:
        c.err("match.any", f"is {_short(clauses)}", "use a non-empty list of call/query clauses")
        return ()
    out = [_check_clause(c, f"match.any[{i}]", item) for i, item in enumerate(clauses)]
    return tuple(x for x in out if x is not None)


def _check_regex_list(c: _Checker, raw: Any) -> tuple[str, ...]:
    got = c.str_list("exclude_if_file_matches", raw)
    if got is None:
        return ()
    for i, pattern in enumerate(got):
        c.regex(f"exclude_if_file_matches[{i}]", pattern)
    return got


def _validate_rule(c: _Checker, data: Mapping[Any, Any], source_file: str) -> Rule | None:
    raw_id = data.get("id")
    if isinstance(raw_id, str):
        c.rule_id = raw_id if len(raw_id) <= 60 else raw_id[:57] + "..."
    before = len(c.errors)
    c.unknown_keys("", data, _RULE_KEYS)
    for key in sorted(_REQUIRED_KEYS - set(data)):
        c.err(key, "is missing", f"add `{key}:` to the rule")
    if "id" in data and (not isinstance(raw_id, str) or not _ID_RE.fullmatch(raw_id)):
        c.err(
            "id",
            f"is {_short(raw_id)}",
            "use lowercase dot-separated words, e.g. py.lib.rsa-keygen",
        )
    present = set(data)
    title = c.text("title", data["title"]) if "title" in present else None
    library = c.text("library", data["library"]) if "library" in present else None
    texts = {k: c.text(k, data[k]) if k in present else None for k in ("message", "why", "fix")}
    langs = c.str_list("languages", data["languages"]) if "languages" in present else None
    if langs is not None:
        if not langs:
            c.err("languages", "is empty", f"use one or more of: {_one_of(_LANGUAGES)}")
        for lang in langs:
            c.choice("languages", lang, _LANGUAGES)
    severity = c.choice("severity", data.get("severity"), [s.value for s in Severity])
    confidence = c.choice("confidence", data.get("confidence"), [x.value for x in Confidence])
    exposure = c.choice("quantum_exposure", data.get("quantum_exposure"), _EXPOSURES)
    crypto = _check_crypto(c, data["crypto"]) if "crypto" in present else CryptoInfo()
    clauses = _check_match(c, data["match"]) if "match" in present else ()
    refs = c.str_list("references", data["references"], url=True) if "references" in present else ()
    compliance = c.str_list("compliance", data["compliance"]) if "compliance" in present else ()
    exclude = (
        _check_regex_list(c, data["exclude_if_file_matches"])
        if ("exclude_if_file_matches" in present)
        else ()
    )
    if langs is not None and not c.errors[before:]:
        for i, clause in enumerate(clauses):
            problem = (
                query_problem(clause.query, dialects_for_languages(langs))
                if clause.query is not None
                else None
            )
            if problem is not None:
                c.err(f"match.any[{i}].query", problem, "fix the query (see docs/adr/0003)")
    if len(c.errors) > before or severity is None or confidence is None or exposure is None:
        return None
    assert title and library and langs is not None and refs is not None
    assert compliance is not None
    return Rule(
        id=str(raw_id),
        title=title,
        languages=tuple(langs),  # type: ignore[arg-type]
        library=library,
        severity=Severity(severity),
        confidence=Confidence(confidence),
        crypto=crypto,
        quantum_exposure=exposure,  # type: ignore[arg-type]
        match=clauses,
        message=texts["message"] or "",
        why=texts["why"] or "",
        fix=texts["fix"] or "",
        references=refs,
        compliance=compliance,
        exclude_if_file_matches=exclude,
        source_file=source_file,
    )


def _yaml_problem(exc: yaml.YAMLError) -> str:
    mark = getattr(exc, "problem_mark", None)
    where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
    problem = str(getattr(exc, "problem", "") or "")
    context = str(getattr(exc, "context", "") or "")
    if "anchors/aliases" in problem or "duplicate key" in problem:
        return f"{problem}{where}"
    if "\\t" in problem or "\t" in problem or "\\t" in context:
        return f"invalid YAML{where}: indent with spaces, not tabs"
    return f"invalid or unsafe YAML{where}: check the YAML syntax at that line (no tags allowed)"


def load_rule_file(path: Path, display: str | None = None) -> Rule:
    """Load one rule file; raise `RuleError` listing every problem found."""
    shown = display or path.name
    try:
        text = read_bounded(path, MAX_RULE_BYTES).decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise RuleError(
            f"{shown}: cannot read the file ({exc}); use a plain UTF-8 file under "
            f"{MAX_RULE_BYTES // 1024} KiB, not a symlink"
        ) from exc
    try:
        data = yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        raise RuleError(f"{shown}: {_yaml_problem(exc)}") from exc
    except (RecursionError, MemoryError, ValueError) as exc:
        raise RuleError(
            f"{shown}: the YAML is too deeply nested or too large to load ({type(exc).__name__}); "
            "simplify the file"
        ) from exc
    checker = _Checker(shown)
    if not isinstance(data, dict):
        raise RuleError(
            f"{shown}: the file must hold one rule as a mapping; got {type(data).__name__}"
        )
    rule = _validate_rule(checker, data, shown)
    if checker.errors or rule is None:
        raise RuleError("\n".join(checker.errors))
    return rule


def _default_dir() -> Path:
    return Path(str(resources.files("quantum_scan").joinpath("rules")))


def _rule_files(directory: Path) -> tuple[list[Path], list[str]]:
    """Rule files under `directory` (not following symlinks) plus problems found."""
    if not directory.is_dir():
        raise RuleError(
            f"{directory}: rules directory not found; pass an existing folder of *.yaml files"
        )
    found: list[Path] = []
    problems: list[str] = []

    def on_error(exc: OSError) -> None:
        problems.append(
            f"{exc.filename}: cannot read this rules folder ({exc.strerror}); "
            "fix its permissions or remove it"
        )

    for current, dirnames, filenames in os.walk(directory, followlinks=False, onerror=on_error):
        for name in list(dirnames):
            if (Path(current) / name).is_symlink():
                dirnames.remove(name)
                problems.append(
                    f"{Path(current, name)}: symlinked rules folder; copy the rules in instead"
                )
        for name in filenames:
            full = Path(current) / name
            if full.suffix not in {".yaml", ".yml"}:
                continue
            if full.is_symlink():
                shown = f"{directory.name}/{full.relative_to(directory).as_posix()}"
                problems.append(f"{shown}: symlinked rule files are not loaded; copy the file in")
            else:
                found.append(full)
    return sorted(found), problems


def load_rules(dirs: Sequence[Path] | None = None) -> list[Rule]:
    """Load every rule under `dirs` (default: packaged rules), sorted by id."""
    roots = list(dirs) if dirs is not None else [_default_dir()]
    rules: list[Rule] = []
    errors: list[str] = []
    seen: dict[str, str] = {}
    for root in roots:
        files, problems = _rule_files(root)
        errors.extend(problems)
        shown_root = root.resolve().name
        for path in files:
            display = f"{shown_root}/{path.relative_to(root).as_posix()}"
            try:
                rule = load_rule_file(path, display)
            except RuleError as exc:
                errors.append(str(exc))
                continue
            if rule.id in seen:
                errors.append(
                    f"{display}: rule '{rule.id}': field 'id' duplicates {seen[rule.id]}; "
                    "give each rule a unique id"
                )
                continue
            seen[rule.id] = display
            rules.append(rule)
    if errors:
        raise RuleError("\n".join(errors))
    return sorted(rules, key=lambda r: r.id)


__all__ = ["RuleError", "load_rule_file", "load_rules"]
