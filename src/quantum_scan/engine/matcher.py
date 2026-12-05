"""Rule matching: CallSites + a Rule -> matches with captured values.

The authoritative semantics are in the docstring of `quantum_scan.rule`. Decisions made here
where that spec leaves room:

- `equals` / `one_of` compare the *text* of a scalar (`2048` == "2048", `True` == "true"),
  and must match the whole value (`re.fullmatch` semantics, i.e. plain equality).
- `regex` uses `re.search`, so rule authors anchor with ^...$ when they want a full match.
- `call` on an argument matches a CallRef whose canonical name equals the pattern, or, only
  when the pattern has two or more segments, ends with `.<pattern>`. Non-CallRef values
  never satisfy it.
- A `path` that cannot be walked (key absent, or the value is not a dict) counts as a
  missing argument; a path through an Unknown value is Unknown (never matches).
- Raw `query` clauses are run by `query_sites()`; every `@match` capture becomes a pseudo
  CallSite named after the rule id. `match_rule` treats a site named like the rule as a
  hit for the rule's query clauses.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Sequence
from functools import cache

import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser, Query, QueryCursor

from quantum_scan.engine.callsite import CallRef, CallSite, Unknown
from quantum_scan.models import Location
from quantum_scan.rule import ArgConstraint, Capture, MatchClause, Rule

_MISSING = object()

# ----------------------------------------------------------------------- compiled caches


@cache
def _glob(pattern: str) -> re.Pattern[str]:
    return re.compile(".*".join(re.escape(part) for part in pattern.split("*")), re.DOTALL)


@cache
def _regex(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _call_matches(pattern: str, name: str) -> bool:
    if "*" not in pattern:
        return pattern == name
    return _glob(pattern).fullmatch(name) is not None


# ----------------------------------------------------------------------- argument lookup


def _lookup(site: CallSite, name: str | None, position: int | None) -> object:
    if name is not None and name in site.kwargs:
        return site.kwargs[name]
    if position is not None and 0 <= position < len(site.args):
        return site.args[position]
    return _MISSING


def _walk_path(value: object, path: tuple[str, ...]) -> object:
    for key in path:
        if isinstance(value, Unknown):
            return value
        if not isinstance(value, dict) or key not in value:
            return _MISSING
        value = value[key]
    return value


def _fetch(site: CallSite, name: str | None, position: int | None, path: tuple[str, ...]) -> object:
    return _walk_path(_lookup(site, name, position), path)


def _scalar_text(value: object) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, str)):
        return str(value)
    return None


def _last_segment(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _value_text(value: object) -> str | None:
    if isinstance(value, CallRef):
        return _last_segment(value.name)
    return _scalar_text(value)


def _satisfies(constraint: ArgConstraint, value: object) -> bool:
    if isinstance(value, list):
        return any(_satisfies(constraint, item) for item in value)
    if isinstance(value, (Unknown, dict)) or value is None:
        return False
    if constraint.call is not None:
        if not isinstance(value, CallRef):
            return False
        if value.name == constraint.call:
            return True
        # suffix matching only for dotted patterns (`ec.SECP256R1`); a bare `OAEP` is exact
        return "." in constraint.call and value.name.endswith("." + constraint.call)
    text = _value_text(value)
    if text is None:
        return False
    if constraint.equals is not None:
        return text == _scalar_text(constraint.equals)
    if constraint.one_of:
        return any(text == _scalar_text(option) for option in constraint.one_of)
    if constraint.regex is not None:
        return _regex(constraint.regex).search(text) is not None
    return True  # presence only


def _has_value_constraint(c: ArgConstraint) -> bool:
    return bool(c.equals is not None or c.one_of or c.regex is not None or c.call is not None)


def _arg_ok(site: CallSite, constraint: ArgConstraint) -> bool:
    value = _fetch(site, constraint.name, constraint.position, constraint.path)
    if value is _MISSING:
        return constraint.if_missing == "match"
    if not _has_value_constraint(constraint):
        return True
    return _satisfies(constraint, value)


# ----------------------------------------------------------------------- captures


def _as_key_size(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _as_curve(value: object) -> str | None:
    if isinstance(value, CallRef):
        return _last_segment(value.name)
    if isinstance(value, str) and value:
        return value
    return None


def _capture(site: CallSite, key: str, cap: Capture) -> object | None:
    value = _fetch(site, cap.name, cap.position, cap.path)
    if value is _MISSING:
        return None
    candidates: list[object] = list(value) if isinstance(value, list) else [value]
    convert = _as_key_size if key == "key_size" else _as_curve if key == "curve" else None
    if convert is None:
        return None
    for item in candidates:
        got = convert(item)
        if got is not None:
            return got
    return None


def _captures(site: CallSite, clause: MatchClause) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, cap in clause.capture.items():
        got = _capture(site, key, cap)
        if got is not None:
            out[key] = got
    return out


# ----------------------------------------------------------------------- public matching


def _clause_matches(rule: Rule, clause: MatchClause, site: CallSite) -> bool:
    if clause.query is not None:
        return site.name == rule.id
    if clause.call is None or not _call_matches(clause.call, site.name):
        return False
    return all(_arg_ok(site, c) for c in clause.args)


def match_rule(rule: Rule, sites: Sequence[CallSite]) -> list[tuple[CallSite, dict[str, object]]]:
    """Sites matching ANY clause of `rule`, each with captured values (key_size, curve)."""
    results: list[tuple[CallSite, dict[str, object]]] = []
    for site in sites:
        captured: dict[str, object] = {}
        hit = False
        for clause in rule.match:
            if _clause_matches(rule, clause, site):
                hit = True
                for key, value in _captures(site, clause).items():
                    captured.setdefault(key, value)
        if hit:
            results.append((site, captured))
    return results


# ----------------------------------------------------------------------- raw queries

_LANGUAGES: dict[str, Language] = {}
_PARSERS: dict[str, Parser] = {}


def _language(key: str) -> Language:
    lang = _LANGUAGES.get(key)
    if lang is None:
        if key == "python":
            lang = Language(tree_sitter_python.language())
        elif key == "js":
            lang = Language(tree_sitter_javascript.language())
        elif key == "ts":
            lang = Language(tree_sitter_typescript.language_typescript())
        else:
            lang = Language(tree_sitter_typescript.language_tsx())
        _LANGUAGES[key] = lang
    return lang


def _parser(key: str) -> Parser:
    parser = _PARSERS.get(key)
    if parser is None:
        parser = Parser(_language(key))
        _PARSERS[key] = parser
    return parser


MAX_QUERY_BYTES = 2048
MATCH_LIMIT = 10_000
QUERY_TIMEOUT_SECONDS = 0.5
_FAILED = object()  # sentinel: this (dialect, query) does not compile
_QUERIES: dict[tuple[str, str], Query | object] = {}

_LANGUAGE_DIALECTS: dict[str, tuple[str, ...]] = {
    "python": ("python",),
    "javascript": ("js",),
    "typescript": ("ts", "tsx"),
    "any": ("python", "js", "ts", "tsx"),
}


def rule_dialects(rule: Rule) -> tuple[str, ...]:
    """Tree-sitter dialect keys a rule's query clauses can run against."""
    keys: dict[str, None] = {}
    for lang in rule.languages:
        for key in _LANGUAGE_DIALECTS.get(lang, ()):
            keys[key] = None
    return tuple(keys)


def _query(key: str, source: str) -> Query | None:
    cached = _QUERIES.get((key, source))
    if cached is None:
        try:
            cached = Query(_language(key), source)
        except Exception:
            cached = _FAILED
        _QUERIES[(key, source)] = cached
    return cached if isinstance(cached, Query) else None


_REGEX_PREDICATE = re.compile(r"#(?:any-)?(?:not-)?match\?")


def query_problem(query: str, dialects: Sequence[str]) -> str | None:
    """Why a raw query is unusable (None if fine): size, regex predicates, no `@match`
    capture, or it compiles for none of `dialects`."""
    if len(query.encode()) > MAX_QUERY_BYTES:
        return (
            f"query is longer than {MAX_QUERY_BYTES} bytes; "
            "shorten it or split it into several clauses"
        )
    if _REGEX_PREDICATE.search(query):
        return "regex predicates are not allowed in rule queries; use args.regex"
    if not re.search(r"@match\b", query):
        return "query has no `@match` capture; mark the node to report with `@match`"
    if dialects and not any(_query(key, query) for key in dialects):
        return (
            f"query does not compile for {', '.join(dialects)}; "
            "check the tree-sitter query syntax and node names"
        )
    return None


def dialects_for_languages(languages: Sequence[str]) -> tuple[str, ...]:
    keys: dict[str, None] = {}
    for lang in languages:
        for key in _LANGUAGE_DIALECTS.get(lang, ()):
            keys[key] = None
    return tuple(keys)


def check_queries(rule: Rule) -> str | None:
    """Compile (and cache) a rule's raw queries now. Returns why the rule must be skipped.

    A query that compiles for only some of the rule's dialects just never hits elsewhere.
    """
    dialects = rule_dialects(rule)
    for clause in rule.match:
        if clause.query is not None:
            problem = query_problem(clause.query, dialects)
            if problem is not None:
                return problem
    return None


def _deadline_check(deadline: float) -> Callable[[object], bool]:
    def expired(_state: object) -> bool:
        return time.monotonic() > deadline

    return expired


def has_query_clause(rule: Rule) -> bool:
    return any(c.query is not None for c in rule.match)


def _char_column(source: bytes, node_row_start: int, row: int, byte_col: int) -> int:
    line = source[node_row_start : node_row_start + byte_col]
    return len(line.decode("utf-8", errors="replace"))


def _line_starts(source: bytes) -> list[int]:
    starts = [0]
    for i, b in enumerate(source):
        if b == 10:
            starts.append(i + 1)
    return starts


def _pseudo_site(
    rule: Rule, node: Node, source: bytes, starts: list[int], relpath: str
) -> CallSite:
    (r1, c1), (r2, c2) = node.start_point, node.end_point
    loc = Location(
        path=relpath,
        line=r1 + 1,
        column=_char_column(source, starts[r1], r1, c1) + 1,
        end_line=r2 + 1,
        end_column=_char_column(source, starts[r2], r2, c2) + 1,
    )
    text = source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
    return CallSite(name=rule.id, args=(), location=loc, text=text)


def query_sites(
    rules: Sequence[Rule], source: bytes, relpath: str, dialect_key: str
) -> dict[str, list[CallSite]]:
    """Run each rule's raw `query` clauses on one file; parse once, only if needed.

    `dialect_key` is "python", "js", "ts" or "tsx". Returns rule id -> pseudo CallSites.
    A query that fails to compile or run yields no hits for that clause.
    """
    wanted = [r for r in rules if has_query_clause(r)]
    if not wanted:
        return {}
    try:
        root = _parser(dialect_key).parse(source).root_node
    except Exception:
        return {}
    starts = _line_starts(source)
    out: dict[str, list[CallSite]] = {}
    for rule in wanted:
        for clause in rule.match:
            if clause.query is None:
                continue
            query = _query(dialect_key, clause.query)
            if (
                query is None
                or len(clause.query.encode()) > MAX_QUERY_BYTES
                or _REGEX_PREDICATE.search(clause.query)
            ):
                continue
            deadline = time.monotonic() + QUERY_TIMEOUT_SECONDS
            try:
                cursor = QueryCursor(query, match_limit=MATCH_LIMIT)
                captures = cursor.captures(root, progress_callback=_deadline_check(deadline))
            except Exception:  # noqa: S112 - a failing query yields no hits, never a crash
                continue
            for node in captures.get("match", []):
                out.setdefault(rule.id, []).append(
                    _pseudo_site(rule, node, source, starts, relpath)
                )
    return out
