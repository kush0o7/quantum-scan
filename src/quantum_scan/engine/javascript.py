"""JavaScript / TypeScript resolver: tree-sitter parse -> canonical-name `CallSite`s.

Pipeline (all traversals are iterative with explicit stacks; nothing here recurses on the
syntax tree, so 10,000-level nesting is safe):

1. Walk the tree once, building a scope tree (functions are scopes), applying ESM imports,
   function parameters and other shadowing declarations, and collecting declarators,
   assignments and call/`new` nodes in document order.
2. Resolve declarators/assignments into the binding tables (flow-insensitive: a name bound
   to two different things becomes unresolved).
3. Resolve each call's callee to a canonical name and convert its arguments.

Canonical names follow `callsite.py`: module specifier without `node:` + member chain,
`()` marking "result of a call" (`crypto.createSign().sign`).

Known limitations (false negatives only, by design):
- Block scoping is treated as function scoping (`let`/`const` in a bare block leak).
- Callback parameters (`import('m').then((m) => ...)`) are unbound.
- A binding named `crypto` anywhere in the file disables the global-WebCrypto rule file-wide.
- Global WebCrypto resolves as `crypto.subtle.*`; the module form also appears as
  `crypto.webcrypto.subtle.*`, so rules must list both.
- A const object/array stays "constant" when passed to an arbitrary function (which could
  mutate it); direct assignment, `delete`, `Object.assign(X, ...)`, mutating array methods
  and mutated aliases (`const P = X; P.a = 1`) do disqualify it.
- An alias of a `createRequire` alias (`const r2 = req`) is not resolved as a require.
- Relative/absolute specifiers (`./x`, `/x`) are local code and never resolve.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from quantum_scan.engine.callsite import ArgValue, CallRef, CallSite, Unknown
from quantum_scan.models import Location

Dialect = Literal["js", "ts", "tsx"]

_SUFFIX_DIALECTS: dict[str, Dialect] = {
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "ts",
    ".mts": "ts",
    ".cts": "ts",
    ".tsx": "tsx",
}

_MAX_CHAIN = 200  # member/call chain links followed when resolving a name
_MAX_ARG_DEPTH = 8  # nesting depth of array/object literal arguments converted
_MAX_UNKNOWN_TEXT = 200
_MAX_CALL_TEXT = 1000  # CallSite.text is truncated so nested calls can't go quadratic
_BOM = b"\xef\xbb\xbf"

_FUNCTION_TYPES = frozenset(
    {
        "function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "generator_function_declaration",
        "arrow_function",
        "method_definition",
    }
)
_TRANSPARENT_TYPES = frozenset(
    {
        "parenthesized_expression",
        "as_expression",
        "non_null_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_MAX_NAME = 1000  # canonical names longer than this are treated as unresolved
_INTEROP_HELPERS = frozenset(
    {
        "__importDefault",
        "__importStar",
        "__toESM",
        "__toCommonJS",
        "_interopRequireDefault",
        "_interopRequireWildcard",
    }
)
_MAX_ARG_NODES = 1000  # budget of literal nodes per argument, after const substitution
_MUTATING_METHODS = frozenset(
    {"push", "pop", "shift", "unshift", "splice", "sort", "reverse", "fill", "copyWithin"}
)
_CREATE_REQUIRE = "module.createRequire()"
_NO_DESCEND = frozenset({"string", "comment", "regex", "hash_bang_line"})


def dialect_for(relpath: str) -> Dialect | None:
    """Pick the grammar for a file name, or None if it isn't JS/TS."""
    return _SUFFIX_DIALECTS.get(PurePosixPath(relpath.replace("\\", "/")).suffix.lower())


# --------------------------------------------------------------------------- scopes


@dataclass(frozen=True, slots=True)
class _Const:
    """A `const NAME = <literal | array/object of literals | other const>`."""

    value: ArgValue
    size: int = 1  # number of literal nodes in `value` (for the argument budget)


class _Empty:
    """Declared without initialiser (`let x;`); the first assignment replaces it."""


_EMPTY = _Empty()
_Binding = str | _Const | _Empty | None  # str = canonical name, None = unresolved


class _Scope:
    __slots__ = ("parent", "vars")

    def __init__(self, parent: _Scope | None) -> None:
        self.parent = parent
        self.vars: dict[str, _Binding] = {}

    def declare(self, name: str, binding: _Binding) -> None:
        """Bind `name` here; a second, different binding makes it unresolved."""
        if name not in self.vars or isinstance(self.vars[name], _Empty):
            self.vars[name] = binding
        elif self.vars[name] != binding:
            self.vars[name] = None

    def owner(self, name: str) -> _Scope | None:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.vars:
                return scope
            scope = scope.parent
        return None

    def lookup(self, name: str) -> _Binding:
        owner = self.owner(name)
        return None if owner is None else owner.vars[name]


# --------------------------------------------------------------------------- parsing

_PARSERS: dict[Dialect, Parser] = {}


def _parser_for(dialect: Dialect) -> Parser:
    parser = _PARSERS.get(dialect)
    if parser is None:
        if dialect == "js":
            language = Language(tree_sitter_javascript.language())
        elif dialect == "ts":
            language = Language(tree_sitter_typescript.language_typescript())
        else:
            language = Language(tree_sitter_typescript.language_tsx())
        parser = Parser(language)
        _PARSERS[dialect] = parser
    return parser


# --------------------------------------------------------------------------- text helpers


def _text(src: bytes, node: Node) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _short(src: bytes, node: Node, limit: int) -> str:
    end = min(node.end_byte, node.start_byte + limit * 4)
    return src[node.start_byte : end].decode("utf-8", "replace")[:limit]


_ESCAPE = re.compile(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", re.DOTALL)
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def _unescape(raw: str) -> str:
    def repl(match: re.Match[str]) -> str:
        body = match.group(1)
        try:
            if body[0] == "u" and len(body) > 1:
                return chr(int(body.strip("u{}"), 16))
            if body[0] == "x" and len(body) > 1:
                return chr(int(body[1:], 16))
        except (ValueError, OverflowError):
            return body
        if body == "\n":
            return ""
        return _SIMPLE_ESCAPES.get(body, body)

    return _ESCAPE.sub(repl, raw)


def _string_value(src: bytes, node: Node) -> str | None:
    """Value of a string / substitution-free template literal, else None."""
    if node.type not in ("string", "template_string"):
        return None
    parts: list[str] = []
    for child in node.children:
        if child.type == "string_fragment":
            parts.append(_text(src, child))
        elif child.type == "escape_sequence":
            parts.append(_unescape(_text(src, child)))
        elif child.type == "template_substitution":
            return None
    return "".join(parts)


def _number_value(raw: str) -> int | float | None:
    cleaned = raw.replace("_", "")
    if cleaned.endswith("n"):
        cleaned = cleaned[:-1]
    try:
        return int(cleaned, 0)
    except ValueError:
        pass
    try:
        return float(cleaned)
    except ValueError:
        return None


_NOT_LITERAL = object()


def _literal(src: bytes, node: Node) -> object:
    """str/int/float/bool/None for a scalar literal, else `_NOT_LITERAL`."""
    while node.type in _TRANSPARENT_TYPES and node.named_children:
        node = node.named_children[-1 if node.type == "type_assertion" else 0]
    t = node.type
    if t in ("string", "template_string"):
        value = _string_value(src, node)
        return _NOT_LITERAL if value is None else value
    if t == "number":
        number = _number_value(_text(src, node))
        return _NOT_LITERAL if number is None else number
    if t == "true":
        return True
    if t == "false":
        return False
    if t in ("null", "undefined"):
        return None
    if t == "unary_expression" and node.named_children:
        operator = node.child_by_field_name("operator")
        argument = node.child_by_field_name("argument")
        if operator is not None and argument is not None and argument.type == "number":
            number = _number_value(_text(src, argument))
            sign = _text(src, operator)
            if number is not None and sign in ("-", "+"):
                return -number if sign == "-" else number
    return _NOT_LITERAL


_LITERALISH = frozenset(
    {
        "string",
        "template_string",
        "number",
        "true",
        "false",
        "null",
        "undefined",
        "unary_expression",
        "array",
        "object",
        "identifier",
    }
)


def _pure_size(value: ArgValue) -> int | None:
    """Node count of `value`, or None if it holds anything but literals (Unknown/CallRef)."""
    count = 0
    stack: list[ArgValue] = [value]
    while stack:
        item = stack.pop()
        count += 1
        if isinstance(item, Unknown | CallRef):
            return None
        if isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.values())
    return count


def _module_name(raw: str) -> str:
    """Strip `node:`; strip .js/.mjs/.cjs from subpath specifiers only (not `bn.js`)."""
    name = raw[5:] if raw.startswith("node:") else raw
    segments = name.split("/")
    package_len = 2 if name.startswith("@") else 1
    if len(segments) > package_len:
        for ext in (".js", ".mjs", ".cjs"):
            if name.endswith(ext):
                return name[: -len(ext)]
    return name


# --------------------------------------------------------------------------- patterns


def _pattern_targets(
    src: bytes, root: Node, base: str | None, modules: set[str] | None = None
) -> list[tuple[str, str | None]]:
    """Names bound by a pattern/parameter list, with the canonical name each receives.

    `base` is the canonical name of the destructured value (or None when unresolved).
    """
    out: list[tuple[str, str | None]] = []
    stack: list[tuple[Node, str | None]] = [(root, base)]
    while stack:
        node, path = stack.pop()
        t = node.type
        if t == "identifier":
            out.append((_text(src, node), path))
        elif t == "shorthand_property_identifier_pattern":
            name = _text(src, node)
            out.append((name, f"{path}.{name}" if path else None))
        elif t in ("formal_parameters", "object_pattern"):
            stack.extend((child, path) for child in reversed(node.named_children))
        elif t == "array_pattern":
            stack.extend((child, None) for child in reversed(node.named_children))
        elif t == "pair_pattern":
            key = node.child_by_field_name("key")
            value = node.child_by_field_name("value")
            if value is not None:
                key_name = _property_key(src, key)
                if key_name == "default" and path and modules and path in modules:
                    stack.append((value, path))  # `{ default: d }` of a module is the module
                else:
                    stack.append((value, f"{path}.{key_name}" if path and key_name else None))
        elif t in ("assignment_pattern", "object_assignment_pattern"):
            left = node.child_by_field_name("left")
            if left is not None:
                stack.append((left, path))
        elif t == "rest_pattern":
            stack.extend((child, None) for child in node.named_children)
        elif t in ("required_parameter", "optional_parameter"):
            pattern = node.child_by_field_name("pattern")
            if pattern is not None:
                stack.append((pattern, None))
    return out


def _property_key(src: bytes, key: Node | None) -> str | None:
    if key is None:
        return None
    if key.type == "property_identifier" or key.type == "number":
        return _text(src, key)
    if key.type == "string":
        return _string_value(src, key)
    return None  # computed keys, private names, ...


# --------------------------------------------------------------------------- resolver


class _Resolver:
    def __init__(self, src: bytes, relpath: str) -> None:
        self.src = src
        self.relpath = relpath
        self.root_scope = _Scope(None)
        self.declarators: list[tuple[_Scope, Node]] = []
        self.assignments: list[tuple[_Scope, Node]] = []
        self.calls: list[tuple[Node, _Scope]] = []
        self.ascii = src.isascii()
        self.scopes: list[_Scope] = [self.root_scope]
        self.modules: set[str] = set()  # every module specifier seen (canonical form)
        self.mutated: set[str] = set()  # names possibly mutated (`OPTS.a = 1`, `A.push(x)`)
        self.aliases: dict[str, list[str]] = {}  # `const P = O` -> {"P": ["O"]}
        self._budget = 0
        self._over = False
        self._memo: dict[tuple[int, bool], str | None] | None = None
        self.global_crypto = False  # True when no binding named `crypto` exists anywhere

    # ---- phase 1: scopes, imports, shadowing, collection

    def collect(self, root: Node) -> None:
        stack: list[tuple[Node, _Scope]] = [(root, self.root_scope)]
        while stack:
            node, scope = stack.pop()
            t = node.type
            if t in _NO_DESCEND:
                continue
            child_scope = scope
            if t == "import_statement":
                self._apply_import(node, scope)
                continue
            if t in _FUNCTION_TYPES:
                child_scope = _Scope(scope)
                self.scopes.append(child_scope)
                self._shadow_function(node, scope, child_scope)
            elif t == "class_declaration":
                self._shadow_field(node, "name", scope)
            elif t == "variable_declarator":
                self.declarators.append((scope, node))
                self._note_alias(node)
            elif t in ("assignment_expression", "augmented_assignment_expression"):
                self.assignments.append((scope, node))
                self._note_mutation(node.child_by_field_name("left"))
            elif t == "update_expression":
                self._note_mutation(node.child_by_field_name("argument"))
            elif t == "for_in_statement":
                self._shadow_field(node, "left", scope)
            elif t == "catch_clause":
                self._shadow_field(node, "parameter", scope)
            elif t == "unary_expression":
                operator = node.child_by_field_name("operator")
                if operator is not None and operator.type == "delete":
                    self._note_mutation(node.child_by_field_name("argument"))
            elif t in ("call_expression", "new_expression"):
                self.calls.append((node, scope))
                self._note_mutating_call(node)
            stack.extend((child, child_scope) for child in reversed(node.named_children))

    def _note_mutation(self, target: Node | None) -> None:
        """Record the root name of `a.b.c = ...` / `a[k]++` so `a` isn't treated as constant."""
        steps = 0
        while target is not None and target.type in ("member_expression", "subscript_expression"):
            target = target.child_by_field_name("object")
            steps += 1
        if steps and target is not None and target.type == "identifier":
            self.mutated.add(_text(self.src, target))

    def _root_name(self, node: Node | None) -> str | None:
        while node is not None and node.type in ("member_expression", "subscript_expression"):
            node = node.child_by_field_name("object")
        if node is not None and node.type == "identifier":
            return _text(self.src, node)
        return None

    def _note_mutating_call(self, node: Node) -> None:
        """`Object.assign(X, ...)` and `X.push(...)`-style calls mutate their target."""
        callee = node.child_by_field_name("function")
        if callee is None or callee.type != "member_expression":
            return
        prop = callee.child_by_field_name("property")
        method = "" if prop is None else _text(self.src, prop)
        target: Node | None = None
        if method in _MUTATING_METHODS:
            target = callee.child_by_field_name("object")
        elif method == "assign" and _text(self.src, callee) == "Object.assign":
            args = node.child_by_field_name("arguments")
            if args is not None and args.named_children:
                target = args.named_children[0]
        name = self._root_name(target)
        if name is not None:
            self.mutated.add(name)

    def _note_alias(self, decl: Node) -> None:
        target = decl.child_by_field_name("name")
        value = decl.child_by_field_name("value")
        while value is not None and value.type in _TRANSPARENT_TYPES and value.named_children:
            value = value.named_children[-1 if value.type == "type_assertion" else 0]
        if (
            target is not None
            and target.type == "identifier"
            and value is not None
            and value.type == "identifier"
        ):
            self.aliases.setdefault(_text(self.src, target), []).append(_text(self.src, value))

    def _propagate_alias_mutation(self) -> None:
        """If an alias is mutated, the object it aliases is mutated too."""
        work = list(self.mutated)
        while work:
            for source in self.aliases.get(work.pop(), ()):
                if source not in self.mutated:
                    self.mutated.add(source)
                    work.append(source)

    def _shadow_field(self, node: Node, field: str, scope: _Scope) -> None:
        target = node.child_by_field_name(field)
        if target is not None:
            for name, _ in _pattern_targets(self.src, target, None):
                scope.declare(name, None)

    def _shadow_function(self, node: Node, outer: _Scope, inner: _Scope) -> None:
        if node.type in ("function_declaration", "generator_function_declaration"):
            self._shadow_field(node, "name", outer)
        for field in ("parameters", "parameter"):
            self._shadow_field(node, field, inner)

    def _apply_import(self, node: Node, scope: _Scope) -> None:
        if any(child.type == "type" for child in node.children):
            return  # `import type ...`
        for child in node.named_children:
            if child.type == "import_clause":
                self._apply_import_clause(node, child, scope)
            elif child.type == "import_require_clause":  # `import x = require('m')`
                module = self._module_of(child.child_by_field_name("source"))
                ident = child.named_children[0] if child.named_children else None
                if module and ident is not None and ident.type == "identifier":
                    scope.declare(_text(self.src, ident), module)

    def _module_of(self, source: Node | None) -> str | None:
        if source is None:
            return None
        value = _string_value(self.src, source)
        if not value or value[0] in "./":
            return None  # local code, not a library
        name = _module_name(value)
        self.modules.add(name)
        return name

    def _apply_import_clause(self, stmt: Node, clause: Node, scope: _Scope) -> None:
        module = self._module_of(stmt.child_by_field_name("source"))
        if module is None:
            return
        for part in clause.named_children:
            if part.type == "identifier":  # default import
                scope.declare(_text(self.src, part), module)
            elif part.type == "namespace_import":
                ident = next((c for c in part.named_children if c.type == "identifier"), None)
                if ident is not None:
                    scope.declare(_text(self.src, ident), module)
            elif part.type == "named_imports":
                for spec in part.named_children:
                    self._apply_specifier(spec, module, scope)

    def _apply_specifier(self, spec: Node, module: str, scope: _Scope) -> None:
        if spec.type != "import_specifier" or any(c.type == "type" for c in spec.children):
            return  # `{ type X }`
        name_node = spec.child_by_field_name("name")
        alias = spec.child_by_field_name("alias")
        if name_node is None:
            return
        imported = (
            _string_value(self.src, name_node)
            if name_node.type == "string"
            else _text(self.src, name_node)
        )
        local = alias if alias is not None else name_node
        if imported is None or local.type != "identifier":
            return
        scope.declare(
            _text(self.src, local), module if imported == "default" else f"{module}.{imported}"
        )

    # ---- phase 2: declarators and assignments

    def bind(self) -> None:
        self._propagate_alias_mutation()
        for scope, node in self.declarators:
            self._bind_declarator(scope, node)
        for scope, node in self.assignments:
            self._bind_assignment(scope, node)
        self.global_crypto = not any("crypto" in scope.vars for scope in self.scopes)

    def _bind_declarator(self, scope: _Scope, node: Node) -> None:
        target = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if target is None:
            return
        if value is None:
            for name, _ in _pattern_targets(self.src, target, None):
                if name not in scope.vars:
                    scope.vars[name] = _EMPTY
            return
        if target.type == "identifier":
            name = _text(self.src, target)
            const = self._const_value(node, name, value, scope)
            if const is not _NOT_LITERAL:
                scope.declare(name, _Const(const, _pure_size(const) or 1))  # type: ignore[arg-type]
            else:
                scope.declare(name, self.resolve(value, scope))
            return
        base = self.resolve(value, scope)
        for name, bound in _pattern_targets(self.src, target, base, self.modules):
            scope.declare(name, bound)

    def _const_value(self, decl: Node, name: str, value: Node, scope: _Scope) -> object:
        """Pure-literal value of `const name = value`, or `_NOT_LITERAL`."""
        parent = decl.parent
        if parent is None or parent.type != "lexical_declaration":
            return _NOT_LITERAL
        kind = parent.child_by_field_name("kind")
        if kind is None or kind.type != "const":
            return _NOT_LITERAL
        inner = value
        while inner.type in _TRANSPARENT_TYPES and inner.named_children:
            inner = inner.named_children[-1 if inner.type == "type_assertion" else 0]
        if inner.type in ("array", "object") and name in self.mutated:
            return _NOT_LITERAL
        if inner.type not in _LITERALISH:
            return _NOT_LITERAL
        result = self._convert(inner, scope)
        if _pure_size(result) is None:
            return _NOT_LITERAL
        if isinstance(result, list | dict) and name in self.mutated:
            return _NOT_LITERAL
        return result

    def _bind_assignment(self, scope: _Scope, node: Node) -> None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or left.type != "identifier":
            return
        name = _text(self.src, left)
        owner = scope.owner(name)
        if owner is None:
            return
        if node.type == "augmented_assignment_expression" or right is None:
            owner.declare(name, None)
        else:
            owner.declare(name, self.resolve(right, scope))

    # ---- name resolution

    def _is_require(self, callee: Node, scope: _Scope) -> bool:
        """`require`, or any alias bound to a `createRequire(...)` result."""
        if callee.type != "identifier":
            return False
        name = _text(self.src, callee)
        owner = scope.owner(name)
        if owner is None:
            return name == "require"
        return owner.vars[name] == _CREATE_REQUIRE

    def _first_module_arg(self, call: Node) -> str | None:
        args = call.child_by_field_name("arguments")
        if args is None or args.type != "arguments" or not args.named_children:
            return None
        return self._module_of(args.named_children[0])

    def _interop_arg(self, call: Node, callee: Node) -> Node | None:
        """The wrapped expression of `__importDefault(x)`-style compiler helpers."""
        if callee.type == "identifier":
            helper = _text(self.src, callee)
        elif callee.type == "member_expression":
            prop = callee.child_by_field_name("property")
            helper = "" if prop is None else _text(self.src, prop)
        else:
            return None
        if helper not in _INTEROP_HELPERS:
            return None
        args = call.child_by_field_name("arguments")
        if args is None or args.type != "arguments" or not args.named_children:
            return None
        return args.named_children[0]

    def resolve(self, node: Node, scope: _Scope) -> str | None:
        """Canonical name of an expression, or None if it isn't rooted in a module.

        Walks from the expression down to its root, then builds names back up, memoising
        every intermediate node (when enabled) so long chains cost O(1) per extra link.
        """
        src = self.src
        memo = self._memo
        path: list[tuple[tuple[int, bool], str]] = []  # (memo key, suffix this link adds)
        awaited = False
        cur = node
        base: str | None = None
        capped = False
        while True:
            key = (cur.id, awaited)
            if memo is not None and key in memo:
                base = memo[key]
                break
            if len(path) > _MAX_CHAIN:
                capped = True
                break
            t = cur.type
            if t == "await_expression" or t in _TRANSPARENT_TYPES or t == "sequence_expression":
                inner = cur.named_children
                if not inner:
                    break
                path.append((key, ""))
                awaited = awaited or t == "await_expression"
                cur = inner[-1 if t in ("type_assertion", "sequence_expression") else 0]
                continue
            if t == "member_expression":
                prop = cur.child_by_field_name("property")
                obj = cur.child_by_field_name("object")
                if prop is None or obj is None or prop.type != "property_identifier":
                    break
                path.append((key, "." + _text(src, prop)))
                cur = obj
            elif t == "subscript_expression":
                index = cur.child_by_field_name("index")
                obj = cur.child_by_field_name("object")
                skey = None if index is None else _string_value(src, index)
                if skey is None or obj is None:
                    break
                path.append((key, "." + skey))
                cur = obj
            elif t in ("call_expression", "new_expression"):
                is_call = t == "call_expression"
                callee = cur.child_by_field_name("function" if is_call else "constructor")
                if callee is None:
                    break
                if is_call and callee.type == "import":
                    base = self._first_module_arg(cur) if awaited else None
                    break
                if is_call and self._is_require(callee, scope):
                    base = self._first_module_arg(cur)
                    break
                wrapped = self._interop_arg(cur, callee) if is_call else None
                if wrapped is not None:
                    path.append((key, ""))
                    cur = wrapped
                else:
                    path.append((key, "()"))
                    cur = callee
            elif t == "identifier":
                ident = _text(src, cur)
                if scope.owner(ident) is None:
                    parts = [part for _, part in reversed(path) if part]
                    return self._global_webcrypto(ident, parts)
                bound = scope.lookup(ident)
                base = bound if isinstance(bound, str) else None
                break
            else:
                break
            awaited = False
        if capped:
            return None
        return self._build_name(base, path, memo)

    def _build_name(
        self,
        base: str | None,
        path: list[tuple[tuple[int, bool], str]],
        memo: dict[tuple[int, bool], str | None] | None,
    ) -> str | None:
        parts = [part for _, part in path]
        if base is not None and base in self.modules:  # `m.default.x` -> `m.x` (CJS/ESM interop)
            for index in range(len(parts) - 1, -1, -1):
                if parts[index]:
                    if parts[index] == ".default":
                        parts[index] = ""
                    break
        name = base
        for (key, _), part in zip(reversed(path), reversed(parts), strict=True):
            if name is not None:
                name += part
                if len(name) > _MAX_NAME:
                    name = None
            if memo is not None:
                memo[key] = name
        return name

    def _global_webcrypto(self, ident: str, parts: list[str]) -> str | None:
        """`crypto.subtle...` / `globalThis.crypto.subtle...` with no local `crypto`."""
        if not self.global_crypto:
            return None
        if ident in ("globalThis", "window", "self") and parts[:1] == [".crypto"]:
            parts = parts[1:]
        elif ident != "crypto":
            return None
        if parts[:1] != [".subtle"]:
            return None
        return "crypto" + "".join(parts)

    # ---- phase 3: call sites and arguments

    def call_sites(self) -> list[CallSite]:
        sites: list[CallSite] = []
        self._memo = {}
        # Inner calls first so each chain link is resolved (and memoised) once.
        for node, scope in reversed(self.calls):
            is_call = node.type == "call_expression"
            callee = node.child_by_field_name("function" if is_call else "constructor")
            args = node.child_by_field_name("arguments")
            if callee is None or (args is not None and args.type != "arguments"):
                continue
            if is_call and args is None:
                continue
            name = self.resolve(callee, scope)
            if not name or name.endswith(")"):
                continue
            values = tuple(
                self._convert(arg, scope)
                for arg in (args.named_children if args is not None else [])
                if arg.type != "comment"
            )
            sites.append(
                CallSite(
                    name=name,
                    args=values,
                    location=self._location(node),
                    text=_short(self.src, node, _MAX_CALL_TEXT),
                )
            )
        sites.reverse()  # back to document (pre-)order
        return sites

    def _location(self, node: Node) -> Location:
        (row, col), (end_row, end_col) = node.start_point, node.end_point
        if not self.ascii:
            col = self._char_col(node.start_byte, col)
            end_col = self._char_col(node.end_byte, end_col)
        return Location(self.relpath, row + 1, col + 1, end_row + 1, end_col + 1)

    def _char_col(self, byte_offset: int, byte_col: int) -> int:
        return len(self.src[byte_offset - byte_col : byte_offset].decode("utf-8", "replace"))

    def _convert(self, node: Node, scope: _Scope) -> ArgValue:
        """Argument value with a node budget; too-large values become `Unknown`."""
        self._budget = _MAX_ARG_NODES
        self._over = False
        value = self._arg(node, scope, 0)
        if self._over:
            return Unknown(_short(self.src, node, _MAX_UNKNOWN_TEXT))
        return value

    def _spend(self, cost: int) -> None:
        self._budget -= cost
        if self._budget < 0:
            self._over = True

    def _arg(self, node: Node, scope: _Scope, depth: int) -> ArgValue:
        self._spend(1)
        if self._over:
            return None
        src = self.src
        while node.type in _TRANSPARENT_TYPES and node.named_children:
            node = node.named_children[-1 if node.type == "type_assertion" else 0]
        t = node.type
        lit = _literal(src, node)
        if lit is not _NOT_LITERAL:
            return lit  # type: ignore[return-value]
        unknown = Unknown(_short(src, node, _MAX_UNKNOWN_TEXT))
        if t == "identifier":
            return self._identifier_arg(node, scope, unknown)
        if t in ("array", "object"):
            if depth >= _MAX_ARG_DEPTH:
                return unknown
            return (
                self._array(node, scope, depth)
                if t == "array"
                else self._object(node, scope, depth)
            )
        if t in ("call_expression", "new_expression", "await_expression"):
            call = node
            while call.type == "await_expression" and call.named_children:
                call = call.named_children[0]
            if call.type in ("call_expression", "new_expression"):
                field = "function" if call.type == "call_expression" else "constructor"
                callee = call.child_by_field_name(field)
                name = None if callee is None else self.resolve(callee, scope)
                return CallRef(name) if name and not name.endswith(")") else unknown
            return unknown
        if t in ("member_expression", "subscript_expression"):
            name = self.resolve(node, scope)
            return CallRef(name) if name and not name.endswith(")") else unknown
        return unknown

    def _identifier_arg(self, node: Node, scope: _Scope, unknown: Unknown) -> ArgValue:
        name = _text(self.src, node)
        owner = scope.owner(name)
        if owner is None:
            return None if name == "undefined" else unknown
        bound = owner.vars[name]
        if isinstance(bound, _Const):
            self._spend(bound.size)
            return None if self._over else copy.deepcopy(bound.value)
        if isinstance(bound, str):
            # a variable bound to `X()` refers to the callee `X` (no trailing "()")
            return CallRef(bound[:-2] if bound.endswith("()") else bound)
        return unknown

    def _array(self, node: Node, scope: _Scope, depth: int) -> ArgValue:
        items: list[ArgValue] = []
        for child in node.named_children:
            if child.type == "comment":
                continue
            if child.type == "spread_element":
                items.append(Unknown(_short(self.src, child, _MAX_UNKNOWN_TEXT)))
            else:
                items.append(self._arg(child, scope, depth + 1))
        return items

    def _object(self, node: Node, scope: _Scope, depth: int) -> ArgValue:
        result: dict[str, ArgValue] = {}
        for child in node.named_children:
            if child.type == "pair":
                key = _property_key(self.src, child.child_by_field_name("key"))
                value = child.child_by_field_name("value")
                if key is not None and value is not None:
                    result[key] = self._arg(value, scope, depth + 1)
            elif child.type == "shorthand_property_identifier":
                result[_text(self.src, child)] = self._arg(child, scope, depth + 1)
        return result


def resolve_javascript(source: bytes, relpath: str, *, dialect: Dialect) -> list[CallSite]:
    """Parse one JS/TS file and return every call that resolves into an imported module.

    Never raises: unparseable or hostile input yields whatever could be resolved (often `[]`).
    """
    try:
        if source.startswith(_BOM):
            source = source[len(_BOM) :]
        tree = _parser_for(dialect).parse(source)
        resolver = _Resolver(source, relpath)
        resolver.collect(tree.root_node)
        resolver.bind()
        return resolver.call_sites()
    except Exception:
        return []
