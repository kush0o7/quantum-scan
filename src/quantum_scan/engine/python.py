"""Python resolver: tree-sitter parse -> import/alias table -> canonical `CallSite`s.

See docs/adr/0002 (tree-sitter) and the contract in `callsite.py`. The resolver is
language-neutral about crypto: it only maps calls to canonical dotted names rooted in an
imported module; rules decide what is interesting.

Design notes
------------
* The file is treated flow-insensitively: imports anywhere count, variables bound to a
  resolved call are kept only when every resolved assignment agrees.
* Names bound by several alternative imports (try/except ImportError, if/else) keep every
  canonical name in import order; each call rooted at such a name yields ONE CallSite PER
  canonical name (same location/text/args, different `name`). Variables assigned from such
  a call carry all names. `name = None` next to an import (optional-import idiom) is
  tolerated; any other def/class/assignment/for/with/except/walrus/parameter binding of
  the name in the same scope makes it unresolved.
* Bindings are per scope (module, function, class body, comprehension); the innermost scope
  that binds a name wins, so a function-level import or parameter shadows module imports,
  constants and star-import names. Within a scope, any binding that is not a single
  consistent resolved call makes a variable unresolved.
* `CallSite.text` may be truncated to 4096 characters. Output is in pre-order: for
  `x.f().g()` the outer call precedes the inner one.
* All traversal is iterative (explicit stacks) so deeply nested code cannot cause a
  `RecursionError`; the few recursive helpers are depth-capped.
* `resolve_python` never raises: any internal failure yields the call sites found so far
  or an empty list.
"""

from __future__ import annotations

import ast
import builtins
import contextlib
import copy
from typing import NamedTuple

import tree_sitter_python
from tree_sitter import Language, Node, Parser

from quantum_scan.engine.callsite import ArgValue, CallRef, CallSite, Unknown
from quantum_scan.models import Location

_MAX_NAME = 512  # longer canonical names are treated as unresolvable
_MAX_TEXT = 4096  # CallSite.text cap (keeps deeply nested calls linear)
_MAX_UNKNOWN_TEXT = 200
_MAX_ARG_DEPTH = 12
_MAX_ARG_NODES = 1000  # budget per argument value, after constant substitution
_BUILTIN_SENTINEL = "builtins.__import__"
_IMPORT_MODULE = "importlib.import_module"
_BUILTIN_NAMES = frozenset(dir(builtins))

_parser: Parser | None = None


def _get_parser() -> Parser:
    global _parser
    if _parser is None:
        _parser = Parser(Language(tree_sitter_python.language()))
    return _parser


_MAX_ALTERNATIVES = 8
_TEXT_SPLITTERS = ("pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern")
_PATTERN_TYPES = frozenset(
    {
        "pattern_list",
        "tuple_pattern",
        "list_pattern",
        "list_splat_pattern",
        "tuple",
        "list",
        "parenthesized_expression",
        "expression_list",
        "list_splat",
    }
)
_COMPREHENSIONS = frozenset(
    {"list_comprehension", "set_comprehension", "dictionary_comprehension", "generator_expression"}
)
_BOM = b"\xef\xbb\xbf"

Names = tuple[str, ...]


class _Scope(NamedTuple):
    chain: tuple[int, ...]  # scope ids, innermost first; module scope is 0
    cls_id: int | None  # nearest enclosing class
    cls_name: str | None


class _Rec:
    """Everything bound to one name inside one scope."""

    __slots__ = ("count", "imports", "none_other", "other", "unresolved", "values")

    def __init__(self) -> None:
        self.imports: list[str] = []
        self.other = False  # bound by something that is not an import / resolved call
        self.none_other = False  # bound by `name = None` (tolerated next to imports)
        self.count = 0  # number of binding events
        self.values: set[Names] = set()  # resolved-call values (recomputed per round)
        self.unresolved = False  # some call assignment did not resolve (per round)


class _Cand(NamedTuple):
    sid: int
    name: str
    rhs: Node
    scope: _Scope


def resolve_python(source: bytes, relpath: str) -> list[CallSite]:
    """Return a CallSite for every call whose callee resolves to an imported name."""
    try:
        if source.startswith(_BOM):
            source = source[len(_BOM) :]
        tree = _get_parser().parse(source)
        return _Resolver(source, relpath).run(tree.root_node)
    except Exception:
        return []


def _param_names(params: Node | None) -> list[str]:
    names: list[str] = []
    if params is None:
        return names
    for p in params.named_children:
        node: Node | None = p
        if p.type in ("default_parameter", "typed_default_parameter"):
            node = p.child_by_field_name("name")
        elif p.type in ("typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"):
            node = p.named_children[0] if p.named_children else None
            if node is not None and node.type != "identifier" and node.named_children:
                node = node.named_children[0]  # typed_parameter wrapping a splat pattern
        if node is not None and node.type == "identifier" and node.text is not None:
            names.append(node.text.decode("utf-8", errors="replace"))
    return names


def _pattern_names(target: Node | None) -> list[str]:
    """Identifiers bound by an assignment/for target pattern (iterative)."""
    out: list[str] = []
    stack = [target] if target is not None else []
    while stack:
        n = stack.pop()
        if n.type == "identifier":
            if n.text is not None:
                out.append(n.text.decode("utf-8", errors="replace"))
        elif n.type in _PATTERN_TYPES:
            stack.extend(n.named_children)
    return out


def _is_literal(value: ArgValue, depth: int = 0) -> bool:
    if depth > _MAX_ARG_DEPTH:
        return False
    if isinstance(value, list):
        return all(_is_literal(v, depth + 1) for v in value)
    if isinstance(value, dict):
        return all(_is_literal(v, depth + 1) for v in value.values())
    return value is None or isinstance(value, str | int | float | bool)


def _count_nodes(value: ArgValue) -> int:
    if isinstance(value, list):
        return 1 + sum(_count_nodes(v) for v in value)
    if isinstance(value, dict):
        return 1 + sum(_count_nodes(v) for v in value.values())
    return 1


def _ref(names: Names | None) -> CallRef | None:
    """CallRef for the first usable name; a trailing `()` (variable bound to a call) is dropped."""
    for name in names or ():
        if not name.startswith("builtins."):
            return CallRef(name[:-2] if name.endswith("()") else name)
    return None


class _Resolver:
    def __init__(self, source: bytes, relpath: str) -> None:
        self.source = source
        self.relpath = relpath
        self.ascii = source.isascii()
        self._line_starts: list[int] | None = None
        self.bindings: dict[int, dict[str, _Rec]] = {}
        self.class_ids: set[int] = set()
        self.comp_ids: set[int] = set()
        self.stars: set[str] = set()
        self.cands: list[_Cand] = []
        self.const_nodes: dict[str, Node] = {}
        self.mutated: set[str] = set()
        self.global_decls: dict[int, set[str]] = {}
        self.consts: dict[str, ArgValue] = {}
        self.const_sizes: dict[str, int] = {}
        self._budget = _MAX_ARG_NODES
        self.memo: dict[int, Names | None] = {}

    # ------------------------------------------------------------------ driver
    def run(self, root: Node) -> list[CallSite]:
        nodes = self._walk(root)
        for node, scope in nodes:
            self._collect(node, scope)
        self._solve_vars()
        self._solve_consts()
        sites: list[CallSite] = []
        for node, scope in nodes:
            if node.type == "call":
                with contextlib.suppress(Exception):  # one bad call must not lose the rest
                    sites.extend(self._call_sites(node, scope))
        return sites

    def _rec(self, sid: int, name: str) -> _Rec:
        scope_map = self.bindings.setdefault(sid, {})
        rec = scope_map.get(name)
        if rec is None:
            rec = scope_map[name] = _Rec()
        return rec

    def _gsid(self, sid: int, name: str) -> int:
        """Scope that really owns `name`: module scope if declared `global` in `sid`."""
        return 0 if name in self.global_decls.get(sid, ()) else sid

    def _bind_other(self, sid: int, name: str, *, none: bool = False) -> None:
        rec = self._rec(self._gsid(sid, name), name)
        rec.count += 1
        if none:
            rec.none_other = True
        else:
            rec.other = True

    def _walk(self, root: Node) -> list[tuple[Node, _Scope]]:
        out: list[tuple[Node, _Scope]] = []
        stack: list[tuple[Node, _Scope]] = [(root, _Scope((0,), None, None))]
        while stack:
            node, scope = stack.pop()
            out.append((node, scope))
            children = node.named_children
            if not children:
                continue
            t = node.type
            if t == "global_statement":
                names = self.global_decls.setdefault(scope.chain[0], set())
                names.update(self._text(c) for c in children if c.type == "identifier")
                continue
            if t == "function_definition" or t == "lambda":
                chain = tuple(c for c in scope.chain if c not in self.class_ids)
                inner = _Scope((node.id, *chain), scope.cls_id, scope.cls_name)
                for param in _param_names(node.child_by_field_name("parameters")):
                    self._bind_other(node.id, param)
                body = node.child_by_field_name("body")
            elif t == "class_definition":
                name = node.child_by_field_name("name")
                self.class_ids.add(node.id)
                inner = _Scope((node.id, *scope.chain), node.id, self._text(name) if name else None)
                body = node.child_by_field_name("body")
            elif t in _COMPREHENSIONS:
                self.comp_ids.add(node.id)
                inner = _Scope((node.id, *scope.chain), scope.cls_id, scope.cls_name)
                for clause in children:
                    if clause.type == "for_in_clause":
                        for name_ in _pattern_names(clause.child_by_field_name("left")):
                            self._bind_other(node.id, name_)
                stack.extend((c, inner) for c in reversed(children))
                continue
            else:
                stack.extend((c, scope) for c in reversed(children))
                continue
            bid = body.id if body is not None else -1
            stack.extend((c, inner if c.id == bid else scope) for c in reversed(children))
        return out

    # -------------------------------------------------------------- collection
    def _bscope(self, scope: _Scope) -> int:
        for sid in scope.chain:
            if sid not in self.comp_ids:
                return sid
        return 0

    def _collect(self, node: Node, scope: _Scope) -> None:
        t = node.type
        if t == "import_statement" or t == "import_from_statement":
            self._collect_import(node, self._bscope(scope))
        elif t == "assignment" or t == "augmented_assignment":
            self._collect_assignment(node, scope)
        elif t == "function_definition" or t == "class_definition":
            name = node.child_by_field_name("name")
            if name is not None:
                self._bind_other(self._bscope(scope), self._text(name))
        elif t == "for_statement":
            for name_ in _pattern_names(node.child_by_field_name("left")):
                self._bind_other(self._bscope(scope), name_)
        elif t == "as_pattern":
            self._collect_as_pattern(node, scope)
        elif t in ("case_pattern", "splat_pattern", "keyword_pattern"):
            self._collect_capture(node, scope)
        elif t == "named_expression":
            self._collect_target(
                node.child_by_field_name("name"), node.child_by_field_name("value"), scope
            )
        elif t == "call":
            self._note_mutation(node)

    def _note_mutation(self, call: Node) -> None:
        func = call.child_by_field_name("function")
        if func is not None and func.type == "attribute":
            obj = func.child_by_field_name("object")
            if obj is not None and obj.type == "identifier":
                self.mutated.add(self._text(obj))

    def _import_bind(self, sid: int, name: str, canonical: str) -> None:
        rec = self._rec(self._gsid(sid, name), name)
        rec.count += 1
        if canonical not in rec.imports:
            rec.imports.append(canonical)

    def _collect_import(self, node: Node, sid: int) -> None:
        if node.type == "import_statement":
            for n in node.children_by_field_name("name"):
                if n.type == "aliased_import":
                    name, alias = n.child_by_field_name("name"), n.child_by_field_name("alias")
                    if name is not None and alias is not None:
                        self._import_bind(sid, self._text(alias), self._dotted(name))
                elif n.type == "dotted_name":
                    root = self._dotted(n).split(".")[0]
                    self._import_bind(sid, root, root)
            return
        module = node.child_by_field_name("module_name")
        if module is None or module.type != "dotted_name":
            return  # relative import: unknown package
        modname = self._dotted(module)
        if modname == "__future__":
            return
        for n in node.named_children:
            if n.type == "wildcard_import":
                self.stars.add(modname)
        for n in node.children_by_field_name("name"):
            if n.type == "aliased_import":
                name, alias = n.child_by_field_name("name"), n.child_by_field_name("alias")
                if name is not None and alias is not None:
                    self._import_bind(sid, self._text(alias), f"{modname}.{self._dotted(name)}")
            elif n.type == "dotted_name":
                leaf = self._dotted(n)
                self._import_bind(sid, leaf, f"{modname}.{leaf}")

    def _target_key(self, target: Node, scope: _Scope) -> tuple[int, str] | None:
        if target.type == "identifier":
            name = self._text(target)
            return self._gsid(self._bscope(scope), name), name
        if target.type == "attribute" and scope.cls_id is not None:
            obj, attr = (
                target.child_by_field_name("object"),
                target.child_by_field_name("attribute"),
            )
            if (
                obj is not None
                and attr is not None
                and obj.type == "identifier"
                and self._text(obj) == "self"
            ):
                return scope.cls_id, f"self.{self._text(attr)}"
        return None

    def _collect_target(self, target: Node | None, rhs: Node | None, scope: _Scope) -> None:
        """One binding event: `target` is bound to `rhs` (None = unknown/other)."""
        if target is None:
            return
        key = self._target_key(target, scope)
        if key is None:
            for name in _pattern_names(target):
                self._bind_other(self._bscope(scope), name)
            if target.type == "subscript":
                obj = target.child_by_field_name("value")
                if obj is not None and obj.type == "identifier":
                    self.mutated.add(self._text(obj))
            return
        if rhs is not None and rhs.type == "call":
            self._rec(*key).count += 1
            self.cands.append(_Cand(key[0], key[1], rhs, scope))
        else:
            self._bind_other(*key, none=rhs is not None and rhs.type == "none")

    def _collect_assignment(self, node: Node, scope: _Scope) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None:
            return
        if node.type == "augmented_assignment":
            self._collect_target(left, None, scope)
            return
        if right is None:
            return  # bare annotation binds nothing
        self._collect_target(left, right, scope)
        parent = node.parent
        if (
            left.type == "identifier"
            and parent is not None
            and parent.parent is not None
            and parent.parent.type == "module"
        ):
            self.const_nodes[self._text(left)] = right

    def _collect_capture(self, node: Node, scope: _Scope) -> None:
        """Names captured by `match` patterns bind in the enclosing scope."""
        named = node.named_children
        capture: Node | None = None
        if node.type == "splat_pattern":
            capture = named[0] if named else None
        elif node.type == "keyword_pattern":
            capture = named[1] if len(named) > 1 else None
        elif len(named) == 1:
            capture = named[0]
        if capture is None:
            return
        if capture.type == "dotted_name" and len(capture.named_children) == 1:
            capture = capture.named_children[0]  # a lone name is a capture, not a value path
        if capture.type == "identifier":
            self._bind_other(self._bscope(scope), self._text(capture))

    def _collect_as_pattern(self, node: Node, scope: _Scope) -> None:
        """`with f() as k` and `except E as e` targets."""
        parent = node.parent
        named = node.named_children
        if parent is not None and parent.type == "case_pattern":  # `case ... as name`
            if named and named[-1].type == "identifier":
                self._bind_other(self._bscope(scope), self._text(named[-1]))
            return
        if parent is None or parent.type not in ("with_item", "except_clause"):
            return
        if len(named) < 2 or named[-1].type != "as_pattern_target":
            return
        target = named[-1].named_children[0] if named[-1].named_children else None
        rhs = named[0] if parent.type == "with_item" else None
        self._collect_target(target, rhs, scope)

    # ------------------------------------------------------------ solve tables
    def _solve_vars(self) -> None:
        for _ in range(6):
            self.memo.clear()
            for c in self.cands:
                rec = self._rec(c.sid, c.name)
                rec.values.clear()
                rec.unresolved = False
            before = {
                (c.sid, c.name): frozenset(self._rec(c.sid, c.name).values) for c in self.cands
            }
            for c in self.cands:
                rec = self._rec(c.sid, c.name)
                value = self._resolve(c.rhs, c.scope)
                if value is None:
                    rec.unresolved = True
                else:
                    rec.values.add(value)
            after = {
                (c.sid, c.name): frozenset(self._rec(c.sid, c.name).values) for c in self.cands
            }
            if after == before:
                break
        self.memo.clear()

    def _propagate_mutation(self) -> None:
        """A mutated constant alias also disqualifies the constants it was built from."""
        queue = [n for n in self.mutated if n in self.const_nodes]
        while queue:
            node = self.const_nodes[queue.pop()]
            stack = [node]
            while stack:
                cur = stack.pop()
                if cur.type == "identifier":
                    ref = self._text(cur)
                    if ref in self.const_nodes and ref not in self.mutated:
                        self.mutated.add(ref)
                        queue.append(ref)
                else:
                    stack.extend(cur.named_children)

    def _solve_consts(self) -> None:
        self._propagate_mutation()
        module_scope = _Scope((0,), None, None)
        for _ in range(5):
            progressed = False
            for name, node in self.const_nodes.items():
                if name in self.consts:
                    continue
                rec = self.bindings.get(0, {}).get(name)
                if rec is None or rec.count != 1:
                    continue
                value = self._arg(node, module_scope, 0)
                if not _is_literal(value):
                    continue
                if isinstance(value, list | dict) and name in self.mutated:
                    continue
                self.consts[name] = value
                self.const_sizes[name] = _count_nodes(value)
                progressed = True
            if not progressed:
                break

    # --------------------------------------------------------------- resolving
    def _find(self, name: str, scope: _Scope) -> tuple[int, _Rec] | None:
        for sid in scope.chain:
            rec = self.bindings.get(sid, {}).get(name)
            if rec is not None:
                return sid, rec
        return None

    def _rec_value(self, rec: _Rec) -> Names | None:
        if rec.other or rec.unresolved:
            return None
        if rec.none_other and not rec.imports and not rec.values:
            return None
        if rec.imports:
            return None if rec.values else tuple(rec.imports)
        if len(rec.values) == 1:
            return next(iter(rec.values))
        return None

    def _root(self, name: str, scope: _Scope) -> Names | None:
        found = self._find(name, scope)
        if found is None:
            return (_BUILTIN_SENTINEL,) if name == "__import__" else None
        return self._rec_value(found[1])

    def _resolve(self, node: Node, scope: _Scope) -> Names | None:
        """Canonical names of an identifier/attribute/call chain, or None. Iterative."""
        chain: list[Node] = []
        cur: Node | None = node
        base: Names | None = None
        while cur is not None:
            if cur.id in self.memo:
                base = self.memo[cur.id]
                break
            t = cur.type
            if t == "attribute":
                chain.append(cur)
                cur = cur.child_by_field_name("object")
            elif t == "call":
                chain.append(cur)
                cur = cur.child_by_field_name("function")
            elif t == "identifier":
                base = self._root_identifier(cur, scope, chain)
                break
            else:
                break
        for n in reversed(chain):
            base = self._extend(n, base, scope)
            self.memo[n.id] = base
        return base

    def _root_identifier(self, ident: Node, scope: _Scope, chain: list[Node]) -> Names | None:
        name = self._text(ident)
        if scope.cls_id is not None and chain and chain[-1].type == "attribute":
            via_self = name == "self"
            if via_self or name == scope.cls_name:
                attr_node = chain.pop()
                attr_ident = attr_node.child_by_field_name("attribute")
                value = None
                if attr_ident is not None:
                    value = self._class_attr(scope.cls_id, self._text(attr_ident), via_self)
                self.memo[attr_node.id] = value
                return value
        return self._root(name, scope)

    def _class_attr(self, cls_id: int, attr: str, via_self: bool) -> Names | None:
        recs = self.bindings.get(cls_id, {})
        rec = recs.get(f"self.{attr}") if via_self else None
        if rec is None:
            rec = recs.get(attr)
        return self._rec_value(rec) if rec is not None else None

    def _extend(self, node: Node, base: Names | None, scope: _Scope) -> Names | None:
        if base is None:
            return None
        out: list[str] = []
        attr = node.child_by_field_name("attribute") if node.type == "attribute" else None
        for b in base:
            if node.type == "attribute":
                if attr is None:
                    continue
                result = f"{b}.{self._text(attr)}"
            else:
                dynamic = self._dynamic_import(node, b, scope)
                result = dynamic if dynamic is not None else f"{b}()"
            if len(result) <= _MAX_NAME and result not in out:
                out.append(result)
        return tuple(out[:_MAX_ALTERNATIVES]) or None

    def _dynamic_import(self, call: Node, callee: str, scope: _Scope) -> str | None:
        if callee != _IMPORT_MODULE and callee != _BUILTIN_SENTINEL:
            return None
        args = call.child_by_field_name("arguments")
        if args is None:
            return None
        positional = [
            a for a in args.named_children if a.type not in ("keyword_argument", "comment")
        ]
        if not positional:
            return None
        saved = self._budget
        first = self._arg(positional[0], scope, 0)
        self._budget = saved
        if not isinstance(first, str) or not first or first.startswith("."):
            return None
        if callee == _IMPORT_MODULE:
            return first
        has_fromlist = len(positional) >= 4 or any(
            a.type == "keyword_argument" and self._text_of_field(a, "name") == "fromlist"
            for a in args.named_children
        )
        if (
            has_fromlist
            and len(positional) >= 4
            and self._arg(positional[3], scope, 0) in (None, "", [])
        ):
            has_fromlist = False
        return first if has_fromlist else first.split(".")[0]

    def _callee_names(self, call: Node, scope: _Scope) -> Names | None:
        func = call.child_by_field_name("function")
        if func is None:
            return None
        resolved = self._resolve(func, scope)
        if resolved is None and func.type == "identifier":
            return self._star_name(self._text(func), scope)
        return resolved

    def _star_name(self, name: str, scope: _Scope) -> Names | None:
        if len(self.stars) != 1 or name in _BUILTIN_NAMES or self._find(name, scope) is not None:
            return None
        return (f"{next(iter(self.stars))}.{name}",)

    # -------------------------------------------------------------- call sites
    def _call_sites(self, node: Node, scope: _Scope) -> list[CallSite]:
        names = [n for n in self._callee_names(node, scope) or () if not n.startswith("builtins.")]
        if not names:
            return []
        args: list[ArgValue] = []
        kwargs: dict[str, ArgValue] = {}
        arg_list = node.child_by_field_name("arguments")
        if arg_list is not None and arg_list.type == "argument_list":
            for a in arg_list.named_children:
                if a.type == "comment" or a.type == "dictionary_splat":
                    continue
                if a.type == "keyword_argument":
                    key, val = a.child_by_field_name("name"), a.child_by_field_name("value")
                    if key is not None and val is not None:
                        kwargs[self._text(key)] = self._arg(val, scope, 0)
                elif a.type == "list_splat":
                    args.append(Unknown(self._short(a)))
                else:
                    args.append(self._arg(a, scope, 0))
        end = min(node.end_byte, node.start_byte + _MAX_TEXT)
        text = self.source[node.start_byte : end].decode("utf-8", errors="replace")
        location = self._location(node)
        return [CallSite(n, tuple(args), dict(kwargs), location, text) for n in names]

    # ---------------------------------------------------------------- arguments
    def _arg(self, node: Node, scope: _Scope, depth: int) -> ArgValue:
        """Convert an argument expression; values over the node budget become Unknown."""
        if depth > 0:
            return self._arg_value(node, scope, depth)
        self._budget = _MAX_ARG_NODES
        value = self._arg_value(node, scope, 0)
        return Unknown(self._short(node)) if self._budget < 0 else value

    def _arg_value(self, node: Node, scope: _Scope, depth: int) -> ArgValue:
        self._budget -= 1
        if self._budget < 0:
            return Unknown("")
        while node.type == "parenthesized_expression" and len(node.named_children) == 1:
            node = node.named_children[0]
        if depth > _MAX_ARG_DEPTH:
            return Unknown(self._short(node))
        t = node.type
        if t == "string" or t == "concatenated_string":
            return self._string(node)
        if t == "integer" or t == "float":
            return self._number(node)
        if t == "true":
            return True
        if t == "false":
            return False
        if t == "none":
            return None
        if t == "unary_operator":
            return self._negative(node)
        if t == "list" or t == "tuple":
            items: list[ArgValue] = []
            for c in node.named_children:
                if c.type != "comment":
                    items.append(self._arg(c, scope, depth + 1))
                if self._budget < 0:
                    break
            return items
        if t == "dictionary":
            return self._dict(node, scope, depth)
        if t == "identifier":
            name = self._text(node)
            if name in self.consts:
                found = self._find(name, scope)
                if found is not None and found[0] == 0:
                    self._budget -= self.const_sizes[name]
                    if self._budget < 0:
                        return Unknown("")  # checked before copying: no blow-up
                    return copy.deepcopy(self.consts[name])
        if t in ("identifier", "attribute", "call"):
            names = self._callee_names(node, scope) if t == "call" else self._resolve(node, scope)
            ref = _ref(names)
            if ref is not None:
                return ref
        return Unknown(self._short(node))

    def _string(self, node: Node) -> ArgValue:
        parts = (
            [node]
            if node.type == "string"
            else [c for c in node.named_children if c.type == "string"]
        )
        out: list[str] = []
        for part in parts:
            if any(c.type == "interpolation" for c in part.named_children):
                return Unknown(self._short(node))
            try:
                value = ast.literal_eval(self._text(part))
            except (ValueError, SyntaxError, MemoryError, RecursionError):
                return Unknown(self._short(node))
            if not isinstance(value, str):
                return Unknown(self._short(node))
            out.append(value)
        return "".join(out)

    def _number(self, node: Node) -> ArgValue:
        try:
            value = ast.literal_eval(self._text(node))
        except Exception:  # py2 literals (0777, 1L), 1j, ...
            return Unknown(self._short(node))
        if isinstance(value, bool) or not isinstance(value, int | float):
            return Unknown(self._short(node))
        return value

    def _negative(self, node: Node) -> ArgValue:
        op, operand = node.child_by_field_name("operator"), node.child_by_field_name("argument")
        if (
            op is not None
            and operand is not None
            and self._text(op) == "-"
            and operand.type in ("integer", "float")
        ):
            value = self._number(operand)
            if isinstance(value, int | float):
                return -value
        return Unknown(self._short(node))

    def _dict(self, node: Node, scope: _Scope, depth: int) -> ArgValue:
        result: dict[str, ArgValue] = {}
        for pair in node.named_children:
            if pair.type == "comment":
                continue
            key, val = pair.child_by_field_name("key"), pair.child_by_field_name("value")
            if pair.type != "pair" or key is None or val is None:
                return Unknown(self._short(node))
            key_value = self._arg(key, scope, depth + 1)
            if not isinstance(key_value, str):
                return Unknown(self._short(node))
            result[key_value] = self._arg(val, scope, depth + 1)
            if self._budget < 0:
                break
        return result

    # ------------------------------------------------------------------ helpers
    def _text(self, node: Node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _text_of_field(self, node: Node, field: str) -> str:
        child = node.child_by_field_name(field)
        return self._text(child) if child is not None else ""

    def _dotted(self, node: Node) -> str:
        return "".join(self._text(node).split())

    def _short(self, node: Node) -> str:
        end = min(node.end_byte, node.start_byte + _MAX_UNKNOWN_TEXT)
        return self.source[node.start_byte : end].decode("utf-8", errors="replace")

    def _char_column(self, row: int, byte_column: int) -> int:
        """1-based character column for a (row, byte column) tree-sitter point."""
        if self.ascii:
            return byte_column + 1
        if self._line_starts is None:
            starts = [0]
            pos = self.source.find(b"\n")
            while pos != -1:
                starts.append(pos + 1)
                pos = self.source.find(b"\n", pos + 1)
            self._line_starts = starts
        start = self._line_starts[row] if row < len(self._line_starts) else 0
        prefix = self.source[start : start + byte_column]
        return len(prefix.decode("utf-8", errors="replace")) + 1

    def _location(self, node: Node) -> Location:
        (sr, sc), (er, ec) = node.start_point, node.end_point
        return Location(
            self.relpath,
            sr + 1,
            self._char_column(sr, sc),
            er + 1,
            self._char_column(er, ec),
        )
