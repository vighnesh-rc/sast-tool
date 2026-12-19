"""Where a value comes from: recognised database API objects (P1 phase 2B).

A *trust* decision about a library API (e.g. "this `{ text, values }` object
goes to a pg client, which binds `values` as parameters") needs evidence that
the receiver really is that library's object. This module traces, within one
file, names bound by

    import pg from 'pg'                  const { Pool } = require('pg')
    import { Pool as P } from 'pg'       import pg = require('pg')
    const pool = new Pool(cfg)           const client = await pool.connect()
    const sql = postgres(url)            const db = require('knex')(cfg)

to the package they come from (see ORIGIN_RULES / ENTITY_METHOD_RULES in
sast/rules/sinks_sources.py).

TEMPORARY, FILE-WIDE and CONSERVATIVE, like built-in shadowing in phase 2A:
a name is trusted only if it is bound exactly once in the whole file (a
parameter, catch variable, declaration or plain assignment of the same name
anywhere else -- even in an unrelated function -- removes the trust). Not
trusted at all: `require` when the file binds that name itself, relative or
look-alike module paths, `import type`, dynamic `import()`, re-exports and
anything reached through a function call or a computed property. When in
doubt a value is simply not recognised; the caller then analyses it like any
other value, so this can only cost precision, never findings.

Everything here is iterative: no recursion on the AST or on chains of
derived names.
"""
from __future__ import annotations

import re
from typing import Callable, Union

from tree_sitter import Node

from sast.parser import ParsedFile, ancestors, walk
from sast.rules.sinks_sources import (
    ENTITY_METHOD_RULES,
    FRAGMENT_CONSTANTS,
    MODULE_FRAGMENT_BUILDERS,
    ORIGIN_RULES,
    RAW_SQL_OBJECT_HELPERS,
    SQL_MODULE_FAMILIES,
    SQL_TAG_BUILDERS,
)

# A resolved value: a package's module object (or a member path of it), an
# object of a recognised kind, or a member of such an object.
ModuleValue = tuple[str, str, tuple[str, ...]]   # ("module", family, path)
EntityValue = tuple[str, str]                     # ("entity", kind)
MemberValue = tuple[str, str, str]                # ("member", kind, name)
Value = Union[ModuleValue, EntityValue, MemberValue]

_RULES: dict[tuple[str, tuple[str, ...], str], str] = {
    (r.family, r.path, r.op): r.entity for r in ORIGIN_RULES
}

# Longest module member path any rule or tracker table (SQL tags, raw-SQL
# helpers, module fragment builders and constants) can match, plus one for an explicit `default` segment
# (`require('pg').default.Pool`). A longer path can never become a
# recognised value, so it is dropped instead of being extended (which would
# copy an ever-growing tuple: quadratic in the path length).
_MAX_MODULE_PATH = max(
    [len(r.path) for r in ORIGIN_RULES]
    + [len(v[2]) for v in (*SQL_TAG_BUILDERS, *RAW_SQL_OBJECT_HELPERS, *MODULE_FRAGMENT_BUILDERS,
                           *FRAGMENT_CONSTANTS) if v[0] == "module"]) + 1

# Wrappers that pass their operand's value through unchanged.
_UNWRAP_TYPES = {"parenthesized_expression", "await_expression",
                 "as_expression", "non_null_expression", "satisfies_expression"}

_MODULE_RE = re.compile(
    rb"""(['"])(""" + b"|".join(re.escape(m.encode()) for m in sorted(SQL_MODULE_FAMILIES, key=len, reverse=True))
    + rb""")\1""")

# A chain is a base plus operations applied to it in order:
#   base: ("name", identifier) | ("require", module string)
#   op:   ("get", property) | ("call",) | ("new",)
Base = tuple[str, str]
Op = tuple[str, ...]


def _first_operand(node: Node) -> Node | None:
    for child in node.named_children:
        if child.type != "comment":
            return child
    return None


def parse_chain(node: Node | None, pf: ParsedFile) -> tuple[Base, list[Op]] | None:
    """`await new pg.Pool(cfg)` -> (("name", "pg"), [get Pool, new]).

    Only plain member access (no computed keys), calls with a normal argument
    list (not tagged templates), `new`, and value-preserving wrappers are
    followed. Anything else -> None (not recognisable)."""
    ops_rev: list[Op] = []
    current = node
    while current is not None:
        t = current.type
        if t in _UNWRAP_TYPES:
            current = _first_operand(current)
        elif t == "identifier":
            return ("name", pf.text(current)), ops_rev[::-1]
        elif t == "member_expression":
            prop = current.child_by_field_name("property")
            if prop is None or prop.type != "property_identifier":
                return None
            ops_rev.append(("get", pf.text(prop)))
            current = current.child_by_field_name("object")
        elif t == "new_expression":
            ops_rev.append(("new",))
            current = current.child_by_field_name("constructor")
        elif t == "call_expression":
            fn = current.child_by_field_name("function")
            args = current.child_by_field_name("arguments")
            if args is None or args.type != "arguments" or fn is None:
                return None
            module = _require_module(fn, args, pf)
            if module is not None:
                return ("require", module), ops_rev[::-1]
            ops_rev.append(("call",))
            current = fn
        else:
            return None
    return None


def _require_module(fn: Node, args: Node, pf: ParsedFile) -> str | None:
    """`require('<literal>')` -> the literal (whether or not it is known)."""
    if fn.type != "identifier" or pf.text(fn) != "require":
        return None
    named = [a for a in args.named_children if a.type != "comment"]
    if len(named) != 1 or named[0].type != "string":
        return None
    return _string_literal(named[0], pf)


def _string_literal(node: Node, pf: ParsedFile) -> str | None:
    """Content of a plain string literal (no escapes), else None."""
    parts = node.named_children
    if not parts:
        return ""
    if len(parts) == 1 and parts[0].type == "string_fragment":
        return pf.text(parts[0])
    return None


def apply_ops(value: Value | None, ops: list[Op], cost: list[int] | None = None) -> Value | None:
    """Apply chain operations to a resolved value. `cost`, if given, is a
    one-element accumulator of path segments copied (for work counting)."""
    for op in ops:
        if value is None:
            return None
        kind = value[0]
        if op[0] == "get":
            if kind == "module":
                if len(value[2]) >= _MAX_MODULE_PATH:
                    return None  # no rule matches a longer path
                if cost is not None:
                    cost[0] += len(value[2]) + 1
                value = ("module", value[1], value[2] + (op[1],))
            elif kind == "entity":
                value = ("member", value[1], op[1])
            else:
                return None
        else:  # "call" / "new"
            if kind == "module":
                path = value[2][1:] if value[2][:1] == ("default",) else value[2]
                entity = _RULES.get((value[1], path, op[0]))
            elif kind == "member" and op[0] == "call":
                entity = ENTITY_METHOD_RULES.get((value[1], value[2]))
            else:
                entity = None
            value = ("entity", entity) if entity is not None else None
    return value


class Origins:
    """Resolved origins for one file."""

    def __init__(self, names: dict[str, Value], require_trusted: bool, pf: ParsedFile | None,
                 work: int = 0, source_scans: int = 0, regex_width: int = 0,
                 families: frozenset[str] = frozenset()):
        self._names = names
        self._require_trusted = require_trusted
        self._pf = pf
        # Work counter for tests (operation counts, never wall-clock):
        # identifier occurrences examined plus chain links parsed.
        self.work = work
        # Whole-source scans (module regex, per-round name regex, index walk).
        self.source_scans = source_scans
        # Total alternatives across all name-regex scans: each scan costs
        # roughly (names in it) x (source length), so this is bounded by
        # _MAX_REGEX_NAMES * _MAX_SCAN_ROUNDS.
        self.regex_width = regex_width
        # Library families this file imports or requires (by package name
        # only; whether any name stays trusted is decided separately). Lets
        # the tracker skip family-specific bookkeeping in files that cannot
        # contain that library's objects.
        self.families = families

    def resolve(self, node: Node | None) -> Value | None:
        """The recognised value of an expression, or None."""
        if not self._names and not self._require_trusted:
            return None
        if node is None or self._pf is None:
            return None
        chain = parse_chain(node, self._pf)
        if chain is None:
            return None
        base, ops = chain
        if base[0] == "require":
            if not self._require_trusted:
                return None
            family = SQL_MODULE_FAMILIES.get(base[1])
            start: Value | None = ("module", family, ()) if family else None
        else:
            start = self._names.get(base[1])
        return apply_ops(start, ops)

    def entity_of(self, node: Node | None) -> str | None:
        value = self.resolve(node)
        return value[1] if value is not None and value[0] == "entity" else None

    @property
    def trusted_names(self) -> dict[str, Value]:
        return dict(self._names)


NO_ORIGINS = Origins({}, False, None)

# A definition of a name: either a value known directly (imports) or the
# expression it was initialised from plus property segments to read from it
# (`const { Pool } = require('pg')` -> (<require call>, ("Pool",))).
_Def = Union[tuple[str, Value], tuple[str, Node, tuple[str, ...]]]

_NAME_NODE_TYPES = ("identifier", "shorthand_property_identifier_pattern", "type_identifier")


def resolve_origins(pf: ParsedFile, is_binding: Callable[[Node, Node], bool]) -> Origins:
    """Trace recognised database API objects in `pf` (see module docstring).

    `is_binding(node, root)` says whether an identifier occurrence binds the name
    (the phase 2A predicate used for built-in shadowing)."""
    source = pf.source
    root = pf.root
    module_matches = list(_MODULE_RE.finditer(source))
    if not module_matches:
        return NO_ORIGINS  # fast path: no recognised package mentioned

    defs: dict[str, list[_Def]] = {}
    uses_require = False
    families: set[str] = set()

    def add_def(name: str, d: _Def):
        defs.setdefault(name, []).append(d)

    def record_declarator(value_root: Node):
        """`value_root` is the base of an access chain; if that chain is the
        initialiser of a variable declarator, record the declared names."""
        node = value_root
        parents = ancestors(root, value_root)  # node's parent, then its parent, ...
        parent = next(parents, None)
        while parent is not None:
            pt = parent.type
            if pt in _UNWRAP_TYPES and _first_operand(parent) is not None \
                    and _first_operand(parent).start_byte == node.start_byte:
                node = parent
            elif pt == "member_expression" and _same(parent.child_by_field_name("object"), node):
                node = parent
            elif pt == "call_expression" and _same(parent.child_by_field_name("function"), node):
                node = parent
            elif pt == "new_expression" and _same(parent.child_by_field_name("constructor"), node):
                node = parent
            else:
                break
            parent = next(parents, None)  # `node` moved up: now its parent
        declarator = parent  # == node.parent (None if the chain reached the root)
        if declarator is None or declarator.type != "variable_declarator" \
                or not _same(declarator.child_by_field_name("value"), node):
            return []
        target = declarator.child_by_field_name("name")
        if target is None:
            return []
        added = []
        if target.type == "identifier":
            name = pf.text(target)
            add_def(name, ("expr", node, ()))
            added.append(name)
        elif target.type == "object_pattern":
            for child in target.named_children:
                if child.type == "shorthand_property_identifier_pattern":
                    name = pf.text(child)
                    add_def(name, ("expr", node, (name,)))
                    added.append(name)
                elif child.type == "pair_pattern":
                    key = child.child_by_field_name("key")
                    value = child.child_by_field_name("value")
                    if key is not None and key.type == "property_identifier" \
                            and value is not None and value.type == "identifier":
                        name = pf.text(value)
                        add_def(name, ("expr", node, (pf.text(key),)))
                        added.append(name)
                # rest elements, nested patterns and defaults: not recognised
        return added

    worklist: list[str] = []

    # 1. Module mentions: imports and require() calls of known packages.
    for match in module_matches:
        string_node = root.descendant_for_byte_range(match.start(), match.end())
        if string_node is None or string_node.type != "string" \
                or string_node.start_byte != match.start() or string_node.end_byte != match.end():
            continue
        family = SQL_MODULE_FAMILIES[match.group(2).decode()]
        parent = string_node.parent
        if parent is None:
            continue
        if parent.type == "import_statement" and _same(parent.child_by_field_name("source"), string_node):
            families.add(family)
            worklist.extend(_import_bindings(parent, family, pf, add_def))
        elif parent.type == "import_require_clause":
            families.add(family)
            ident = _first_operand(parent)
            if ident is not None and ident.type == "identifier":
                add_def(pf.text(ident), ("value", ("module", family, ())))
                worklist.append(pf.text(ident))
        elif parent.type == "arguments" and parent.parent is not None \
                and parent.parent.type == "call_expression":
            call = parent.parent
            fn = call.child_by_field_name("function")
            if fn is not None and _require_module(fn, parent, pf) is not None:
                uses_require = True
                families.add(family)
                worklist.extend(record_declarator(call))

    # 2. Follow derived names (`const pool = new Pool()`) and count every
    #    binding of each candidate name across the file, in rounds: each
    #    round finds the occurrences of that round's new names. Real code
    #    needs a few rounds (package -> Pool -> pool -> client), each a single
    #    regex scan over the source; after _MAX_SCAN_ROUNDS (long alias
    #    chains), or for a batch of more than _MAX_REGEX_NAMES names (an
    #    alternation that large is tried at every source position), one walk
    #    indexes every name instead, so the pass stays linear.
    work = 0
    binding_counts: dict[str, int] = {}
    if uses_require:
        worklist.append("require")
    seen: set[str] = set()
    index: dict[str, list[Node]] | None = None
    rounds = 0
    source_scans = 1  # the module regex above
    regex_width = 0
    while worklist:
        batch = sorted({n for n in worklist if n not in seen})
        worklist = []
        if not batch:
            break
        seen.update(batch)
        rounds += 1
        if index is None and (rounds > _MAX_SCAN_ROUNDS or len(batch) > _MAX_REGEX_NAMES):
            source_scans += 1
            index = {}
            for node in walk(root):
                if node.type in _NAME_NODE_TYPES:
                    index.setdefault(pf.text(node), []).append(node)
        if index is None:
            source_scans += 1
            regex_width += len(batch)
            work += len(batch)
            found = _occurrences(batch, pf)
        else:
            found = {n: index.get(n, []) for n in batch}
        for name in batch:
            count = 0
            for node in found.get(name, ()):
                work += 1
                if is_binding(node, root):
                    count += 1
                elif node.type == "identifier" and name != "require":
                    worklist.extend(record_declarator(node))
            binding_counts[name] = count

    require_trusted = uses_require and binding_counts.get("require", 0) == 0

    # 3. Resolve each trusted name (bound once, one recognised definition),
    #    dependencies first, without recursion; cycles resolve to None.
    resolved: dict[str, Value | None] = {}
    chains: dict[str, tuple[Base, list[Op]] | None] = {}
    copy_cost = [0]

    def trusted_def(name: str) -> _Def | None:
        ds = defs.get(name)
        if not ds or len(ds) != 1 or binding_counts.get(name) != 1:
            return None
        return ds[0]

    for start in list(defs):
        stack = [start]
        on_stack = {start}
        while stack:
            name = stack[-1]
            if name in resolved:
                stack.pop()
                on_stack.discard(name)
                continue
            d = trusted_def(name)
            if d is None:
                resolved[name] = None
            elif d[0] == "value":
                resolved[name] = d[1]
            else:
                if name not in chains:
                    chains[name] = parse_chain(d[1], pf)
                    work += 1 + (len(chains[name][1]) if chains[name] is not None else 0)
                chain = chains[name]
                extra: list[Op] = [("get", seg) for seg in d[2]]
                if chain is None:
                    resolved[name] = None
                elif chain[0][0] == "require":
                    family = SQL_MODULE_FAMILIES.get(chain[0][1])
                    base_value = ("module", family, ()) if family and require_trusted else None
                    resolved[name] = apply_ops(base_value, chain[1] + extra, copy_cost)
                else:
                    dep = chain[0][1]
                    if dep in resolved:
                        resolved[name] = apply_ops(resolved[dep], chain[1] + extra, copy_cost)
                    elif dep in on_stack or dep not in defs:
                        # Defensive: a name is only recorded when its base is
                        # already a candidate, and candidates start from imports
                        # (which have no base), so a cycle cannot form today.
                        # The guard keeps the loop finite if that ever changes.
                        resolved[name] = None
                    else:
                        stack.append(dep)
                        on_stack.add(dep)
                        continue
            stack.pop()
            on_stack.discard(name)

    names = {n: v for n, v in resolved.items() if v is not None}
    return Origins(names, require_trusted, pf, work + copy_cost[0], source_scans, regex_width,
                   frozenset(families))


_MAX_SCAN_ROUNDS = 8
_MAX_REGEX_NAMES = 32


def _occurrences(names: list[str], pf: ParsedFile) -> dict[str, list[Node]]:
    """Whole-word occurrences of `names` that are name nodes (identifiers,
    binding patterns, TS class names) -- not strings, comments or parts of
    longer names. One regex scan over the source."""
    pattern = re.compile(rb"(?<![\w$])(?:" + b"|".join(
        re.escape(n.encode()) for n in sorted(names, key=len, reverse=True)) + rb")(?![\w$])")
    found: dict[str, list[Node]] = {}
    for match in pattern.finditer(pf.source):
        node = pf.root.descendant_for_byte_range(match.start(), match.end())
        if node is None or node.start_byte != match.start() or node.end_byte != match.end() \
                or node.type not in _NAME_NODE_TYPES:
            continue
        found.setdefault(match.group().decode("utf-8"), []).append(node)
    return found


def _same(a: Node | None, b: Node) -> bool:
    return a is not None and a.start_byte == b.start_byte and a.end_byte == b.end_byte and a.type == b.type


def _import_bindings(stmt: Node, family: str, pf: ParsedFile, add_def) -> list[str]:
    """Names bound by `import ... from '<package>'` (value imports only)."""
    if any(child.type == "type" for child in stmt.children):
        return []  # `import type { ... }` binds types only
    added: list[str] = []
    for clause in stmt.named_children:
        if clause.type != "import_clause":
            continue
        for part in clause.named_children:
            if part.type == "identifier":                       # default import
                add_def(pf.text(part), ("value", ("module", family, ())))
                added.append(pf.text(part))
            elif part.type == "namespace_import":               # * as ns
                ident = _first_operand(part)
                if ident is not None and ident.type == "identifier":
                    add_def(pf.text(ident), ("value", ("module", family, ())))
                    added.append(pf.text(ident))
            elif part.type == "named_imports":
                for spec in part.named_children:
                    if spec.type != "import_specifier" or any(c.type == "type" for c in spec.children):
                        continue                                # `{ type X }`
                    name_node = spec.child_by_field_name("name")
                    alias = spec.child_by_field_name("alias") or name_node
                    if name_node is None or name_node.type != "identifier" or alias.type != "identifier":
                        continue
                    exported = pf.text(name_node)
                    path = () if exported == "default" else (exported,)
                    add_def(pf.text(alias), ("value", ("module", family, path)))
                    added.append(pf.text(alias))
    return added
