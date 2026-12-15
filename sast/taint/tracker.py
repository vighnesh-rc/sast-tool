"""A small, deliberately simple intraprocedural taint-tracking engine.

Design (see README for the full write-up of what this does and doesn't do):

  * Each function body (and the top-level module scope) is analyzed as its
    own independent "scope". We do NOT track taint across function calls
    (no interprocedural analysis) -- that keeps the engine tractable while
    still catching the classic "request data flows straight into a sink
    inside one handler" bug class, which is the overwhelming majority of
    real-world SAST findings in this space.
  * Within a scope we walk the AST in document order, maintaining a map from
    variable name to its class-specific `Taint` (see `sast/taint/labels.py`).
    A definite assignment replaces the value (so re-assigning a tainted
    variable to a safe literal clears it); compound assignment and object
    stores join with the previous value.
  * Sanitization is class-specific: a sanitizer moves the classes it
    neutralizes from "live" to "sanitized (by kind)". Data movement and
    explicitly listed operations keep that; any other call restores it.
  * Destructuring patterns, `for...of` / `for...in` loop variables and
    shorthand properties are bound like plain assignments. Objects are
    field-insensitive: a tainted store `o.x = v` taints all of `o` (weak
    update, never cleared by a later store).
  * Branches and loops are walked in source order without real control-flow
    modeling -- this can occasionally over- or under-approximate, which is
    the "basic" in "AST + basic taint tracking".
"""
from __future__ import annotations

import re

from tree_sitter import Node

from sast.models import Finding, VulnClass
from sast.parser import ParsedFile, ancestors
from sast.rules.sinks_sources import (
    COERCIONS,
    GLOBAL_OBJECT_NAMES,
    GUARDED_BUILTIN_NAMES,
    PRESERVING_FUNCTIONS,
    PRESERVING_METHODS,
    PROVENANCE_SINKS,
    QUERY_CONFIG_SHAPES,
    RADIX_RESTRICTED_METHODS,
    SINKS,
    SOURCES,
    SQL_FRAGMENT_BUILDERS,
    SinkDef,
    SourceDef,
)
from sast.taint import labels
from sast.taint.labels import CLEAN, Taint
from sast.taint.origins import Origins, resolve_origins

FUNCTION_NODE_TYPES = {
    "function_declaration",
    "function",              # anonymous function expression
    "function_expression",
    "arrow_function",
    "method_definition",
    "generator_function",
    "generator_function_declaration",
}

# Exact callee path -> (kind, neutralized class bits). See COERCIONS.
_COERCION_BY_PATH: dict[str, tuple[str, int]] = {
    p: (c.kind, labels.class_mask(c.neutralizes)) for c in COERCIONS for p in c.paths
}

# Config-object text values that are not string-like (see _query_config_text).
_NON_STRING_TEXT_TYPES = FUNCTION_NODE_TYPES | {"object", "class"}

_ALL_PRESERVING_METHODS: frozenset[str] = frozenset().union(*PRESERVING_METHODS.values())

# Expression evaluation modes (how a node combines its children's taint).
_JOIN, _UNKNOWN_CALL, _COERCE, _PRESERVE_METHOD, _PRESERVE_FUNCTION = range(5)

_ASSIGNMENT_TYPES = ("assignment_expression", "augmented_assignment_expression")


_LITERAL_NODE_TYPES = {"string", "number", "true", "false", "null", "undefined", "regex"}


PathCache = dict[tuple[int, int, str], str]

# TypeScript expression wrappers that do not change the runtime value:
# `x as T`, `x!`, `x satisfies T`. The wrapped expression is the first named
# child. Member/path resolution looks straight through them.
_TS_WRAPPER_TYPES = {"as_expression", "non_null_expression", "satisfies_expression"}

# Node types that are transparent for access-path purposes: they neither add
# a path segment nor change which object is being accessed.
_TRANSPARENT_TYPES = {"parenthesized_expression"} | _TS_WRAPPER_TYPES


def _unwrap_transparent(node: Node | None) -> Node | None:
    """Strip parentheses and TS wrappers (`as`, `!`, `satisfies`); comments
    inside parentheses are skipped. Iterative."""
    while node is not None and node.type in _TRANSPARENT_TYPES:
        node = next((c for c in node.named_children if c.type != "comment"), None)
    return node


def flatten_path(node: Node | None, pf: ParsedFile, cache: PathCache | None = None) -> str:
    """Turn a member-expression / identifier chain into a dotted string,
    e.g. `req.query.id` or `child_process.exec`.

    Iterative rather than recursive so that very long call/member chains
    (e.g. `a.then(f).then(f)...` in generated code) cannot hit Python's
    recursion limit. With a `cache` (one per parsed file), every node on a
    chain is flattened once, which keeps analysis of an n-call chain linear
    instead of quadratic (each nested call is visited, and would otherwise
    re-flatten everything below it).
    """
    # Descend to the base of the chain (or to an already-flattened node),
    # remembering each step and the property segment it contributes.
    steps: list[tuple[Node, str | None]] = []
    base = ""
    current = node
    while current is not None:
        if cache is not None:
            hit = cache.get((current.start_byte, current.end_byte, current.type))
            if hit is not None:
                base = hit
                break
        t = current.type
        if t in ("identifier", "property_identifier"):
            base = pf.text(current)
            steps.append((current, None))
            break
        if t == "member_expression":
            prop_node = current.child_by_field_name("property")
            steps.append((current, pf.text(prop_node) if prop_node else ""))
            current = current.child_by_field_name("object")
        elif t == "subscript_expression":
            steps.append((current, None))
            current = current.child_by_field_name("object")
        elif t == "call_expression":
            steps.append((current, None))
            current = current.child_by_field_name("function")
        elif t in _TRANSPARENT_TYPES and current.named_children:
            # `(x)`, `x as T`, `x!`, `x satisfies T` -> same path as `x`.
            steps.append((current, None))
            current = current.named_children[0]
        else:
            base = pf.text(current)
            steps.append((current, None))
            break

    # Rebuild bottom-up, caching each intermediate result.
    value = base
    for step_node, prop in reversed(steps):
        if prop is not None:
            value = f"{value}.{prop}" if value else prop
        if cache is not None:
            cache[(step_node.start_byte, step_node.end_byte, step_node.type)] = value
    return value


def _is_identifier_name(text: str) -> bool:
    """True if `text` is a valid JavaScript IdentifierName (`$`, `_`, letters,
    digits; not starting with a digit). Unicode letters are accepted."""
    if not text or not (text[0] in "$_" or text[0].isalpha()):
        return False
    return all(c in "$_" or c.isalnum() for c in text[1:])


def _match_source(path: str) -> SourceDef | None:
    for s in SOURCES:
        if path == s.pattern or path.startswith(s.pattern + "."):
            return s
    return None


def _match_call_sink(path: str, *, constructor: bool = False) -> SinkDef | None:
    """Match a callee path against call sinks. With ``constructor=True`` (a
    ``new X(...)`` expression) only sinks marked ``constructible`` match, so
    e.g. ``new URL(x)`` or ``new Set(x)`` never hit ``fetch``/``exec`` style
    suffix patterns."""
    for s in SINKS:
        if s.is_property_assignment:
            continue
        if constructor and not s.constructible:
            continue
        if path == s.pattern or path.endswith("." + s.pattern):
            return s
    return None


def _match_property_sink(property_name: str) -> SinkDef | None:
    for s in SINKS:
        if s.is_property_assignment and property_name == s.pattern:
            return s
    return None


# --- Built-in shadowing (temporary, file-wide; see find_shadowed_builtins) ----

_DECLARATION_NAME_PARENTS = {
    "variable_declarator", "function_declaration", "function", "function_expression",
    "generator_function", "generator_function_declaration", "class_declaration", "class",
    # TypeScript. `declare enum/namespace/function/class` wrap these same
    # nodes in an `ambient_declaration`, so they are covered too.
    "enum_declaration",    # enum parseInt {}       (members are property_identifier)
    "internal_module",     # namespace parseInt {}
    "module",              # module parseInt {}     (`declare module 'x'` names a string)
    "function_signature",  # declare function parseInt(...): T;  / overload signatures
}
# TS class names are `type_identifier`; other type_identifiers (interfaces,
# type aliases, annotations) are type-only and never shadow a value.
_CLASS_NAME_PARENTS = {"class_declaration", "abstract_class_declaration", "class"}
_NAMESPACE_TYPES = {"internal_module", "module"}
_IMPORT_BINDING_PARENTS = {"import_specifier", "namespace_import", "import_clause", "import_require_clause"}


def _is_field(parent: Node, field: str, node: Node) -> bool:
    child = parent.child_by_field_name(field)
    return child is not None and child.start_byte == node.start_byte and child.end_byte == node.end_byte


def _is_binding_or_assignment_target(node: Node, root: Node) -> bool:
    """True if this name node is declared, bound or assigned here (as
    opposed to read). `node` is an `identifier`, a
    `shorthand_property_identifier_pattern` (always a binding), or a
    `type_identifier` -- which counts only as the name of a TypeScript class
    declaration/expression; interface, type-alias and annotation names are
    type-only and never bind a value. Errs towards True: a false "binding"
    only costs trust in a built-in (a possible false positive), never a
    missed finding. `root` is the tree's root node (see _is_dotted_namespace_root)."""
    if node.type == "shorthand_property_identifier_pattern":
        return True  # only ever appears inside binding/assignment patterns
    parent = node.parent
    if parent is None:
        return False
    pt = parent.type
    if node.type == "type_identifier":
        return pt in _CLASS_NAME_PARENTS and _is_field(parent, "name", node)
    if pt in ("nested_identifier", "member_expression"):
        return _is_dotted_namespace_root(node, root)
    if pt in ("object_pattern", "array_pattern", "rest_pattern", "formal_parameters"):
        return True
    if pt in _IMPORT_BINDING_PARENTS:
        return True
    if pt == "pair_pattern":
        return _is_field(parent, "value", node)
    if pt in ("assignment_pattern", "object_assignment_pattern") or pt in _ASSIGNMENT_TYPES:
        return _is_field(parent, "left", node)
    if pt in _DECLARATION_NAME_PARENTS:
        return _is_field(parent, "name", node)
    if pt in ("required_parameter", "optional_parameter"):
        return _is_field(parent, "pattern", node)
    if pt in ("arrow_function", "catch_clause"):
        return _is_field(parent, "parameter", node)
    if pt == "for_in_statement":
        return _is_field(parent, "left", node)
    return False


def _is_dotted_namespace_root(node: Node, root: Node) -> bool:
    """`namespace parseInt.Inner {}` declares the value `parseInt`. The name is
    a nested_identifier whose leftmost segment is the declared binding (deeper
    names nest it in member_expression nodes: `A.B.C`).

    Only that root segment is an `identifier`; every later segment is a
    `property_identifier` (`namespace A.parseInt {}` declares `A`, and
    `parseInt` is a property of it), and the caller only treats identifiers
    as bindings, so reaching a namespace name from an identifier means it is
    the root.

    The chain is climbed through `ancestors(root, node)` (O(depth) in total)
    rather than repeated `.parent` calls (O(depth) each), which made a deep
    `parseInt.m0.m1. ... .mN` chain quadratic."""
    parents = ancestors(root, node)  # node's parent, then its parent, ...
    nested = next(parents, None)
    while nested is not None and nested.type == "member_expression":
        nested = next(parents, None)
    if nested is None or nested.type != "nested_identifier":
        return False
    owner = next(parents, None)
    return owner is not None and owner.type in _NAMESPACE_TYPES and _is_field(owner, "name", nested)


def find_shadowed_builtins(pf: ParsedFile) -> frozenset[str]:
    """Names of guarded built-ins (`Number`, `parseInt`, `String`, `window`,
    ...) that this file declares, binds or reassigns anywhere.

    TEMPORARY, FILE-WIDE and CONSERVATIVE (P1 phase 2A): with no scope
    resolution yet, a binding of `parseInt` *anywhere* in the file -- even a
    parameter of an unrelated function -- stops `parseInt(...)` from being
    trusted as a coercion *everywhere* in the file. That can only cause
    false positives (a real built-in call not trusted), never a missed
    finding. Phase 3's scope tree replaces this with per-reference binding
    resolution.

    Also catches reassignment through a global object or namespace:
    `Number = f`, `Number.parseInt = f`, `window.parseInt = f`,
    `globalThis.Number.parseInt = f`. Not caught (documented limitation):
    computed or reflective writes such as `window['parseInt'] = f` or
    `Object.defineProperty(window, 'parseInt', ...)`.
    """
    # Only occurrences of a guarded name can shadow it, so instead of walking
    # the whole tree we find whole-word occurrences in the source bytes and
    # inspect just the node at each one (cost scales with the number of
    # occurrences, not the file size). Matches inside strings/comments or
    # inside longer names resolve to other nodes / other text and are skipped.
    tree_root = pf.root
    shadowed: set[str] = set()
    for match in _GUARDED_NAME_RE.finditer(pf.source, tree_root.start_byte, tree_root.end_byte):
        node = tree_root.descendant_for_byte_range(match.start(), match.end())
        if node is None or node.start_byte != match.start() or node.end_byte != match.end():
            continue
        name = match.group().decode("ascii")
        t = node.type
        if (t in ("identifier", "shorthand_property_identifier_pattern", "type_identifier")
                and _is_binding_or_assignment_target(node, tree_root)):
            shadowed.add(name)
            continue
        if t in ("identifier", "property_identifier"):
            target = _reassigned_builtin(node, pf)
            if target is not None:
                shadowed.add(target)
    return frozenset(shadowed)


_GUARDED_NAME_RE = re.compile(
    rb"(?<![\w$])(?:" + b"|".join(re.escape(n.encode()) for n in sorted(GUARDED_BUILTIN_NAMES)) + rb")(?![\w$])")


def _reassigned_builtin(node: Node, pf: ParsedFile) -> str | None:
    """If `node` lies on the member chain written by an assignment --
    `Number.parseInt = f`, `window.parseInt = f`, `globalThis.Number.parseInt
    = f` -- return the guarded built-in that write replaces.

    The chain is climbed through `ancestors(pf.root, node)` (O(depth) in
    total) rather than repeated `.parent` calls (O(depth) each), which made a
    deep `parseInt.m0.m1. ... .mN` chain quadratic."""
    top = node
    climbed = False  # was `top is node`: the node is not inside a member chain
    parents = ancestors(pf.root, node)  # node's parent, then its parent, ...
    parent = next(parents, None)
    while parent is not None and parent.type == "member_expression":
        top = parent
        climbed = True
        parent = next(parents, None)
    if not climbed or parent is None or parent.type not in _ASSIGNMENT_TYPES or not _is_field(parent, "left", top):
        return None
    segments: list[str] = []
    current: Node | None = top
    while current is not None and current.type == "member_expression":
        prop = current.child_by_field_name("property")
        segments.append(pf.text(prop) if prop is not None else "")
        current = current.child_by_field_name("object")
    if current is None or current.type != "identifier":
        return None
    segments.append(pf.text(current))
    segments.reverse()  # root first: ["window", "parseInt"]
    target = segments[1] if segments[0] in GLOBAL_OBJECT_NAMES else segments[0]
    return target if target in GUARDED_BUILTIN_NAMES else None


class FunctionTaintAnalyzer:
    """Runs one taint-tracking pass over a single function/module scope."""

    def __init__(self, pf: ParsedFile, file_relpath: str, path_cache: PathCache | None = None,
                 shadowed_builtins: frozenset[str] | None = None, origins: Origins | None = None):
        self.pf = pf
        self.file_relpath = file_relpath
        self._path_cache: PathCache = path_cache if path_cache is not None else {}
        # Variable name -> class-specific taint. Absent means clean.
        self.taint: dict[str, Taint] = {}
        # Built-ins not trusted in this file (computed once per file by
        # analyze_file; computed here when constructed directly).
        self._shadowed: frozenset[str] = (
            shadowed_builtins if shadowed_builtins is not None else find_shadowed_builtins(pf))
        # Recognised database API objects in this file (computed once per
        # file by analyze_file; computed here when constructed directly).
        self._origins: Origins = (
            origins if origins is not None else resolve_origins(pf, _is_binding_or_assignment_target))
        self.findings: list[Finding] = []
        # Assignment nodes already applied as part of an enclosing chain
        # (`a = b = c = v`); the walker skips re-applying them.
        self._applied_assignments: set[tuple[int, int]] = set()
        # Work counter: expression nodes examined by `_expr_taint` plus
        # assignment-chain links collected by `_apply_assignment_chain`. Lets
        # tests assert linear-time behaviour without wall-clock timing.
        self.eval_node_visits: int = 0

    # -- taint evaluation -----------------------------------------------

    def _path(self, node: Node | None) -> str:
        return flatten_path(node, self.pf, self._path_cache)

    # Backward-compatible views of the taint state (read-only).

    @property
    def tainted(self) -> set[str]:
        """Names currently live for at least one vulnerability class."""
        return {name for name, t in self.taint.items() if t.live}

    @property
    def taint_origin(self) -> dict[str, str]:
        return {name: t.first_live_origin() for name, t in self.taint.items() if t.live}

    def _expr_taint(self, node: Node | None) -> Taint:
        """Class-specific taint of the value of `node`.

        Single left-to-right pass with an explicit frame stack (no recursion,
        so deeply nested expressions cannot raise RecursionError). Each frame
        is one non-leaf node: it folds its children's results into an
        accumulator according to its mode (plain join, unknown call,
        coercion, or a preserving method/function) and hands the finished
        value to its parent. Every node is visited at most once.

        Short-circuit: once a frame's accumulator is live for every class it
        cannot change any more (that is the top value, and every mode maps it
        to a fixed result), so its remaining children are skipped -- the
        same "first tainted operand wins" early exit as before, for raw taint.
        """
        if node is None:
            return CLEAN
        self.eval_node_visits += 1
        plan = self._plan(node)
        if type(plan) is Taint:
            return plan
        stack: list[list] = [plan]
        all_live = labels.ALL_CLASSES
        while stack:
            frame = stack[-1]
            children = frame[1]
            i = frame[2]
            if i < len(children) and frame[3].live != all_live:
                frame[2] = i + 1
                self.eval_node_visits += 1
                child_plan = self._plan(children[i])
                if type(child_plan) is Taint:
                    frame[3] = self._contribute(frame, i, child_plan)
                else:
                    stack.append(child_plan)
                continue
            stack.pop()
            value = self._finish(frame)
            if not stack:
                return value
            parent = stack[-1]
            parent[3] = self._contribute(parent, parent[2] - 1, value)
        return CLEAN  # unreachable

    # A frame is [mode, children, next_child_index, accumulator, extra].

    def _plan(self, node: Node):
        """A leaf `Taint`, or a new frame for a node whose value depends on
        its children."""
        t = node.type

        if t in ("identifier", "shorthand_property_identifier"):
            # `shorthand_property_identifier` is the `url` in `{ url }`:
            # a read of the variable `url`, not just a property name.
            return self.taint.get(self.pf.text(node), CLEAN)

        if t == "assignment_expression":
            # The value of `a = v` is `v`; the old value of `a` is
            # overwritten and must not contribute taint.
            right = node.child_by_field_name("right")
            return [_JOIN, [right], 0, CLEAN, None] if right is not None else CLEAN

        if t in ("member_expression", "subscript_expression"):
            path = self._path(node)
            src = _match_source(path)
            if src:
                return labels.source(f"{src.description} (`{path}`)")
            # Member access / indexing keeps the object's taint (including its
            # sanitized state). The index of a subscript is not data.
            obj = node.child_by_field_name("object")
            return [_JOIN, [obj], 0, CLEAN, None] if obj is not None else CLEAN

        if t == "call_expression":
            return self._plan_call(node)

        if t == "new_expression":
            # A constructor is an unknown call: its result may contain its
            # arguments, but no sanitization carried by them survives.
            children = node.named_children
            return [_UNKNOWN_CALL, children, 0, CLEAN, None] if children else CLEAN

        if t == "template_string":
            subs = [c.named_children[0] for c in node.named_children
                    if c.type == "template_substitution" and c.named_children]
            return [_JOIN, subs, 0, CLEAN, None] if subs else CLEAN

        if t in _LITERAL_NODE_TYPES:
            return CLEAN

        if t in FUNCTION_NODE_TYPES:
            # A function *value* is not tainted data just because its body
            # mentions a tainted variable (`setTimeout(() => log(x))`).
            # Its body is analyzed as its own scope.
            return CLEAN

        # binary_expression, parenthesized_expression and every node type we
        # don't special-case (ternaries, spreads, arrays, objects, await, TS
        # wrappers, compound assignment, ...): the value may be (or
        # contain) any child, so join them. Data movement keeps sanitization.
        children = node.named_children
        return [_JOIN, children, 0, CLEAN, None] if children else CLEAN

    def _plan_call(self, node: Node):
        path = self._path(node)
        src = _match_source(path)
        if src:
            return labels.source(f"{src.description} (`{path}`)")

        callee = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node is not None else []

        builtin = self._trusted_builtin_path(callee)
        if builtin is not None:
            coercion = _COERCION_BY_PATH.get(builtin)
            if coercion is not None:
                return [_COERCE, args, 0, CLEAN, coercion] if args else CLEAN
            if any(builtin in fns for fns in PRESERVING_FUNCTIONS.values()):
                return [_PRESERVE_FUNCTION, args, 0, CLEAN, builtin] if args else CLEAN

        if callee is not None and callee.type == "member_expression":
            receiver = callee.child_by_field_name("object")
            prop = callee.child_by_field_name("property")
            method = self.pf.text(prop) if prop is not None else ""
            children = ([receiver] if receiver is not None else []) + args
            if method in _ALL_PRESERVING_METHODS and (
                    method not in RADIX_RESTRICTED_METHODS or self._radix_is_inert(args)):
                return [_PRESERVE_METHOD, children, 0, CLEAN, method]
            sql_index = self._sql_fragment_index(receiver, method, args_node, args)
            if sql_index is not None:
                # `knex.raw(sql, bindings)` on a recognised instance: the
                # fragment's taint is its SQL text's; bindings are escaped.
                # Otherwise an unknown call, as below.
                children = ([receiver] if receiver is not None else []) + args[sql_index:sql_index + 1]
                return [_UNKNOWN_CALL, children, 0, CLEAN, None] if children else CLEAN
            # A method call on a tainted receiver returns tainted data
            # (`s.trim()`, `s.split(",")`, ...): the receiver is joined like
            # an argument, and any sanitization it carried is lost.
            return [_UNKNOWN_CALL, children, 0, CLEAN, None] if children else CLEAN

        return [_UNKNOWN_CALL, args, 0, CLEAN, None] if args else CLEAN

    def _sql_fragment_index(self, receiver: Node | None, method: str,
                            args_node: Node | None, args: list[Node]) -> int | None:
        """Index of the SQL-text argument when this call is a SQL-fragment
        builder (SQL_FRAGMENT_BUILDERS) on a receiver the origin resolver
        traces to the right package; None otherwise. Also None for a tagged
        call (`knex.raw`...``, no argument positions) and when a spread at or
        before the SQL position hides which argument is the SQL text."""
        if not any(m == method for _, m in SQL_FRAGMENT_BUILDERS):
            return None  # cheap name check first: most calls stop here
        if args_node is None or args_node.type != "arguments":
            return None
        entity = self._origins.entity_of(receiver)
        index = SQL_FRAGMENT_BUILDERS.get((entity, method)) if entity is not None else None
        if index is None or any(a.type == "spread_element" for a in args[:index + 1]):
            return None
        return index

    def _contribute(self, frame: list, child_index: int, value: Taint) -> Taint:
        """Fold one child's value into the frame's accumulator."""
        mode, acc = frame[0], frame[3]
        if value.is_clean:
            return acc
        if mode == _JOIN:
            return labels.join(acc, value)
        if mode == _PRESERVE_METHOD and child_index == 0:
            method = frame[4]
            return labels.join(acc, labels.preserve(
                value, lambda kind: method in PRESERVING_METHODS.get(kind, ())))
        if mode == _PRESERVE_FUNCTION and child_index == 0:
            fn = frame[4]
            return labels.join(acc, labels.preserve(
                value, lambda kind: fn in PRESERVING_FUNCTIONS.get(kind, ())))
        # Unknown call (any operand), coercion input, and the *arguments* of
        # a known operation: sanitization does not survive.
        return labels.join(acc, labels.restore(value))

    @staticmethod
    def _finish(frame: list) -> Taint:
        if frame[0] == _COERCE:
            kind, mask = frame[4]
            return labels.coerce(frame[3], kind, mask)
        return frame[3]

    def _trusted_builtin_path(self, callee: Node | None) -> str | None:
        """The built-in a callee names, if it is one we may trust: an exact
        identifier/member path (no calls, no computed members), optionally
        behind a global object (`window.parseInt`), whose root names are not
        shadowed or reassigned in this file. Returns the path without the
        global prefix (`parseInt`), or None."""
        if callee is None:
            return None
        current: Node | None = callee
        while current is not None:
            t = current.type
            if t == "identifier":
                break
            if t == "member_expression":
                prop = current.child_by_field_name("property")
                if prop is None or prop.type != "property_identifier":
                    return None
                current = current.child_by_field_name("object")
            elif t in _TRANSPARENT_TYPES and current.named_children:
                current = current.named_children[0]
            else:
                return None
        if current is None:
            return None
        segments = self._path(callee).split(".")
        if segments[0] in GLOBAL_OBJECT_NAMES and len(segments) > 1:
            if segments[0] in self._shadowed:
                return None
            segments = segments[1:]
        if segments[0] in self._shadowed:
            return None
        return ".".join(segments)

    def _radix_is_inert(self, args: list[Node]) -> bool:
        """`toString()` / `toString(2..10)`: decimal-or-lower radix output has
        no letters. Any other radix (or a non-literal one) can spell words."""
        if not args:
            return True
        if len(args) == 1 and args[0].type == "number":
            text = self.pf.text(args[0])
            return text.isdigit() and 2 <= int(text) <= 10
        return False

    # -- sink checks -------------------------------------------------------

    def _check_call_sink(self, node: Node):
        """`f(...)` call sinks."""
        path = self._path(node)
        sink = _match_call_sink(path) or self._provenance_sink(node)
        if sink:
            self._check_sink_arguments(node, sink, node.child_by_field_name("arguments"), f"`{path}(...)`")

    def _provenance_sink(self, node: Node) -> SinkDef | None:
        """`<recognised object>.<method>(...)` raw-SQL sinks whose method
        name alone is too generic to match (`knex.raw`, postgres `sql.unsafe`)."""
        callee = node.child_by_field_name("function")
        if callee is None or callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        if prop is None:
            return None
        method = self.pf.text(prop)
        if not any(m == method for _, m in PROVENANCE_SINKS):
            return None
        entity = self._origins.entity_of(callee.child_by_field_name("object"))
        return PROVENANCE_SINKS.get((entity, method)) if entity is not None else None

    def _check_new_sink(self, node: Node):
        """`new F(...)` constructor sinks (e.g. `new Function(body)`)."""
        path = self._path(node.child_by_field_name("constructor"))
        sink = _match_call_sink(path, constructor=True)
        if sink:
            self._check_sink_arguments(node, sink, node.child_by_field_name("arguments"), f"`new {path}(...)`")

    def _check_sink_arguments(self, node: Node, sink: SinkDef, args_node: Node | None, sink_label: str):
        if args_node is None:
            return
        if args_node.type == "template_string":
            # Tagged call on a sink (db.query`...${x}`): the tag's semantics
            # are unknown, so the whole template -- every substitution -- is
            # the checked argument.
            args = [args_node]
        else:
            args = args_node.named_children
        indices = sink.arg_indices if sink.arg_indices else tuple(range(len(args)))
        for idx in indices:
            if idx >= len(args):
                continue
            text_node = None
            if sink.vuln_class == VulnClass.SQLI and idx == 0:
                obj = _unwrap_transparent(args[idx])  # `({...})`, `{...} as const`
                if obj is not None and obj.type == "object":
                    text_node = self._query_config_text(node, obj)
            value = self._expr_taint(text_node if text_node is not None else args[idx])
            if value.is_live_for(sink.vuln_class):
                # Cite the input that is live for *this* class.
                desc = value.origin_for(sink.vuln_class)
                self.findings.append(Finding(
                    rule_id=f"taint.{sink.vuln_class.name.lower()}",
                    vuln_class=sink.vuln_class,
                    severity=sink.severity,
                    file_path=self.file_relpath,
                    line=self.pf.line_of(node),
                    column=self.pf.column_of(node),
                    message=sink.message,
                    snippet=self.pf.snippet_of(node),
                    tainted_source=desc,
                    sink=sink_label,
                    cwe=sink.cwe,
                ))
                break

    def _query_config_text(self, call: Node, obj: Node) -> Node | None:
        """For `<client>.query({ text: ..., values: [...] })` on a recognised
        client, the node holding the SQL text; None when the call or the
        object does not match an approved shape exactly (the caller then
        checks the whole object, as before).

        Requires: the receiver traced to pg / mysql (see origins.py), a method
        that client accepts a config object on, and an object literal whose
        every member is a plain `key: value` / shorthand with a key from the
        allowlist, no key repeated, and exactly one SQL-text key. Spreads,
        computed or non-plain keys, methods, getters and setters all fail."""
        callee = call.child_by_field_name("function")
        if call.type != "call_expression" or callee is None or callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        if prop is None:
            return None
        shape = QUERY_CONFIG_SHAPES.get(self._origins.entity_of(callee.child_by_field_name("object")) or "")
        if shape is None or self.pf.text(prop) not in shape.methods:
            return None
        seen: set[str] = set()
        text_values: list[Node] = []
        for member in obj.named_children:
            if member.type == "comment":
                continue
            if member.type == "shorthand_property_identifier":
                key, value = self.pf.text(member), member
            elif member.type == "pair":
                key_node = member.child_by_field_name("key")
                value = member.child_by_field_name("value")
                key = self._plain_key(key_node)
                if key is None or value is None:
                    return None
            else:
                return None  # spread_element, method_definition (incl. get/set), ...
            if key in seen:
                return None
            seen.add(key)
            if key in shape.text_keys:
                text_values.append(value)
            elif key not in shape.other_keys:
                return None
        if len(text_values) != 1:
            return None
        # The SQL text must be string-like. A function, method, class or
        # object literal (e.g. `{ toString: () => 'S ' + id }`) evaluates as
        # clean here while it may build the text from tainted data, so the
        # shape is not trusted and the whole object is checked instead.
        text = _unwrap_transparent(text_values[0])
        if text is None or text.type in _NON_STRING_TEXT_TYPES:
            return None
        return text_values[0]

    def _plain_key(self, key_node: Node | None) -> str | None:
        """`text` or `'text'` (no escapes); None for computed/numeric keys."""
        if key_node is None:
            return None
        if key_node.type == "property_identifier":
            return self.pf.text(key_node)
        if key_node.type == "string":
            parts = key_node.named_children
            if len(parts) == 1 and parts[0].type == "string_fragment":
                return self.pf.text(parts[0])
        return None

    def _property_sink_for(self, left: Node) -> SinkDef | None:
        """The property-assignment sink written by `left` (`el.innerHTML`), if any."""
        if left.type != "member_expression":
            return None
        prop_node = left.child_by_field_name("property")
        if prop_node is None:
            return None
        return _match_property_sink(self.pf.text(prop_node))

    def _check_property_assignment_sink(self, assign_node: Node, left: Node, right: Node | None,
                                        taint: Taint | None = None):
        """Report `el.innerHTML = <tainted>`. ``taint`` is the already-computed
        taint of the assigned value (assignment chains evaluate it once); when
        omitted, ``right`` is evaluated here."""
        sink = self._property_sink_for(left)
        if not sink:
            return
        if taint is None:
            if right is None:
                return
            taint = self._expr_taint(right)
        if taint.is_live_for(sink.vuln_class):
            desc = taint.origin_for(sink.vuln_class)
            self.findings.append(Finding(
                rule_id=f"taint.{sink.vuln_class.name.lower()}",
                vuln_class=sink.vuln_class,
                severity=sink.severity,
                file_path=self.file_relpath,
                line=self.pf.line_of(assign_node),
                column=self.pf.column_of(assign_node),
                message=sink.message,
                snippet=self.pf.snippet_of(assign_node),
                tainted_source=desc,
                sink=f"`{self._path(left)}`",
                cwe=sink.cwe,
            ))

    def _record_assignment(self, name_node: Node | None, value_node: Node | None, *, augmented: bool = False):
        """Update taint for `name = value` (or `name op= value` when augmented).

        A plain assignment replaces the variable's taint. An augmented one
        (`+=`, `||=`, `??=`, ...) combines old and new values, so it can add
        taint but never clears it: `s += "x"` keeps a tainted `s` tainted.
        """
        if name_node is None or name_node.type != "identifier" or value_node is None:
            return
        value = self._expr_taint(value_node)
        if augmented:
            self._taint_weak(self.pf.text(name_node), value)
        else:
            self._bind(self.pf.text(name_node), value)

    # -- binding primitives ----------------------------------------------
    # Every write to the taint state goes through these two methods, so the
    # storage (currently a flat per-scope name map) can be replaced by real
    # lexical bindings without touching the callers.

    def _bind(self, name: str, value: Taint):
        """Strong update for a *definite* sequential assignment: the variable
        now holds exactly this value. A sanitized or clean value replaces an
        earlier raw one (and vice versa) -- nothing is carried over."""
        if value.is_clean:
            self.taint.pop(name, None)
        else:
            self.taint[name] = value

    def _taint_weak(self, name: str, value: Taint):
        """Weak update (join): the variable may now hold the old value or the
        new one, or a combination (compound assignment `s += v`, a store into
        one field of an object). Live taint is never cleared by a sanitized
        or clean write; first origins are kept."""
        if value.is_clean:
            return
        self.taint[name] = labels.join(self.taint.get(name, CLEAN), value)

    # -- destructuring / stores -----------------------------------------------

    def _access_path(self, node: Node | None) -> str | None:
        """Dotted path of a pure identifier/member/subscript chain (`req`,
        `req.body`, `process.argv[2]`, `(req as any).body`, `req!`), or None if
        the chain contains anything else (a call, a literal, `this`, ...).
        Used to derive the virtual member path a destructured key reads, e.g.
        `{ query } = req` reads `req.query`. Calls are excluded so
        `req().query` is not a source. TS wrappers and parentheses are
        transparent (flatten_path skips them too)."""
        current = node
        while current is not None:
            t = current.type
            if t == "identifier":
                return self._path(node)
            if t in ("member_expression", "subscript_expression"):
                current = current.child_by_field_name("object")
            elif t in _TRANSPARENT_TYPES and current.named_children:
                current = current.named_children[0]
            else:
                return None
        return None

    def _store_root(self, target: Node) -> Node | None:
        """The root identifier written by a store such as `o.a[i].b = v` or
        `(o as any).x = v`, or None when the root isn't a plain variable
        (`this.x`, `f().x`)."""
        current = target
        while current is not None:
            t = current.type
            if t in ("member_expression", "subscript_expression"):
                current = current.child_by_field_name("object")
            elif t in _TRANSPARENT_TYPES:
                current = current.named_children[0] if current.named_children else None
            else:
                break
        if current is not None and current.type == "identifier":
            return current
        return None

    def _record_store(self, target: Node, value: Taint):
        """`o.x = v` / `o[k] = v`. Field-insensitive: a tainted store taints
        the whole root object `o` (weak update -- a safe store never clears
        it, since other fields may still hold tainted data).

        Exception: a store into a sink property (`el.innerHTML = v`) does not
        taint the receiver. The danger is reported at the sink itself; the
        element object does not become attacker-controlled data, and tainting
        it made every later read of `el.id` / `el.value` a false positive.

        A sanitized value is joined too, so the object carries its sanitized
        state; a live value already in the object stays live (join)."""
        if value.is_clean:
            return
        if self._property_sink_for(target) is not None:
            return
        root = self._store_root(target)
        if root is not None:
            self._taint_weak(self.pf.text(root), value)

    def _bind_pattern(self, pattern: Node, value_node: Node | None, *, taint: Taint | None = None):
        """Bind every name in a destructuring pattern from `value_node`.

        Field-insensitive: if the value is tainted, every bound name is
        tainted. Otherwise each property key extends the value's access path
        (`const { query } = req` reads `req.query`) and that virtual path is
        checked against the sources. Default values (`{ a = expr }`) add
        their own taint.

        Ordering follows JavaScript semantics: the value is evaluated once,
        before anything is bound (so swaps like `[a, b] = [b, a]` read the old
        values), then targets are bound left to right, and each default is
        evaluated only when its slot is reached -- so `{ a = x, b = a }` sees
        the *new* `a`. The worklist pops in document order (children are
        pushed in reverse), and binding happens at pop time.

        Iterative worklist: deeply nested patterns cannot exhaust Python's
        recursion limit.
        """
        if taint is None:
            if value_node is None:
                return
            taint = self._expr_taint(value_node)
        root_path = self._access_path(value_node) if value_node is not None else None

        # (pattern node, taint, access path or None)
        work: list[tuple[Node, Taint, str | None]] = [(pattern, taint, root_path)]

        def child_state(value: Taint, path: str | None, key: str | None) -> tuple[Taint, str | None]:
            """Taint of `<value>.<key>` given the taint of `<value>`
            (field-insensitive), plus the virtual source `<path>.<key>`."""
            child_path = f"{path}.{key}" if path is not None and key is not None else None
            if child_path is not None and value.live != labels.ALL_CLASSES:
                src = _match_source(child_path)
                if src:
                    value = labels.join(value, labels.source(f"{src.description} (`{child_path}`)"))
            return value, child_path

        while work:
            node, value, path = work.pop()
            t = node.type

            if t in ("identifier", "shorthand_property_identifier_pattern"):
                self._bind(self.pf.text(node), value)

            elif t == "object_pattern":
                for child in reversed(node.named_children):
                    if child.type == "shorthand_property_identifier_pattern":
                        work.append((child, *child_state(value, path, self.pf.text(child))))
                    elif child.type == "pair_pattern":
                        key_node = child.child_by_field_name("key")
                        value_pat = child.child_by_field_name("value")
                        if value_pat is None:
                            continue
                        key = self._pattern_key(key_node)
                        work.append((value_pat, *child_state(value, path, key)))
                    elif child.type == "object_assignment_pattern":
                        # `{ a = dflt }`: compute the slot's own state now (it
                        # depends only on the value), but defer the default to
                        # the generic branch below, so it is evaluated after
                        # earlier siblings are bound.
                        left = child.child_by_field_name("left")
                        if left is None:
                            continue
                        key = self.pf.text(left) if left.type == "shorthand_property_identifier_pattern" else None
                        work.append((child, *child_state(value, path, key)))
                    elif child.type == "rest_pattern" and child.named_children:
                        # `...rest` holds the remaining own properties of the value.
                        work.append((child.named_children[0], value, None))

            elif t == "array_pattern":
                # Elements of a tainted iterable are tainted. Index access adds no
                # path segment (`process.argv[2]` flattens to `process.argv`), so
                # elements keep the parent's access path.
                for child in reversed(node.named_children):
                    work.append((child, value, path))

            elif t == "rest_pattern" and node.named_children:
                work.append((node.named_children[0], value, path))

            elif t in ("assignment_pattern", "object_assignment_pattern"):
                left = node.child_by_field_name("left")
                if left is not None:
                    work.append((left, self._with_default(value, node.child_by_field_name("right")), path))

            elif t in ("member_expression", "subscript_expression"):
                # Assignment destructuring into a property: `({ a: o.p } = r)`.
                self._record_store(node, value)

            # Anything else (e.g. TS-only pattern wrappers) is left unbound.

    def _pattern_key(self, key_node: Node | None) -> str | None:
        """Property name of a pair_pattern key, usable as an access-path
        segment -- or None when it cannot be one.

        Only keys that are valid JavaScript identifier names extend the path:
        `{ 'query.x': v } = req` reads the single property named "query.x",
        not `req.query.x`, so joining it into a dotted path would fabricate a
        source. Numeric keys and computed keys (`[k]`) are excluded too.
        """
        if key_node is None:
            return None
        if key_node.type in ("property_identifier", "identifier"):
            return self.pf.text(key_node)
        if key_node.type == "string":
            frags = [c for c in key_node.named_children if c.type == "string_fragment"]
            if len(frags) == 1 and len(key_node.named_children) == 1:
                text = self.pf.text(frags[0])
                if _is_identifier_name(text):
                    return text
        return None

    def _with_default(self, value: Taint, default_node: Node | None) -> Taint:
        """Taint of a destructured slot with a default value: either may
        supply it, so the result is the join of both."""
        if default_node is None or value.live == labels.ALL_CLASSES:
            return value
        return labels.join(value, self._expr_taint(default_node))

    def _record_for_in(self, node: Node):
        """`for (left of right)` / `for (left in right)`: the loop variable
        holds an element (for-of) or a key (for-in) of `right`. Both are
        attacker-controlled when `right` is: keys of a parsed JSON body are
        chosen by the client just like its values."""
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return
        value = self._expr_taint(right)
        if not value.is_clean:
            op = node.child_by_field_name("operator")
            kind = "key" if op is not None and op.type == "in" else "element"
            value = labels.map_origins(value, lambda desc: f"{kind} of {desc}")
        if left.type == "identifier":
            self._bind(self.pf.text(left), value)
        elif left.type in ("member_expression", "subscript_expression"):
            self._record_store(left, value)
        else:
            # Element/key of `right`: no extra access-path segment applies.
            self._bind_pattern(left, None, taint=value)

    # -- assignments -------------------------------------------------------

    def _apply_assignment_chain(self, outer: Node):
        """Apply `t1 = t2 = ... = tn = value` (any link may be augmented,
        e.g. `a = b += v`) in linear time.

        The chain is collected down the right spine, the innermost value is
        evaluated exactly once, and the targets are written innermost-first
        (JavaScript evaluation order). Each link passes its own value
        outward: for `=` that is the incoming value; for `op=` it is the old
        target value combined with the incoming one. Inner links are recorded
        in `_applied_assignments` so the walker does not apply (and
        re-evaluate) them again when it reaches them.

        Evaluating each link's right-hand side separately -- as a naive
        per-node visit does -- re-walks the whole remaining chain at every
        link, which is quadratic on e.g. TypeScript's CommonJS output
        `exports.a = exports.b = ... = void 0;`.
        """
        links: list[Node] = []
        current: Node | None = outer
        while current is not None and current.type in _ASSIGNMENT_TYPES:
            self.eval_node_visits += 1
            links.append(current)
            right = current.child_by_field_name("right")
            while right is not None and right.type == "parenthesized_expression" and right.named_children:
                right = right.named_children[0]
            current = right
        value_node = current  # innermost right-hand side (None on parse errors)

        taint = self._expr_taint(value_node) if value_node is not None else CLEAN
        # Value node usable for destructuring access paths; only valid while
        # every link so far passed the value through unchanged (plain `=`).
        path_value: Node | None = value_node

        for link in reversed(links):
            if link is not outer:
                self._applied_assignments.add((link.start_byte, link.end_byte))
            left = link.child_by_field_name("left")
            augmented = link.type == "augmented_assignment_expression"
            if left is None:
                continue
            incoming = taint

            if left.type in ("member_expression", "subscript_expression"):
                self._check_property_assignment_sink(link, left, None, taint=incoming)
                self._record_store(left, incoming)
            elif left.type in ("object_pattern", "array_pattern"):
                self._bind_pattern(left, path_value, taint=incoming)
            elif left.type == "identifier":
                if augmented:
                    self._taint_weak(self.pf.text(left), incoming)  # old op new
                else:
                    self._bind(self.pf.text(left), incoming)       # definite replace

            if augmented:
                # `t op= v` evaluates to (old t) op v. The target has just
                # been joined with `incoming`, so reading it back gives that.
                if incoming.live != labels.ALL_CLASSES:
                    taint = labels.join(incoming, self._expr_taint(left))
                path_value = None

    # -- driver --------------------------------------------------------

    def analyze(self, scope_root: Node) -> list[Finding]:
        self._walk(scope_root)
        return self.findings

    def _visit(self, node: Node):
        t = node.type

        if t == "variable_declarator":
            name = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if name is not None and name.type in ("object_pattern", "array_pattern"):
                # `const { id } = req.query` / `const [a] = list`. Without an
                # initializer there is nothing to bind.
                if value is not None:
                    self._bind_pattern(name, value)
            else:
                self._record_assignment(name, value)

        elif t in _ASSIGNMENT_TYPES:
            # augmented_assignment_expression covers +=, -=, ||=, ??=, etc. (a
            # separate node type from plain `=` in the tree-sitter JS/TS grammar).
            if (node.start_byte, node.end_byte) in self._applied_assignments:
                return  # already applied as an inner link of an enclosing chain
            self._apply_assignment_chain(node)

        elif t == "for_in_statement":
            # Covers both `for...of` and `for...in` (the keyword is the
            # `operator` field). Visited before the loop body (pre-order), so
            # the binding is in place when the body is walked.
            self._record_for_in(node)

        elif t == "call_expression":
            self._check_call_sink(node)

        elif t == "new_expression":
            self._check_new_sink(node)

    def _walk(self, root: Node):
        """Pre-order, document-order traversal of one scope, skipping nested
        function scopes (they get their own analyzer pass). Iterative so deeply
        nested code cannot exhaust Python's recursion limit."""
        stack = [root]
        while stack:
            node = stack.pop()
            self._visit(node)
            stack.extend(reversed([c for c in node.children if c.type not in FUNCTION_NODE_TYPES]))


def collect_scope_roots(root: Node) -> list[Node]:
    """The module/program node plus every function-like node in the tree --
    one independent taint-tracking scope per entry."""
    scopes = [root]
    stack = [root]
    while stack:
        node = stack.pop()
        for child in node.children:
            if child.type in FUNCTION_NODE_TYPES:
                scopes.append(child)
            stack.append(child)
    return scopes


def analyze_file(pf: ParsedFile, file_relpath: str) -> list[Finding]:
    findings: list[Finding] = []
    path_cache: PathCache = {}  # shared by every scope of this file
    shadowed = find_shadowed_builtins(pf)  # one O(n) pass per file
    origins = resolve_origins(pf, _is_binding_or_assignment_target)  # once per file
    for scope_root in collect_scope_roots(pf.root):
        analyzer = FunctionTaintAnalyzer(pf, file_relpath, path_cache,
                                         shadowed_builtins=shadowed, origins=origins)
        findings.extend(analyzer.analyze(scope_root))
    return findings
