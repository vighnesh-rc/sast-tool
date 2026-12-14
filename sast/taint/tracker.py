"""A small, deliberately simple intraprocedural taint-tracking engine.

Design (see README for the full write-up of what this does and doesn't do):

  * Each function body (and the top-level module scope) is analyzed as its
    own independent "scope". We do NOT track taint across function calls
    (no interprocedural analysis) -- that keeps the engine tractable while
    still catching the classic "request data flows straight into a sink
    inside one handler" bug class, which is the overwhelming majority of
    real-world SAST findings in this space.
  * Within a scope we walk the AST in document order, maintaining a set of
    variable names currently considered tainted. Assignment re-evaluates
    taint (so re-assigning a tainted variable to a safe literal clears it).
  * Destructuring patterns, `for...of` / `for...in` loop variables and
    shorthand properties are bound like plain assignments. Objects are
    field-insensitive: a tainted store `o.x = v` taints all of `o` (weak
    update, never cleared by a later store).
  * Branches and loops are walked in source order without real control-flow
    modeling -- this can occasionally over- or under-approximate, which is
    the "basic" in "AST + basic taint tracking".
"""
from __future__ import annotations

from tree_sitter import Node

from sast.models import Finding
from sast.parser import ParsedFile
from sast.rules.sinks_sources import SINKS, SOURCES, SinkDef, SourceDef

FUNCTION_NODE_TYPES = {
    "function_declaration",
    "function",              # anonymous function expression
    "function_expression",
    "arrow_function",
    "method_definition",
    "generator_function",
    "generator_function_declaration",
}

_COERCION_CALLS = {"Number", "parseInt", "parseFloat", "Boolean"}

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


class FunctionTaintAnalyzer:
    """Runs one taint-tracking pass over a single function/module scope."""

    def __init__(self, pf: ParsedFile, file_relpath: str, path_cache: PathCache | None = None):
        self.pf = pf
        self.file_relpath = file_relpath
        self._path_cache: PathCache = path_cache if path_cache is not None else {}
        self.tainted: set[str] = set()
        self.taint_origin: dict[str, str] = {}
        self.findings: list[Finding] = []
        # Assignment nodes already applied as part of an enclosing chain
        # (`a = b = c = v`); the walker skips re-applying them.
        self._applied_assignments: set[tuple[int, int]] = set()
        # Work counter: expression nodes examined by `_expr_is_tainted` plus
        # assignment-chain links collected by `_apply_assignment_chain`. Lets
        # tests assert linear-time behaviour without wall-clock timing.
        self.eval_node_visits: int = 0

    # -- taint evaluation -----------------------------------------------

    def _path(self, node: Node | None) -> str:
        return flatten_path(node, self.pf, self._path_cache)

    def _expr_is_tainted(self, node: Node | None) -> tuple[bool, str]:
        """Return (is_tainted, description of the first taint origin found).

        Implemented as an explicit depth-first worklist rather than recursion
        so that deeply nested expressions (e.g. thousands of `+` operands in
        generated/minified code) cannot raise RecursionError. Children are
        pushed in reverse so they are visited left-to-right, which preserves
        the "first tainted operand wins" description of the old recursive
        version.
        """
        stack: list[Node] = [node] if node is not None else []
        while stack:
            current = stack.pop()
            self.eval_node_visits += 1
            t = current.type

            if t == "assignment_expression":
                # The value of `a = v` is `v`; the old value of `a` is
                # overwritten and must not contribute taint.
                right = current.child_by_field_name("right")
                if right is not None:
                    stack.append(right)
                continue

            if t in ("identifier", "shorthand_property_identifier"):
                # `shorthand_property_identifier` is the `url` in `{ url }`:
                # a read of the variable `url`, not just a property name.
                name = self.pf.text(current)
                if name in self.tainted:
                    return True, self.taint_origin.get(name, f"tainted variable `{name}`")
                continue

            if t in ("member_expression", "subscript_expression"):
                path = self._path(current)
                src = _match_source(path)
                if src:
                    return True, f"{src.description} (`{path}`)"
                obj = current.child_by_field_name("object")
                if obj is not None:
                    stack.append(obj)
                continue

            if t == "call_expression":
                path = self._path(current)
                src = _match_source(path)
                if src:
                    return True, f"{src.description} (`{path}`)"
                callee_short = path.rsplit(".", 1)[-1] if path else ""
                if callee_short in _COERCION_CALLS:
                    # Coercing to a number/bool is treated as a taint boundary
                    # for injection-style bugs (still worth revisiting for
                    # e.g. prototype pollution).
                    continue
                pending: list[Node] = []
                # A method call on a tainted receiver returns tainted data
                # (`s.trim()`, `s.toLowerCase()`, `s.split(",")`, ...).
                callee = current.child_by_field_name("function")
                if callee is not None and callee.type == "member_expression":
                    receiver = callee.child_by_field_name("object")
                    if receiver is not None:
                        pending.append(receiver)
                args_node = current.child_by_field_name("arguments")
                if args_node is not None:
                    pending.extend(args_node.named_children)
                stack.extend(reversed(pending))
                continue

            if t == "template_string":
                subs = [c.named_children[0] for c in current.named_children
                        if c.type == "template_substitution" and c.named_children]
                stack.extend(reversed(subs))
                continue

            if t in _LITERAL_NODE_TYPES:
                continue

            if t in FUNCTION_NODE_TYPES:
                # A function *value* is not tainted data just because its body
                # mentions a tainted variable (`setTimeout(() => log(x))`).
                # Its body is analyzed as its own scope.
                continue

            # binary_expression, parenthesized_expression and every node type
            # we don't special-case (ternaries, spreads, arrays, objects,
            # await, TS `as`/non-null, new, ...): propagate if ANY named child
            # is tainted.
            stack.extend(reversed(current.named_children))
        return False, ""

    # -- sink checks -------------------------------------------------------

    def _check_call_sink(self, node: Node):
        """`f(...)` call sinks."""
        path = self._path(node)
        sink = _match_call_sink(path)
        if sink:
            self._check_sink_arguments(node, sink, node.child_by_field_name("arguments"), f"`{path}(...)`")

    def _check_new_sink(self, node: Node):
        """`new F(...)` constructor sinks (e.g. `new Function(body)`)."""
        path = self._path(node.child_by_field_name("constructor"))
        sink = _match_call_sink(path, constructor=True)
        if sink:
            self._check_sink_arguments(node, sink, node.child_by_field_name("arguments"), f"`new {path}(...)`")

    def _check_sink_arguments(self, node: Node, sink: SinkDef, args_node: Node | None, sink_label: str):
        if args_node is None:
            return
        args = args_node.named_children
        indices = sink.arg_indices if sink.arg_indices else tuple(range(len(args)))
        for idx in indices:
            if idx >= len(args):
                continue
            tainted, desc = self._expr_is_tainted(args[idx])
            if tainted:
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

    def _property_sink_for(self, left: Node) -> SinkDef | None:
        """The property-assignment sink written by `left` (`el.innerHTML`), if any."""
        if left.type != "member_expression":
            return None
        prop_node = left.child_by_field_name("property")
        if prop_node is None:
            return None
        return _match_property_sink(self.pf.text(prop_node))

    def _check_property_assignment_sink(self, assign_node: Node, left: Node, right: Node | None,
                                        taint: tuple[bool, str] | None = None):
        """Report `el.innerHTML = <tainted>`. ``taint`` is the already-computed
        taint of the assigned value (assignment chains evaluate it once); when
        omitted, ``right`` is evaluated here."""
        sink = self._property_sink_for(left)
        if not sink:
            return
        if taint is None:
            if right is None:
                return
            taint = self._expr_is_tainted(right)
        tainted, desc = taint
        if tainted:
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
        tainted, desc = self._expr_is_tainted(value_node)
        if augmented:
            if tainted:
                self._taint_weak(self.pf.text(name_node), desc)
        else:
            self._bind(self.pf.text(name_node), tainted, desc)

    # -- binding primitives ----------------------------------------------
    # Every write to the taint state goes through these two methods, so the
    # storage (currently a flat per-scope name set) can be replaced by real
    # lexical bindings without touching the callers.

    def _bind(self, name: str, tainted: bool, desc: str):
        """Strong update: the variable now holds exactly this value."""
        if tainted:
            self.tainted.add(name)
            self.taint_origin[name] = desc
        else:
            self.tainted.discard(name)
            self.taint_origin.pop(name, None)

    def _taint_weak(self, name: str, desc: str):
        """Weak update: add taint but never clear it, keeping the first origin.
        Used for augmented assignment and for stores into part of an object."""
        if name not in self.tainted:
            self.taint_origin[name] = desc
        self.tainted.add(name)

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

    def _record_store(self, target: Node, value_tainted: bool, desc: str):
        """`o.x = v` / `o[k] = v`. Field-insensitive: a tainted store taints
        the whole root object `o` (weak update -- a safe store never clears
        it, since other fields may still hold tainted data).

        Exception: a store into a sink property (`el.innerHTML = v`) does not
        taint the receiver. The danger is reported at the sink itself; the
        element object does not become attacker-controlled data, and tainting
        it made every later read of `el.id` / `el.value` a false positive."""
        if not value_tainted:
            return
        if self._property_sink_for(target) is not None:
            return
        root = self._store_root(target)
        if root is not None:
            self._taint_weak(self.pf.text(root), desc)

    def _bind_pattern(self, pattern: Node, value_node: Node | None, *, tainted_desc: tuple[bool, str] | None = None):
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
        if tainted_desc is None:
            if value_node is None:
                return
            tainted_desc = self._expr_is_tainted(value_node)
        root_path = self._access_path(value_node) if value_node is not None else None

        # (pattern node, tainted, origin description, access path or None)
        work: list[tuple[Node, bool, str, str | None]] = [(pattern, *tainted_desc, root_path)]

        def child_state(tainted: bool, desc: str, path: str | None, key: str | None):
            """Taint of `<value>.<key>` given the taint of `<value>`."""
            child_path = f"{path}.{key}" if path is not None and key is not None else None
            if tainted:
                return True, desc, child_path
            if child_path is not None:
                src = _match_source(child_path)
                if src:
                    return True, f"{src.description} (`{child_path}`)", child_path
            return False, "", child_path

        while work:
            node, tainted, desc, path = work.pop()
            t = node.type

            if t in ("identifier", "shorthand_property_identifier_pattern"):
                self._bind(self.pf.text(node), tainted, desc)

            elif t == "object_pattern":
                for child in reversed(node.named_children):
                    if child.type == "shorthand_property_identifier_pattern":
                        work.append((child, *child_state(tainted, desc, path, self.pf.text(child))))
                    elif child.type == "pair_pattern":
                        key_node = child.child_by_field_name("key")
                        value_pat = child.child_by_field_name("value")
                        if value_pat is None:
                            continue
                        key = self._pattern_key(key_node)
                        work.append((value_pat, *child_state(tainted, desc, path, key)))
                    elif child.type == "object_assignment_pattern":
                        # `{ a = dflt }`: compute the slot's own state now (it
                        # depends only on the value), but defer the default to
                        # the generic branch below, so it is evaluated after
                        # earlier siblings are bound.
                        left = child.child_by_field_name("left")
                        if left is None:
                            continue
                        key = self.pf.text(left) if left.type == "shorthand_property_identifier_pattern" else None
                        work.append((child, *child_state(tainted, desc, path, key)))
                    elif child.type == "rest_pattern" and child.named_children:
                        # `...rest` holds the remaining own properties of the value.
                        work.append((child.named_children[0], tainted, desc, None))

            elif t == "array_pattern":
                # Elements of a tainted iterable are tainted. Index access adds no
                # path segment (`process.argv[2]` flattens to `process.argv`), so
                # elements keep the parent's access path.
                for child in reversed(node.named_children):
                    work.append((child, tainted, desc, path))

            elif t == "rest_pattern" and node.named_children:
                work.append((node.named_children[0], tainted, desc, path))

            elif t in ("assignment_pattern", "object_assignment_pattern"):
                left = node.child_by_field_name("left")
                if left is not None:
                    d_tainted, d_desc = self._with_default(tainted, desc, node.child_by_field_name("right"))
                    work.append((left, d_tainted, d_desc, path))

            elif t in ("member_expression", "subscript_expression"):
                # Assignment destructuring into a property: `({ a: o.p } = r)`.
                self._record_store(node, tainted, desc)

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

    def _with_default(self, tainted: bool, desc: str, default_node: Node | None) -> tuple[bool, str]:
        """Taint of a destructured slot with a default value: either may supply it."""
        if tainted or default_node is None:
            return tainted, desc
        return self._expr_is_tainted(default_node)

    def _record_for_in(self, node: Node):
        """`for (left of right)` / `for (left in right)`: the loop variable
        holds an element (for-of) or a key (for-in) of `right`. Both are
        attacker-controlled when `right` is: keys of a parsed JSON body are
        chosen by the client just like its values."""
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return
        tainted, desc = self._expr_is_tainted(right)
        if tainted:
            op = node.child_by_field_name("operator")
            kind = "key" if op is not None and op.type == "in" else "element"
            desc = f"{kind} of {desc}"
        if left.type == "identifier":
            self._bind(self.pf.text(left), tainted, desc)
        elif left.type in ("member_expression", "subscript_expression"):
            self._record_store(left, tainted, desc)
        else:
            # Element/key of `right`: no extra access-path segment applies.
            self._bind_pattern(left, None, tainted_desc=(tainted, desc))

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

        taint = self._expr_is_tainted(value_node) if value_node is not None else (False, "")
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
                self._record_store(left, *incoming)
            elif left.type in ("object_pattern", "array_pattern"):
                self._bind_pattern(left, path_value, tainted_desc=incoming)
            elif left.type == "identifier":
                if augmented:
                    if incoming[0]:
                        self._taint_weak(self.pf.text(left), incoming[1])
                else:
                    self._bind(self.pf.text(left), *incoming)

            if augmented:
                # `t op= v` evaluates to (old t) op v.
                if not incoming[0]:
                    taint = self._expr_is_tainted(left)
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
    for scope_root in collect_scope_roots(pf.root):
        analyzer = FunctionTaintAnalyzer(pf, file_relpath, path_cache)
        findings.extend(analyzer.analyze(scope_root))
    return findings
