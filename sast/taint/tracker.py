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


_LITERAL_NODE_TYPES = {"string", "number", "true", "false", "null", "undefined", "regex"}


PathCache = dict[tuple[int, int, str], str]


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
        elif t == "parenthesized_expression" and current.named_children:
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
            t = current.type

            if t == "identifier":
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

    def _check_property_assignment_sink(self, assign_node: Node, left: Node, right: Node):
        prop_node = left.child_by_field_name("property")
        if prop_node is None:
            return
        prop_name = self.pf.text(prop_node)
        sink = _match_property_sink(prop_name)
        if not sink:
            return
        tainted, desc = self._expr_is_tainted(right)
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
        name = self.pf.text(name_node)
        tainted, desc = self._expr_is_tainted(value_node)
        if tainted:
            if not (augmented and name in self.tainted):  # keep the original origin
                self.taint_origin[name] = desc
            self.tainted.add(name)
        elif not augmented:
            self.tainted.discard(name)
            self.taint_origin.pop(name, None)

    # -- driver --------------------------------------------------------

    def analyze(self, scope_root: Node) -> list[Finding]:
        self._walk(scope_root)
        return self.findings

    def _visit(self, node: Node):
        t = node.type

        if t == "variable_declarator":
            self._record_assignment(node.child_by_field_name("name"), node.child_by_field_name("value"))

        elif t in ("assignment_expression", "augmented_assignment_expression"):
            # augmented_assignment_expression covers +=, -=, ||=, ??=, etc. (a
            # separate node type from plain `=` in the tree-sitter JS/TS grammar).
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "member_expression":
                self._check_property_assignment_sink(node, left, right)
            else:
                self._record_assignment(left, right, augmented=(t == "augmented_assignment_expression"))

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
