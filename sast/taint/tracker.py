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


def flatten_path(node: Node | None, pf: ParsedFile) -> str:
    """Turn a member-expression / identifier chain into a dotted string,
    e.g. `req.query.id` or `child_process.exec`."""
    if node is None:
        return ""
    t = node.type
    if t in ("identifier", "property_identifier"):
        return pf.text(node)
    if t == "member_expression":
        obj = flatten_path(node.child_by_field_name("object"), pf)
        prop_node = node.child_by_field_name("property")
        prop = pf.text(prop_node) if prop_node else ""
        return f"{obj}.{prop}" if obj else prop
    if t == "subscript_expression":
        return flatten_path(node.child_by_field_name("object"), pf)
    if t == "call_expression":
        return flatten_path(node.child_by_field_name("function"), pf)
    if t == "parenthesized_expression" and node.named_children:
        return flatten_path(node.named_children[0], pf)
    return pf.text(node)


def _match_source(path: str) -> SourceDef | None:
    for s in SOURCES:
        if path == s.pattern or path.startswith(s.pattern + "."):
            return s
    return None


def _match_call_sink(path: str) -> SinkDef | None:
    for s in SINKS:
        if s.is_property_assignment:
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

    def __init__(self, pf: ParsedFile, file_relpath: str):
        self.pf = pf
        self.file_relpath = file_relpath
        self.tainted: set[str] = set()
        self.taint_origin: dict[str, str] = {}
        self.findings: list[Finding] = []

    # -- taint evaluation -----------------------------------------------

    def _expr_is_tainted(self, node: Node | None) -> tuple[bool, str]:
        if node is None:
            return False, ""
        t = node.type

        if t == "identifier":
            name = self.pf.text(node)
            if name in self.tainted:
                return True, self.taint_origin.get(name, f"tainted variable `{name}`")
            return False, ""

        if t in ("member_expression", "subscript_expression"):
            path = flatten_path(node, self.pf)
            src = _match_source(path)
            if src:
                return True, f"{src.description} (`{path}`)"
            return self._expr_is_tainted(node.child_by_field_name("object"))

        if t == "call_expression":
            path = flatten_path(node, self.pf)
            src = _match_source(path)
            if src:
                return True, f"{src.description} (`{path}`)"
            callee_short = path.rsplit(".", 1)[-1] if path else ""
            args_node = node.child_by_field_name("arguments")
            if args_node:
                for arg in args_node.named_children:
                    tainted, desc = self._expr_is_tainted(arg)
                    if tainted:
                        if callee_short in _COERCION_CALLS:
                            # Coercing to a number/bool is treated as a taint
                            # boundary for injection-style bugs (still worth
                            # revisiting for e.g. prototype pollution).
                            return False, ""
                        return True, desc
            return False, ""

        if t == "binary_expression":
            lt, ld = self._expr_is_tainted(node.child_by_field_name("left"))
            if lt:
                return True, ld
            return self._expr_is_tainted(node.child_by_field_name("right"))

        if t == "template_string":
            for child in node.named_children:
                if child.type == "template_substitution" and child.named_children:
                    tainted, desc = self._expr_is_tainted(child.named_children[0])
                    if tainted:
                        return True, desc
            return False, ""

        if t == "parenthesized_expression":
            inner = node.named_children[0] if node.named_children else None
            return self._expr_is_tainted(inner)

        if t in ("string", "number", "true", "false", "null", "undefined", "regex"):
            return False, ""

        # Fallback for node types we don't special-case (ternaries, spreads,
        # arrays, objects, etc.): if ANY named child is tainted, propagate.
        for child in node.named_children:
            tainted, desc = self._expr_is_tainted(child)
            if tainted:
                return True, desc
        return False, ""

    # -- sink checks -------------------------------------------------------

    def _check_call_sink(self, node: Node):
        path = flatten_path(node, self.pf)
        sink = _match_call_sink(path)
        if not sink:
            return
        args_node = node.child_by_field_name("arguments")
        if not args_node:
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
                    sink=f"`{path}(...)`",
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
                sink=f"`{flatten_path(left, self.pf)}`",
                cwe=sink.cwe,
            ))

    def _record_assignment(self, name_node: Node | None, value_node: Node | None):
        if name_node is None or name_node.type != "identifier" or value_node is None:
            return
        name = self.pf.text(name_node)
        tainted, desc = self._expr_is_tainted(value_node)
        if tainted:
            self.tainted.add(name)
            self.taint_origin[name] = desc
        else:
            self.tainted.discard(name)
            self.taint_origin.pop(name, None)

    # -- driver --------------------------------------------------------

    def analyze(self, scope_root: Node) -> list[Finding]:
        self._walk(scope_root)
        return self.findings

    def _walk(self, node: Node):
        t = node.type

        if t == "variable_declarator":
            self._record_assignment(node.child_by_field_name("name"), node.child_by_field_name("value"))

        elif t in ("assignment_expression", "augmented_assignment_expression"):
            # augmented_assignment_expression covers +=, -=, etc. (a separate
            # node type from plain `=` in the tree-sitter JS/TS grammar).
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "member_expression":
                self._check_property_assignment_sink(node, left, right)
            else:
                self._record_assignment(left, right)

        elif t == "call_expression":
            self._check_call_sink(node)

        for child in node.children:
            if child.type in FUNCTION_NODE_TYPES:
                continue  # nested scopes get their own analyzer pass
            self._walk(child)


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
    for scope_root in collect_scope_roots(pf.root):
        analyzer = FunctionTaintAnalyzer(pf, file_relpath)
        findings.extend(analyzer.analyze(scope_root))
    return findings
