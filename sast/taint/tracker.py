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
    FRAGMENT_CONSTANTS,
    FRAGMENT_GETTERS_WITHOUT_ARGS,
    FRAGMENT_METHOD_APPEND,
    FRAGMENT_METHOD_CONFIG,
    FRAGMENT_METHOD_EXECUTE,
    FRAGMENT_METHOD_SQL_TEXT,
    FRAGMENT_METHODS,
    FRAGMENT_TEXT_GETTERS,
    GLOBAL_OBJECT_NAMES,
    GUARDED_BUILTIN_NAMES,
    MODULE_FRAGMENT_BUILDERS,
    PRESERVING_FUNCTIONS,
    PRESERVING_METHODS,
    PROVENANCE_SINKS,
    QUERY_CONFIG_SHAPES,
    RADIX_RESTRICTED_METHODS,
    RAW_SQL_OBJECT_HELPERS,
    RAW_SQL_OBJECT_MEMBER,
    RAW_SQL_OBJECT_METHOD,
    SINKS,
    SOURCES,
    SQL_BOUND_KIND,
    SQL_FRAGMENT_BUILDERS,
    SQL_TAG_BUILDERS,
    FragmentSpec,
    ModuleFragmentBuilder,
    SinkDef,
    SourceDef,
    TagSpec,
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
_JOIN, _UNKNOWN_CALL, _COERCE, _PRESERVE_METHOD, _PRESERVE_FUNCTION, _SQL_FRAGMENT = range(6)

# `extra` marker on a _JOIN frame whose node does not pass a fragment object
# through unchanged (member reads, string conversion, containers, await):
# the `sql-bound` guarantee of a child does not survive it (P1 phase 2B-2a).
_STRIP_SQL = object()

# Node types whose value is one of their children *as is* (same object), so
# a fragment's `sql-bound` state is kept. Every other joined node strips it.
_SQL_BOUND_CARRIER_TYPES = {
    "parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression",
    "ternary_expression", "sequence_expression",
}

# Roles of the children of a _SQL_FRAGMENT frame (a recognised fragment
# builder such as knex.raw). See FunctionTaintAnalyzer._fragment_children.
_ROLE_OTHER = 0             # receiver / SQL text: unknown-call rule (restore)
_ROLE_BIND = 1              # plain value sent as a bound parameter
_ROLE_SPLICE_FRAGMENT = 2   # fragment of the same library: spliced as SQL
_ROLE_SPLICE_UNKNOWN = 3    # may be a fragment: treated as spliced (restore)
# Roles in a known fragment-method call (FRAGMENT_METHODS) on a fragment:
_ROLE_SELF = 4              # the receiver: the call returns it as is


def _fragment_method_index() -> dict[str, tuple[str, frozenset[str]]]:
    """method -> (category, fragment kinds that have it). A method name
    must mean the same category in every kind that lists it."""
    index: dict[str, tuple[str, frozenset[str]]] = {}
    for kind, methods in FRAGMENT_METHODS.items():
        for method, category in methods.items():
            old = index.get(method)
            if old is not None and old[0] != category:
                raise ValueError(f"fragment method {method!r} has two categories")
            index[method] = (category, (old[1] if old else frozenset()) | {kind})
    return index


_FRAGMENT_METHOD_INDEX = _fragment_method_index()

# Value kinds tracked per scope (P1 phase 2B-2a). A missing entry is UNKNOWN.
_PLAIN = "plain"            # provably not a library fragment object
_KIND_FROM_NODE = object()  # _bind_pattern default: classify the value node

# Arithmetic compound assignments always produce a primitive. The logical
# ones (`||=`, `&&=`, `??=`) may store the right-hand value itself.
_LOGICAL_ASSIGN_OPS = {"||=", "&&=", "??="}
_LOGICAL_BINARY_OPS = {"||", "&&", "??"}

# Library families with SQL template tags (P1 phase 2B-2b-1).
_TAG_FAMILIES = frozenset(spec.family for spec in SQL_TAG_BUILDERS.values())

# Library families whose objects can build fragments (entity "knex.instance"
# belongs to family "knex"), or that export a SQL template tag.
_FRAGMENT_FAMILIES = frozenset(entity.split(".")[0] for entity, _ in SQL_FRAGMENT_BUILDERS) | _TAG_FAMILIES

_ALL_TEXT_GETTERS: frozenset[str] = frozenset().union(*FRAGMENT_TEXT_GETTERS.values())

# P1 phase 2B-2b-2 (Prisma). The tag semantics of each fragment kind (for
# raw-SQL sinks that build a statement of that kind from a template).
_TAG_SPEC_BY_KIND: dict[str, TagSpec] = {spec.fragment_kind: spec for spec in SQL_TAG_BUILDERS.values()}
# Last path segment of every module fragment builder / constant: a cheap
# name check before the origin resolver is asked.
_MODULE_BUILDER_NAMES = frozenset(key[2][-1] for key in MODULE_FRAGMENT_BUILDERS)
_FRAGMENT_CONSTANT_NAMES = frozenset(key[2][-1] for key in FRAGMENT_CONSTANTS)
# Alias group of each fragment constant: one per constant and file (D19).
# Negative, so it never collides with an allocation site (a byte offset).
_CONSTANT_GROUPS: dict[tuple, int] = {key: -(i + 1) for i, key in enumerate(FRAGMENT_CONSTANTS)}
# Names of raw-SQL sinks with tag semantics (`$queryRaw`): a file that
# mentions one tracks value kinds even without a recognised import, so
# that their template substitutions can be classified (D15).
_TAG_SINK_NAMES: tuple[bytes, ...] = tuple(s.pattern.encode() for s in SINKS if s.tag_kind)

# Value kind of a raw-SQL object (RAW_SQL_OBJECT_HELPERS): a client that
# formats values into the SQL inserts it unescaped. Only assigned in files
# with a SQL template tag, where it decides whether a substitution is SQL
# text. Never a fragment kind: it does not take part in fragment methods,
# alias groups or mutation tracking.
_RAW_SQL_OBJECT = "raw-sql-object"

_ASSIGNMENT_TYPES = ("assignment_expression", "augmented_assignment_expression")


_LITERAL_NODE_TYPES = {"string", "number", "true", "false", "null", "undefined", "regex"}

# Alias-group info of a value (see FunctionTaintAnalyzer._group_info): the
# group of fragments it may be or contain (None: none), and whether it may
# itself be one of them.
_GroupInfo = tuple[int | None, bool]

# Expressions whose value is a primitive (or the query result, for `await`),
# never a fragment object: _group_info does not look inside them.
_GROUP_OPAQUE_PRIMITIVES = {"template_string", "unary_expression", "update_expression", "await_expression"}
# Children _group_info never needs to look at (not pushed at all).
_GROUP_SKIP_LEAVES = _LITERAL_NODE_TYPES | _GROUP_OPAQUE_PRIMITIVES | {"comment", "property_identifier"}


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
                 shadowed_builtins: frozenset[str] | None = None, origins: Origins | None = None,
                 tag_sinks_present: bool | None = None):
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
        # Value kinds (P1 phase 2B-2a): variable name -> _PLAIN or a fragment
        # kind (FragmentSpec.fragment_kind). Absent means UNKNOWN. Only kept
        # in files that import a library with fragment builders (the map is
        # needed only to classify bindings of a recognised builder call).
        self._kinds: dict[str, str] = {}
        # The file mentions a raw-SQL sink with tag semantics (`$queryRaw`,
        # P1 phase 2B-2b-2); computed once per file by analyze_file.
        if tag_sinks_present is None:
            tag_sinks_present = mentions_tag_sinks(pf)
        self._track_kinds: bool = bool(self._origins.families & _FRAGMENT_FAMILIES) or tag_sinks_present
        # The file imports a library with a SQL template tag (P1 phase
        # 2B-2b-1), or mentions a sink that builds a tagged statement
        # (P1 phase 2B-2b-2); implies _track_kinds.
        self._tags_present: bool = bool(self._origins.families & _TAG_FAMILIES) or tag_sinks_present
        # Work counter for kind classification (separate from
        # eval_node_visits so existing bounds are unaffected).
        self.kind_node_visits: int = 0
        # Fragment-builder calls written inline as a spliced binding of an
        # enclosing builder sink (see _check_spliced_bindings).
        self._spliced_calls: set[tuple[int, int]] = set()
        # Fragment alias groups (P1 phase 2B-2a). A fragment object is
        # mutable (Raw.wrap / Raw.set change its SQL), and several names may
        # refer to it (`const alias = r`), so a mutation through one name
        # must reach every other. One group per fragment-builder call site
        # (allocation-site abstraction), merged by union-find whenever a
        # value may combine several (`c ? r1 : r2`, `[r1, r2]`). Merging too
        # much only adds findings. See _group_info / _call_side_effects.
        #   _group_of: name -> group of fragments it may be or contain;
        #   _may_be:   names that may *be* a fragment (not just contain one);
        #   _group_added: root -> taint added to the group by mutations,
        #              joined lazily into every member's taint when read;
        #   _group_mutated: roots mutated at least once (members' kind
        #              knowledge is void: read as UNKNOWN).
        self._group_of: dict[str, int] = {}
        self._may_be: set[str] = set()
        self._uf: dict[int, int] = {}
        self._group_added: dict[int, Taint] = {}
        self._group_mutated: set[int] = set()
        # Call node -> (group, may be a fragment) already computed for it,
        # so a call nested in an expression is examined once (linear).
        self._group_memo: dict[tuple[int, int], tuple[int | None, bool]] = {}
        # Known fragment-method call -> kind of its value (see
        # _fragment_chain_kind). Valid only while the state `_kind` reads
        # does not change: every write to _kinds, _group_of or
        # _group_mutated and every union goes through _kind_state_changed.
        self._chain_kind_memo: dict[tuple[int, int], str | None] = {}
        # Value of each `append` call on a known fragment (P1 phase 2B-2b-1),
        # recorded when an evaluation finishes it. A nested append is part of
        # its enclosing append's argument, which _call_side_effects evaluates;
        # reusing the inner value when the walker reaches the inner call (and
        # evaluates *its* argument) keeps n nested appends linear instead of
        # quadratic. A node is only evaluated while its own statement is
        # processed, so the value is the one at that point of the program
        # (the call's runtime value, before the statement's later effects).
        self._append_memo: dict[tuple[int, int], Taint] = {}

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
        return self._eval_plan(plan)

    def _eval_plan(self, plan: list) -> Taint:
        """Evaluate a frame (see `_expr_taint`) and everything below it."""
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
            if len(frame) > 5:
                self._append_memo[frame[5]] = value     # an `append` call (see __init__)
            if not stack:
                return value
            parent = stack[-1]
            parent[3] = self._contribute(parent, parent[2] - 1, value)
        return CLEAN  # unreachable

    # A frame is [mode, children, next_child_index, accumulator, extra], plus
    # a memo key for `append` calls (see _append_memo).

    def _plan(self, node: Node):
        """A leaf `Taint`, or a new frame for a node whose value depends on
        its children."""
        t = node.type

        if t in ("identifier", "shorthand_property_identifier"):
            # `shorthand_property_identifier` is the `url` in `{ url }`:
            # a read of the variable `url`, not just a property name.
            name = self.pf.text(node)
            value = self.taint.get(name, CLEAN)
            if self._group_added:
                # Taint added by a mutation through another alias.
                g = self._group_of.get(name)
                added = self._group_added.get(self._find(g)) if g is not None else None
                if added is not None:
                    value = labels.join(value, added)
            return value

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
            # sanitized state). The index of a subscript is not data. A
            # property of a SQL fragment (`r.sql`, `r.bindings`) is not the
            # fragment, so its `sql-bound` guarantee is dropped (_STRIP_SQL).
            obj = node.child_by_field_name("object")
            if obj is None:
                return CLEAN
            if t == "member_expression" and self._tags_present:
                constant = self._fragment_constant(node)
                if constant is not None:
                    # `Prisma.empty`: a library object, clean -- unless it
                    # was changed through an alias (D19).
                    return self._group_added.get(self._find(constant[1]), CLEAN) if self._group_added else CLEAN
            if t == "member_expression" and self._is_fragment_text_getter(node, obj):
                # `statement.text`: the SQL text with placeholders -- never
                # the bound values -- so the fragment's taint as is.
                return [_JOIN, [obj], 0, CLEAN, None]
            return [_JOIN, [obj], 0, CLEAN, _STRIP_SQL]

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
            # String conversion: a fragment's bindings become plain text.
            return [_JOIN, subs, 0, CLEAN, _STRIP_SQL] if subs else CLEAN

        if t in _LITERAL_NODE_TYPES:
            return CLEAN

        if t == "object" and self._tags_present and self._has_raw_sql_member(node):
            # A raw-SQL object (`{ toSqlString: () => s }`) stands for the
            # text its toSqlString returns, so that function's body counts
            # as part of the value (every value it mentions: captured
            # variables are ever-tainted). Other members as usual.
            return [_JOIN, self._raw_object_children(node), 0, CLEAN, _STRIP_SQL]

        if t in FUNCTION_NODE_TYPES:
            # A function *value* is not tainted data just because its body
            # mentions a tainted variable (`setTimeout(() => log(x))`).
            # Its body is analyzed as its own scope.
            return CLEAN

        # binary_expression, parenthesized_expression and every node type we
        # don't special-case (ternaries, spreads, arrays, objects, await, TS
        # wrappers, compound assignment, ...): the value may be (or
        # contain) any child, so join them. Data movement keeps sanitization.
        # Only nodes whose value is a child object itself keep a fragment's
        # `sql-bound` state; operators, containers and `await` drop it.
        children = node.named_children
        if not children:
            return CLEAN
        return [_JOIN, children, 0, CLEAN, None if t in _SQL_BOUND_CARRIER_TYPES else _STRIP_SQL]

    def _plan_call(self, node: Node):
        path = self._path(node)
        src = _match_source(path)
        if src:
            return labels.source(f"{src.description} (`{path}`)")

        callee = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node is not None else []

        tag = self._tag_spec(node) if self._tags_present and args_node is not None \
            and args_node.type == "template_string" else None
        if tag is not None:
            # `` SQL`... ${v} ...` `` with an origin-verified tag: the literal
            # parts are SQL text written in the code (clean); every
            # substitution is a bound value (`sql-bound`: SQLI neutralized,
            # every other class live), except one that may be a raw-SQL
            # object, which a client may insert unescaped (SQL text) -- and,
            # for Prisma, one that is or may be a Prisma fragment (merged).
            return self._statement_plan(args_node, tag)

        builder = self._module_builder(node) if self._tags_present else None
        if builder is not None:
            # `Prisma.raw(text)` / `Prisma.join(values, sep, prefix, suffix)`:
            # a new fragment whose text arguments are SQL text (unknown-call
            # rule: restored) and whose values are classified like the tag's
            # substitutions.
            pairs = self._module_builder_children(builder, args)
            if not pairs:
                return CLEAN
            return [_SQL_FRAGMENT, [c for c, _ in pairs], 0, CLEAN, tuple(r for _, r in pairs)]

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
            spec = self._fragment_spec(receiver, method, args_node, args)
            if spec is not None:
                # `knex.raw(sql, bindings)` on a recognised instance: the
                # fragment carries its SQL text's taint (unknown-call rule),
                # plain bindings as `sql-bound` (SQLI neutralized, every
                # other class live), and spliced or possibly-spliced
                # bindings as they are. Otherwise an unknown call, as below.
                pairs = self._fragment_children(spec, receiver, args)
                if not pairs:
                    return CLEAN
                return [_SQL_FRAGMENT, [c for c, _ in pairs], 0, CLEAN, tuple(r for _, r in pairs)]
            fm = self._known_fragment_method(node) if method in _FRAGMENT_METHOD_INDEX else None
            if fm is not None and fm[0] != FRAGMENT_METHOD_EXECUTE:
                # `r.wrap('(', ')')` / `r.timeout(ms)` on a known fragment:
                # the value is r itself (its `sql-bound` state kept). wrap's
                # literal arguments are SQL text (unknown-call rule). A
                # config argument is a setting -- never SQL text, a binding
                # or result data -- so it is not part of the value at all.
                # then/catch/...: a Promise, the unknown-call rule below.
                if fm[0] == FRAGMENT_METHOD_SQL_TEXT:
                    return [_SQL_FRAGMENT, [fm[2], *fm[3]], 0, CLEAN, (_ROLE_SELF,) + (_ROLE_OTHER,) * len(fm[3])]
                if fm[0] == FRAGMENT_METHOD_APPEND:
                    # `q.append(x)` is q itself plus x: composed if x is a
                    # fragment of the same kind (its SQL text spliced, its
                    # values still bound), else raw SQL text (restored).
                    key = (node.start_byte, node.end_byte)
                    memo = self._append_memo.get(key)
                    if memo is not None:
                        return memo
                    return [_SQL_FRAGMENT, [fm[2], *fm[3]], 0, CLEAN,
                            (_ROLE_SELF,) + tuple(self._append_arg_role(a, fm[1]) for a in fm[3]), key]
                return [_SQL_FRAGMENT, [fm[2]], 0, CLEAN, (_ROLE_SELF,)]
            # A method call on a tainted receiver returns tainted data
            # (`s.trim()`, `s.split(",")`, ...): the receiver is joined like
            # an argument, and any sanitization it carried is lost.
            return [_UNKNOWN_CALL, children, 0, CLEAN, None] if children else CLEAN

        return [_UNKNOWN_CALL, args, 0, CLEAN, None] if args else CLEAN

    def _fragment_spec(self, receiver: Node | None, method: str,
                       args_node: Node | None, args: list[Node]) -> FragmentSpec | None:
        """The FragmentSpec when this call is a SQL-fragment builder
        (SQL_FRAGMENT_BUILDERS) on a receiver the origin resolver traces to
        the right package; None otherwise. Also None for a tagged call
        (`knex.raw`...``, no argument positions) and when a spread at or
        before the SQL position hides which argument is the SQL text."""
        if not any(m == method for _, m in SQL_FRAGMENT_BUILDERS):
            return None  # cheap name check first: most calls stop here
        if args_node is None or args_node.type != "arguments":
            return None
        entity = self._origins.entity_of(receiver)
        spec = SQL_FRAGMENT_BUILDERS.get((entity, method)) if entity is not None else None
        if spec is None or any(a.type == "spread_element" for a in args[:spec.text_index + 1]):
            return None
        return spec

    def _fragment_spec_of_call(self, call: Node) -> FragmentSpec | None:
        """`_fragment_spec` for a call_expression node."""
        callee = call.child_by_field_name("function")
        if callee is None or callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        if prop is None:
            return None
        method = self.pf.text(prop)
        if not any(m == method for _, m in SQL_FRAGMENT_BUILDERS):
            return None
        args_node = call.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node is not None else []  # as _plan_call
        return self._fragment_spec(callee.child_by_field_name("object"), method, args_node, args)

    # -- SQL template tags (P1 phase 2B-2b-1) ---------------------------------

    def _tag_spec(self, call: Node) -> TagSpec | None:
        """The TagSpec when `call` is a tagged template whose tag the origin
        resolver traces to a SQL tag builder (SQL_TAG_BUILDERS); None for
        any other call -- in particular a look-alike or unverified tag, and
        the tag called without a template (`SQL('...' + x)`)."""
        if not self._tags_present:
            return None
        args_node = call.child_by_field_name("arguments")
        if args_node is None or args_node.type != "template_string":
            return None
        value = self._origins.resolve(call.child_by_field_name("function"))
        return SQL_TAG_BUILDERS.get(value) if value is not None else None

    def _statement_plan(self, template: Node, tag: TagSpec):
        """Frame for the statement a tag builds from `template` (CLEAN when
        it has no substitutions)."""
        pairs = self._tag_children(template, tag)
        if not pairs:
            return CLEAN
        return [_SQL_FRAGMENT, [c for c, _ in pairs], 0, CLEAN, tuple(r for _, r in pairs)]

    def _tag_children(self, template: Node, tag: TagSpec) -> list[tuple[Node, int]]:
        """The substitutions of a verified tag's template with their roles
        (`_substitution_role`)."""
        pairs: list[tuple[Node, int]] = []
        for sub in template.named_children:
            if sub.type != "template_substitution":
                continue
            expr = next((c for c in sub.named_children if c.type != "comment"), None)
            if expr is None:
                continue
            pairs.append((expr, self._substitution_role(expr, tag)))
        return pairs

    def _substitution_role(self, expr: Node, tag: TagSpec) -> int:
        """Role of a value a tag stores (a substitution, or an element of
        `Prisma.join`'s values).

        sql-template-strings (D12): _ROLE_BIND -- the tag stores every value
        as a parameter, even an UNKNOWN one -- or _ROLE_SPLICE_UNKNOWN (SQL
        text, restored) for one that may be a raw-SQL object (U1).

        Prisma (`merges_own_fragments`, D14), in this order: a verified
        fragment of the tag's own kind is merged (_ROLE_SPLICE_FRAGMENT: its
        SQL-text taint as is, its values still bound); a possible raw-SQL
        object is SQL text (U1, conservative: the statement may go to mysql);
        a PLAIN value or a verified fragment of another library is bound
        (Prisma merges only its own `Sql` instances); anything else is
        UNKNOWN -- it may be a Prisma fragment -- and treated as SQL text."""
        if not tag.merges_own_fragments:
            return _ROLE_SPLICE_UNKNOWN if self._may_be_raw_sql_object(expr) else _ROLE_BIND
        kind = self._kind(expr)
        if kind == tag.fragment_kind:
            return _ROLE_SPLICE_FRAGMENT
        if self._may_be_raw_sql_object(expr):
            return _ROLE_SPLICE_UNKNOWN
        if kind is not None and kind != _RAW_SQL_OBJECT:
            return _ROLE_BIND               # PLAIN, or another library's fragment
        return _ROLE_SPLICE_UNKNOWN

    # -- module fragment builders and constants (P1 phase 2B-2b-2) -----------

    def _module_builder(self, call: Node) -> ModuleFragmentBuilder | None:
        """The ModuleFragmentBuilder when `call` is a plain call (not tagged,
        no spread argument) of a function the origin resolver traces to one
        (`Prisma.raw(...)`, `Prisma.join(...)`); None otherwise."""
        args_node = call.child_by_field_name("arguments")
        if args_node is None or args_node.type != "arguments":
            return None
        callee = call.child_by_field_name("function")
        if callee is None:
            return None
        inner = _unwrap_transparent(callee)
        if inner is None:
            return None
        if inner.type == "member_expression":
            prop = inner.child_by_field_name("property")
            if prop is None or self.pf.text(prop) not in _MODULE_BUILDER_NAMES:
                return None
        elif inner.type != "identifier":
            return None
        value = self._origins.resolve(callee)
        builder = MODULE_FRAGMENT_BUILDERS.get(value) if value is not None else None
        if builder is None or any(a.type == "spread_element" for a in args_node.named_children):
            return None
        return builder

    def _module_builder_children(self, builder: ModuleFragmentBuilder,
                                 args: list[Node]) -> list[tuple[Node, int]]:
        """Arguments of a module fragment builder with their roles: SQL text
        (_ROLE_OTHER: restored) from `text_from` on; the values list
        classified like the kind's tag substitutions (an array literal
        opened one level)."""
        tag = _TAG_SPEC_BY_KIND[builder.fragment_kind]
        pairs: list[tuple[Node, int]] = []
        args = [a for a in args if a.type != "comment"]
        for i, arg in enumerate(args):
            if i == builder.values_index:
                node = _unwrap_transparent(arg)
                elements = [arg]
                if node is not None and node.type == "array":
                    elements = []
                    for el in node.named_children:
                        if el.type == "comment":
                            continue
                        if el.type == "spread_element":
                            el = next((c for c in el.named_children if c.type != "comment"), None)
                            if el is None:
                                continue
                            # `...xs`: the elements of xs, classified as a whole
                        elements.append(el)
                for el in elements:
                    pairs.append((el, self._substitution_role(el, tag)))
            elif i >= builder.text_from:
                pairs.append((arg, _ROLE_OTHER))
        return pairs

    def _fragment_constant(self, member: Node) -> tuple[str, int] | None:
        """(kind, alias group) when `member` is a module fragment constant
        the origin resolver traces (`Prisma.empty`); None otherwise."""
        prop = member.child_by_field_name("property")
        if prop is None or prop.type != "property_identifier" \
                or self.pf.text(prop) not in _FRAGMENT_CONSTANT_NAMES:
            return None
        value = self._origins.resolve(member)
        kind = FRAGMENT_CONSTANTS.get(value) if value is not None else None
        if kind is None:
            return None
        g = _CONSTANT_GROUPS[value]
        self._uf.setdefault(g, g)
        return kind, g

    def _append_arg_role(self, arg: Node, kinds: frozenset[str]) -> int:
        """Role of an argument of a known `append`: a fragment of a kind that
        has `append` is composed (_ROLE_SPLICE_FRAGMENT); anything else --
        including an UNKNOWN value -- is concatenated as SQL text (_ROLE_OTHER)."""
        return _ROLE_SPLICE_FRAGMENT if self._kind(arg) in kinds else _ROLE_OTHER

    def _is_fragment_text_getter(self, member: Node, obj: Node) -> bool:
        """`obj.<p>` where `p` is a text getter (FRAGMENT_TEXT_GETTERS) of
        the kind `obj` is known to be (`_kind`; never by name alone)."""
        if not self._tags_present:
            return False
        prop = member.child_by_field_name("property")
        if prop is None or prop.type != "property_identifier":
            return False
        name = self.pf.text(prop)
        if name not in _ALL_TEXT_GETTERS:
            return False
        kind = self._kind(obj)
        return kind is not None and name in FRAGMENT_TEXT_GETTERS.get(kind, ())

    def _is_raw_sql_object_call(self, call: Node) -> bool:
        """`<receiver>.raw(...)` (any receiver) or a call of an
        origin-verified raw-SQL helper (`raw(x)` imported from mysql, mysql2
        or sqlstring). Tagged calls are not: raw() takes a string.

        Not a `.raw()` on a verified Knex instance (`_fragment_spec_of_call`):
        a Knex Raw has no `toSqlString`, so sqlstring / sql-escaper escape it
        as an ordinary object and pg JSON-encodes it -- never raw SQL text.
        Its bindings are walked by `_may_be_raw_sql_object` instead, because
        sqlstring escapes them one by one (a `mysql.raw` binding stays raw)."""
        args_node = call.child_by_field_name("arguments")
        if args_node is None or args_node.type != "arguments":
            return False
        callee = _unwrap_transparent(call.child_by_field_name("function"))
        if callee is None:
            return False
        if callee.type == "member_expression":
            prop = callee.child_by_field_name("property")
            if prop is not None and prop.type == "property_identifier" \
                    and self.pf.text(prop) == RAW_SQL_OBJECT_METHOD:
                # Not a verified Prisma.raw either: it returns a Prisma Sql
                # (no toSqlString). Its argument is walked instead.
                return self._fragment_spec_of_call(call) is None and self._module_builder(call) is None
        value = self._origins.resolve(callee)
        return value is not None and value in RAW_SQL_OBJECT_HELPERS

    def _member_key(self, member: Node) -> str | None:
        """The literal key of an object-literal member: `k`, `'k'`, `['k']`
        (pair, method, getter/setter) or a shorthand `k`; None for computed
        keys, spreads and anything else."""
        mt = member.type
        if mt == "shorthand_property_identifier":
            return self.pf.text(member)
        if mt not in ("pair", "method_definition"):
            return None
        key_node = member.child_by_field_name("key" if mt == "pair" else "name")
        if key_node is not None and key_node.type == "computed_property_name":
            key_node = next((c for c in key_node.named_children if c.type != "comment"), None)
        return self._plain_key(key_node)

    def _has_raw_sql_member(self, obj: Node) -> bool:
        """An object literal with a `toSqlString` member: a method, a pair
        (plain, quoted or literal computed key), a getter or a shorthand."""
        return any(self._member_key(m) == RAW_SQL_OBJECT_MEMBER for m in obj.named_children)

    def _raw_object_children(self, obj: Node) -> list[Node]:
        """Children of a raw-SQL object literal for taint: its members, with
        each `toSqlString` function replaced by the function's body."""
        out: list[Node] = []
        for member in obj.named_children:
            if member.type == "comment":
                continue
            fn = None
            if self._member_key(member) == RAW_SQL_OBJECT_MEMBER:
                if member.type == "method_definition":
                    fn = member
                elif member.type == "pair":
                    value = member.child_by_field_name("value")
                    if value is not None and value.type in FUNCTION_NODE_TYPES:
                        fn = value
            body = fn.child_by_field_name("body") if fn is not None else None
            out.append(body if body is not None else member)
        return out

    def _may_be_raw_sql_object(self, node: Node) -> bool:
        """Whether a tag substitution may be (or contain, as an array element
        or object value, which sqlstring escapes one by one) a raw-SQL
        object: a raw-helper call, an object literal with `toSqlString`, or a
        name assigned one (_RAW_SQL_OBJECT). Syntactic, through value
        positions only (wrappers, await, ternary branches, `||`/`&&`/`??`,
        the last sequence element, array elements, object values, the
        arguments of a verified Knex fragment call). Anything
        else -- an unknown call, a parameter, a member read -- is NOT taken
        for one (D12: the tag binds every value). Iterative; each node is
        examined at most once."""
        stack = [node]
        while stack:
            current = stack.pop()
            self.kind_node_visits += 1
            t = current.type
            if t in _TRANSPARENT_TYPES or t == "await_expression":
                inner = next((c for c in current.named_children if c.type != "comment"), None)
                if inner is not None:
                    stack.append(inner)
            elif t == "ternary_expression":
                for field in ("consequence", "alternative"):
                    branch = current.child_by_field_name(field)
                    if branch is not None:
                        stack.append(branch)
            elif t == "binary_expression":
                op = current.child_by_field_name("operator")
                if op is not None and op.type in _LOGICAL_BINARY_OPS:
                    stack.extend(c for c in (current.child_by_field_name("left"),
                                             current.child_by_field_name("right")) if c is not None)
            elif t == "sequence_expression":
                last = next((c for c in reversed(current.named_children) if c.type != "comment"), None)
                if last is not None:
                    stack.append(last)
            elif t == "array":
                for el in current.named_children:
                    if el.type == "spread_element":
                        el = next((c for c in el.named_children if c.type != "comment"), None)
                    if el is not None and el.type != "comment":
                        stack.append(el)
            elif t == "object":
                if self._has_raw_sql_member(current):
                    return True
                for member in current.named_children:
                    if member.type == "pair":
                        value = member.child_by_field_name("value")
                        if value is not None:
                            stack.append(value)
                    elif member.type == "shorthand_property_identifier":
                        stack.append(member)
                    elif member.type == "spread_element":
                        inner = next((c for c in member.named_children if c.type != "comment"), None)
                        if inner is not None:
                            stack.append(inner)
            elif t == "call_expression":
                if self._is_raw_sql_object_call(current):
                    return True
                if self._fragment_spec_of_call(current) is not None or self._module_builder(current) is not None:
                    # A verified Knex / Prisma fragment is escaped as an
                    # object, but sqlstring escapes its arrays (`bindings`;
                    # Prisma's `strings` / `values`) element by element: a
                    # raw object among the arguments stays raw.
                    args_node = current.child_by_field_name("arguments")
                    stack.extend(a for a in args_node.named_children if a.type != "comment")
            elif t in ("identifier", "shorthand_property_identifier"):
                if self._kinds.get(self.pf.text(current)) == _RAW_SQL_OBJECT:
                    return True
        return False

    def _fragment_method(self, call: Node) -> tuple[str, frozenset[str], Node, list[Node]] | None:
        """`<receiver>.<m>(args)` where `m` is a fragment method of known
        semantics (FRAGMENT_METHODS) used in its safe form: (category,
        fragment kinds that have `m`, receiver, arguments). Syntactic only --
        whether the receiver *is* such a fragment is for the caller to check.

        None for any other call, a tagged call, a getter form
        (`queryContext()`), and a sql-text method (`wrap`) unless every
        argument is literal SQL text written in the code: a `wrap` with any
        other argument stays a mutation of unknown effect."""
        if not self._track_kinds:
            return None
        callee = call.child_by_field_name("function")
        if callee is None or callee.type != "member_expression":
            return None
        prop = callee.child_by_field_name("property")
        if prop is None or prop.type != "property_identifier":
            return None
        method = self.pf.text(prop)
        entry = _FRAGMENT_METHOD_INDEX.get(method)
        if entry is None:
            return None
        args_node = call.child_by_field_name("arguments")
        receiver = callee.child_by_field_name("object")
        if args_node is None or args_node.type != "arguments" or receiver is None:
            return None
        args = [a for a in args_node.named_children if a.type != "comment"]
        category, kinds = entry
        if category == FRAGMENT_METHOD_CONFIG and not args and method in FRAGMENT_GETTERS_WITHOUT_ARGS:
            return None
        if category == FRAGMENT_METHOD_SQL_TEXT and not all(map(self._is_literal_sql_text, args)):
            return None
        return category, kinds, receiver, args

    @staticmethod
    def _is_literal_sql_text(node: Node) -> bool:
        """A string literal, a template string without substitutions, or
        `null` / `undefined` (Knex skips a falsy wrap part)."""
        node = _unwrap_transparent(node)
        if node is None:
            return False
        if node.type in ("string", "null", "undefined"):
            return True
        return node.type == "template_string" and not any(
            c.type == "template_substitution" for c in node.named_children)

    def _known_fragment_method(self, call: Node):
        """`_fragment_method` of `call` when its receiver is known (`_kind`)
        to be a fragment of a kind that has the method; None otherwise."""
        fm = self._fragment_method(call)
        if fm is None:
            return None
        receiver_kind = self._fragment_chain_kind(fm[2])
        if receiver_kind is None or receiver_kind == _PLAIN or receiver_kind not in fm[1]:
            return None
        return fm

    def _fragment_chain_base(self, node: Node | None) -> Node | None:
        """The receiver at the bottom of a chain of known fragment methods
        that return their receiver (`X.wrap('(', ')').timeout(1)` -> X);
        `node` itself (unwrapped) if it is not such a call."""
        current = _unwrap_transparent(node)
        while current is not None and current.type == "call_expression":
            self.kind_node_visits += 1
            fm = self._fragment_method(current)
            if fm is None or fm[0] == FRAGMENT_METHOD_EXECUTE:
                break
            current = _unwrap_transparent(fm[2])
        return current

    def _fragment_chain_kind(self, node: Node) -> str | None:
        """`_kind(node)`, computed once for a whole chain of known fragment
        methods (`r.wrap('(', ')').timeout(1).debug()`): every link's value
        kind is memoized, so planning each link of an n-link chain costs
        O(1) after the first instead of O(n) (quadratic overall)."""
        memo = self._chain_kind_memo
        chain: list[tuple[tuple[int, int], frozenset[str]]] = []   # outermost first
        current = _unwrap_transparent(node)
        while current is not None and current.type == "call_expression":
            self.kind_node_visits += 1
            key = (current.start_byte, current.end_byte)
            if key in memo:
                break
            fm = self._fragment_method(current)
            if fm is None or fm[0] == FRAGMENT_METHOD_EXECUTE:
                break
            chain.append((key, fm[1]))
            current = _unwrap_transparent(fm[2])
        if current is None:
            kind = None
        elif current.type == "call_expression" and (current.start_byte, current.end_byte) in memo:
            kind = memo[(current.start_byte, current.end_byte)]
        else:
            kind = self._kind(current)
        for key, kinds in reversed(chain):
            if kind is not None and kind != _PLAIN and kind not in kinds:
                kind = None
            memo[key] = kind
        return kind

    def _fragment_children(self, spec: FragmentSpec, receiver: Node | None,
                           args: list[Node]) -> list[tuple[Node, int]]:
        """Children of a fragment-builder call with their roles.

        The receiver and the SQL-text argument follow the unknown-call rule
        (_ROLE_OTHER). Every argument from `spec.bindings_from` on is a
        binding; an array or object literal (or a spread of an array literal)
        is opened one level so each element is classified on its own. A
        binding is _ROLE_BIND only when `_kind` proves it is a plain value,
        _ROLE_SPLICE_FRAGMENT when it is a fragment of the same kind, and
        _ROLE_SPLICE_UNKNOWN otherwise (possibly spliced: conservative)."""
        pairs: list[tuple[Node, int]] = []
        if receiver is not None:
            pairs.append((receiver, _ROLE_OTHER))
        if spec.text_index < len(args):
            pairs.append((args[spec.text_index], _ROLE_OTHER))
        for arg in args[spec.bindings_from:]:
            if arg.type == "comment":
                continue
            for child in self._binding_elements(arg):
                kind = self._kind(child)
                if kind == _PLAIN:
                    role = _ROLE_BIND
                elif kind == spec.fragment_kind:
                    role = _ROLE_SPLICE_FRAGMENT
                else:
                    role = _ROLE_SPLICE_UNKNOWN
                pairs.append((child, role))
        return pairs

    # -- value kinds (P1 phase 2B-2a) ---------------------------------------

    def _kind(self, node: Node | None) -> str | None:
        """What kind of value `node` evaluates to: _PLAIN (provably not a
        library fragment object), a fragment kind (an origin-verified builder
        call such as knex.raw, or a variable holding one), or None (UNKNOWN).

        Syntactic and conservative: anything not listed below is UNKNOWN --
        in particular every unknown call, `new`, tagged call, function,
        parameter and unbound name. Only value-identity positions (wrappers,
        `||`/`&&`/`??`, ternary branches, the last sequence element) can carry
        a fragment; inside a container, member read or `await` a fragment
        makes the value UNKNOWN. Iterative (explicit stack), stops at the
        first UNKNOWN, and never descends into calls' arguments or nested
        assignments, so each node is examined at most once per call."""
        if node is None:
            return None
        result: str | None = ""        # "" = no leaf seen yet
        # Fragment kinds allowed by the known fragment methods passed through
        # (`r.wrap('(', ')')` is `r` only if r's kind has `wrap`); None: any.
        allowed: frozenset[str] | None = None
        stack: list[tuple[Node, bool]] = [(node, True)]  # (node, fragment allowed here)

        def meet(kind: str | None) -> bool:
            """Join `kind` into the result; False once the result is UNKNOWN."""
            nonlocal result
            if kind is None or (result != "" and result != kind):
                result = None
                return False
            result = kind
            return True

        while stack:
            current, frag_ok = stack.pop()
            self.kind_node_visits += 1
            t = current.type
            if t in _TRANSPARENT_TYPES:
                inner = next((c for c in current.named_children if c.type != "comment"), None)
                if inner is None:
                    return None
                stack.append((inner, frag_ok))
            elif t == "await_expression":
                inner = next((c for c in current.named_children if c.type != "comment"), None)
                if inner is None:
                    return None
                stack.append((inner, False))   # awaiting a fragment runs it
            elif t in _LITERAL_NODE_TYPES or t in ("template_string", "unary_expression", "update_expression"):
                if not meet(_PLAIN):
                    return None
            elif t == "binary_expression":
                op = current.child_by_field_name("operator")
                if op is not None and op.type in _LOGICAL_BINARY_OPS:
                    left = current.child_by_field_name("left")
                    right = current.child_by_field_name("right")
                    if left is None or right is None:
                        return None
                    stack.append((right, frag_ok))
                    stack.append((left, frag_ok))
                elif not meet(_PLAIN):          # arithmetic, comparison, ...: a primitive
                    return None
            elif t == "ternary_expression":
                cons = current.child_by_field_name("consequence")
                alt = current.child_by_field_name("alternative")
                if cons is None or alt is None:
                    return None
                stack.append((alt, frag_ok))
                stack.append((cons, frag_ok))
            elif t == "sequence_expression":
                last = next((c for c in reversed(current.named_children) if c.type != "comment"), None)
                if last is None:
                    return None
                stack.append((last, frag_ok))
            elif t in ("identifier", "shorthand_property_identifier"):
                name = self.pf.text(current)
                kind = self._kinds.get(name)
                if kind is not None and kind != _PLAIN and not frag_ok:
                    kind = None
                if kind is not None and self._group_mutated and self._in_mutated_group(name):
                    kind = None                 # mutated through an alias
                if not meet(kind):
                    return None
            elif t in ("member_expression", "subscript_expression"):
                if _match_source(self._path(current)):
                    if not meet(_PLAIN):        # request data: JSON, never an object with methods
                        return None
                    continue
                constant = self._fragment_constant(current) \
                    if t == "member_expression" and self._tags_present else None
                if constant is not None:
                    # `Prisma.empty` (unless changed through an alias, D19).
                    kind = constant[0] if frag_ok and self._find(constant[1]) not in self._group_mutated else None
                    if not meet(kind):
                        return None
                    continue
                obj = current.child_by_field_name("object")
                if obj is None:
                    return None
                stack.append((obj, False))      # a property of a PLAIN value is PLAIN
            elif t == "array":
                if not meet(_PLAIN):
                    return None
                for el in current.named_children:
                    if el.type == "comment":
                        continue
                    if el.type == "spread_element":
                        el = next((c for c in el.named_children if c.type != "comment"), None)
                        if el is None:
                            return None
                    stack.append((el, False))
            elif t == "object":
                if self._tags_present and self._has_raw_sql_member(current):
                    # `{ toSqlString: () => s }`: a raw-SQL object, not data.
                    if not frag_ok or not meet(_RAW_SQL_OBJECT):
                        return None
                    continue
                if not meet(_PLAIN):
                    return None
                for member in current.named_children:
                    mt = member.type
                    if mt == "comment":
                        continue
                    if mt == "pair":
                        value = member.child_by_field_name("value")
                        if value is None:
                            return None
                        stack.append((value, False))
                    elif mt in ("shorthand_property_identifier", "spread_element"):
                        target = member if mt == "shorthand_property_identifier" else \
                            next((c for c in member.named_children if c.type != "comment"), None)
                        if target is None:
                            return None
                        stack.append((target, False))
                    else:
                        return None             # methods, getters, setters: not plain data
            elif t == "call_expression":
                fm = self._fragment_method(current)
                if fm is not None and fm[0] != FRAGMENT_METHOD_EXECUTE:
                    # `r.wrap('(', ')')`, `r.timeout(1000)`: returns r itself.
                    # (then/catch/... return a Promise: UNKNOWN, below.)
                    allowed = fm[1] if allowed is None else allowed & fm[1]
                    stack.append((fm[2], frag_ok))
                    continue
                kind = self._call_kind(current, stack)
                if kind == "":
                    continue                    # decided by the receiver just pushed
                if kind is None or (kind != _PLAIN and not frag_ok):
                    return None
                if not meet(kind):
                    return None
            else:
                # new, tagged templates (handled in _call_kind), functions,
                # classes, this, nested assignments, anything unsupported.
                return None
        if result and result != _PLAIN and allowed is not None and result not in allowed:
            return None
        return result or None

    def _call_kind(self, call: Node, stack: list) -> str | None:
        """Kind of a call for `_kind`: the fragment kind of an origin-verified
        builder; _PLAIN for a trusted built-in coercion / String(); for an
        inert built-in method (PRESERVING_METHODS) the receiver is pushed
        and "" returned (PLAIN iff the receiver is); None otherwise."""
        args_node = call.child_by_field_name("arguments")
        if args_node is None:
            return None
        if args_node.type != "arguments":
            # Tagged template: a verified SQL tag's fragment, else unknown.
            tag = self._tag_spec(call)
            return tag.fragment_kind if tag is not None else None
        spec = self._fragment_spec_of_call(call)
        if spec is not None:
            return spec.fragment_kind
        builder = self._module_builder(call) if self._tags_present else None
        if builder is not None:
            return builder.fragment_kind
        if self._tags_present and self._is_raw_sql_object_call(call):
            return _RAW_SQL_OBJECT
        callee = call.child_by_field_name("function")
        builtin = self._trusted_builtin_path(callee)
        if builtin is not None and (builtin in _COERCION_BY_PATH
                                    or any(builtin in fns for fns in PRESERVING_FUNCTIONS.values())):
            return _PLAIN                       # Number(), parseInt(), Boolean(), String(): primitives
        if callee is not None and callee.type == "member_expression":
            prop = callee.child_by_field_name("property")
            receiver = callee.child_by_field_name("object")
            if prop is not None and prop.type == "property_identifier" and receiver is not None \
                    and self.pf.text(prop) in _ALL_PRESERVING_METHODS:
                # A PLAIN value is a primitive or a literal/JSON container,
                # so its methods are the built-ins: `id.trim()`, `xs.join()`.
                stack.append((receiver, False))
                return ""
        return None

    def _set_kind(self, name: str, kind: str | None, group: _GroupInfo = (None, False)):
        """Definite write of `name`'s kind (None = UNKNOWN) and alias group
        (`_group_info` of the value; default: holds no fragment)."""
        if not self._track_kinds:
            return
        self._kind_state_changed()
        if kind is None:
            self._kinds.pop(name, None)
        else:
            self._kinds[name] = kind
        g, direct = group
        if g is None:
            self._group_of.pop(name, None)
        else:
            self._group_of[name] = g
        if direct and g is not None:
            self._may_be.add(name)
        else:
            self._may_be.discard(name)

    def _pop_kind(self, name: str):
        """`name`'s kind becomes UNKNOWN (its alias group is kept)."""
        if self._kinds.pop(name, None) is not None:
            self._kind_state_changed()

    def _kind_state_changed(self):
        """Called on every write to the state `_kind` reads (_kinds,
        _group_of, _group_mutated, union-find): memoized kinds are void."""
        if self._chain_kind_memo:
            self._chain_kind_memo.clear()

    def _kind_if_tracked(self, node: Node | None) -> str | None:
        return self._kind(node) if self._track_kinds else None

    # -- fragment alias groups (P1 phase 2B-2a) ------------------------------

    def _find(self, g: int) -> int:
        """Union-find root of group `g` (iterative, with path compression)."""
        uf = self._uf
        root = g
        while uf.get(root, root) != root:
            root = uf[root]
        while g != root:
            uf[g], g = root, uf[g]
        return root

    def _union(self, a: int | None, b: int | None) -> int | None:
        """Merge two groups (either may be None) and return the root of the
        result (None if both are None). Added taint and the mutated flag of
        the merged group are the union of both."""
        if a is None or b is None:
            other = a if b is None else b
            return self._find(other) if other is not None else None
        ra, rb = self._find(a), self._find(b)
        if ra == rb:
            return ra
        self._uf[rb] = ra
        self._kind_state_changed()
        added = self._group_added.pop(rb, None)
        if added is not None:
            self._group_added[ra] = labels.join(self._group_added.get(ra, CLEAN), added)
        if rb in self._group_mutated:
            self._group_mutated.discard(rb)
            self._group_mutated.add(ra)
        return ra

    def _in_mutated_group(self, name: str) -> bool:
        g = self._group_of.get(name)
        return g is not None and self._find(g) in self._group_mutated

    def _weak_group(self, name: str, group: _GroupInfo):
        """`name` may now also be (direct) or contain the fragments of
        `group`; what it held before is kept (weak update)."""
        g, direct = group
        if not self._track_kinds or g is None:
            return
        old = self._group_of.get(name)
        new = self._union(old, g)
        if new != old:
            self._group_of[name] = new
            self._kind_state_changed()
        if direct:
            self._may_be.add(name)

    def _group_info_if_tracked(self, node: Node | None) -> _GroupInfo:
        if not self._track_kinds or node is None:
            return (None, False)
        return self._group_info([node])

    def _group_info(self, nodes: list[Node]) -> _GroupInfo:
        """The alias group of the fragments the value(s) of `nodes` may be or
        contain, and whether a value may itself *be* such a fragment.

        Conservative and syntactic: every fragment-builder call and every
        name holding a group found in the expression counts, and all of them
        are merged into one group. A call or member read in a value position
        may return a fragment it can reach (`helper(r)`, `r.wrap(...)`
        returns `r`, `arr[0]`), so it "may be" one when any group is found;
        array/object literals only contain. Skipped: literals, operators that
        yield primitives, template strings, `await` (awaiting a thenable
        fragment yields the query result, never the fragment) and function
        bodies (closures are not tracked). Iterative; each call node is
        examined once overall (_group_memo), so the work is linear.

        Each call's memo entry is its *own* group (receiver and arguments
        only), built bottom-up: a call is closed after its children, and its
        group then joins the enclosing call's (or the result). A call
        written next to a fragment (`[r, knex('t').where(x)]`) is therefore
        not taken for that fragment when the walker reaches it later."""
        found: int | None = None
        direct = False
        opaque = False        # a call / member read / other in a value position
        frames: list[list] = []   # open calls: [memo key, own group so far]

        def add(g: int):
            nonlocal found
            if frames:
                frames[-1][1] = self._union(frames[-1][1], g)
            else:
                found = self._union(found, g)

        # (node, value position, closes a call frame)
        stack: list[tuple[Node, bool, bool]] = [(n, True, False) for n in nodes]
        while stack:
            current, value_pos, closing = stack.pop()
            if closing:
                key, own = frames.pop()
                own = self._find(own) if own is not None else None
                self._group_memo[key] = (own, own is not None)
                if own is not None:
                    add(own)
                continue
            self.kind_node_visits += 1
            t = current.type
            if t in FUNCTION_NODE_TYPES or t in _LITERAL_NODE_TYPES or t in _GROUP_OPAQUE_PRIMITIVES:
                continue
            if t == "comment":
                continue
            if t in ("identifier", "shorthand_property_identifier"):
                name = self.pf.text(current)
                g = self._group_of.get(name)
                if g is not None:
                    add(g)
                    if value_pos and name in self._may_be:
                        direct = True
                continue
            if t in _TRANSPARENT_TYPES or t == "sequence_expression":
                # The value is a child as is. (Non-final sequence elements
                # are kept too: harmless over-approximation.)
                stack.extend((c, value_pos, False) for c in current.named_children)
                continue
            if t == "binary_expression":
                op = current.child_by_field_name("operator")
                if op is not None and op.type in _LOGICAL_BINARY_OPS:
                    stack.extend((c, value_pos, False) for c in current.named_children)
                continue                                    # arithmetic / comparison: primitive
            if t == "ternary_expression":
                for field in ("consequence", "alternative"):
                    branch = current.child_by_field_name(field)
                    if branch is not None:
                        stack.append((branch, value_pos, False))
                continue
            if t == "assignment_expression":
                right = current.child_by_field_name("right")
                if right is not None:
                    stack.append((right, value_pos, False))
                continue
            if t == "call_expression":
                key = (current.start_byte, current.end_byte)
                memo = self._group_memo.get(key)
                if memo is not None:
                    g, d = memo
                    if g is not None:
                        add(g)
                        if value_pos and d:
                            direct = True
                    continue
                frames.append([key, None])
                stack.append((current, value_pos, True))    # closed after its children
                callee = current.child_by_field_name("function")
                args_node = current.child_by_field_name("arguments")
                tag = self._tag_spec(current) if args_node is not None \
                    and args_node.type == "template_string" else None
                copies = tag is not None or (self._tags_present and self._module_builder(current) is not None)
                if copies or self._fragment_spec_of_call(current) is not None:
                    site = current.start_byte               # allocation site
                    self._uf.setdefault(site, site)
                    add(site)
                    if value_pos:
                        direct = True
                elif callee is not None and callee.type == "member_expression":
                    # A method may return its receiver (`r.wrap(...)` is `r`).
                    receiver = callee.child_by_field_name("object")
                    if receiver is not None:
                        stack.append((receiver, False, False))
                    opaque = opaque or value_pos
                else:
                    # A plain call: its result may be any argument.
                    opaque = opaque or value_pos
                if args_node is not None and not copies:
                    # (A verified tag's substitutions are bound values copied
                    # into the statement: it never is or aliases them. So
                    # are a Prisma.raw / Prisma.join's arguments: text and
                    # merged fragments are copied, other values bound.)
                    children = [args_node] if args_node.type == "template_string" else args_node.named_children
                    stack.extend((c, False, False) for c in children if c.type not in _GROUP_SKIP_LEAVES)
                continue
            if t in ("member_expression", "subscript_expression"):
                constant = self._fragment_constant(current) \
                    if t == "member_expression" and self._tags_present else None
                if constant is not None:
                    add(constant[1])                        # `Prisma.empty` (D19)
                    if value_pos:
                        direct = True
                    continue
                # A part of a value holding fragments may be one of them. The
                # property name / index is not data that ends up in the value.
                obj = current.child_by_field_name("object")
                if obj is not None:
                    stack.append((obj, False, False))
                opaque = opaque or value_pos
                continue
            if t not in ("array", "object", "pair", "spread_element") and value_pos:
                opaque = True                           # containers contain, never are
            stack.extend((c, False, False) for c in current.named_children if c.type not in _GROUP_SKIP_LEAVES)
        if found is None:
            return (None, False)
        return (self._find(found), direct or opaque)

    def _call_side_effects(self, call: Node):
        """`x.m(args)` may mutate `x` in place (P1 phase 2B-2a):

          * a PLAIN `x` stays PLAIN only if every argument is PLAIN
            (`xs.push(knex.raw(...))` puts a fragment in a PLAIN array);
          * if `x` may be a fragment -- directly, through an alias, or as a
            part reached through a member read or call chain (`o.f.wrap()`,
            `r.wrap(a).wrap(b)`) -- and any argument is passed, its whole
            alias group is mutated: every member's kind becomes UNKNOWN and
            the arguments' taint (sanitization restored) is joined into every
            member. Knex's `raw.wrap(before, after)` adds raw SQL text to the
            fragment (and returns it). Argument-less methods (`toString()`,
            `toSQL()`) do not mutate;
          * a local container (`x` PLAIN, or already holding a fragment, and
            not itself a fragment) called with fragment arguments may store
            them (`list.push(r)`): `x` now contains their group.

        Exception: a fragment method of known semantics (FRAGMENT_METHODS)
        on a receiver known to be such a fragment keeps the group's kind.
        `r.wrap('(', ')')` (literal SQL text only) joins its arguments'
        taint as SQL text. A config method (`r.timeout(ms)`) joins nothing:
        a setting never becomes SQL text, a binding or result data.
        then/catch/finally/asCallback run the query and change nothing.
        sql-template-strings `q.append(x)` (P1 phase 2B-2b-1) has a known
        effect whatever `x` is: a same-kind statement is composed (taint
        joined as a spliced fragment), anything else is raw SQL text (taint
        joined, restored); the kind is kept."""
        callee = call.child_by_field_name("function")
        if callee is None or callee.type != "member_expression":
            return
        args_node = call.child_by_field_name("arguments")
        if args_node is None:
            return
        if args_node.type != "arguments":       # tagged: `x.m`...``
            args = [args_node]
        else:
            args = [a for a in args_node.named_children if a.type != "comment"]
        if not args:
            return
        receiver = _unwrap_transparent(callee.child_by_field_name("object"))
        if receiver is None:
            return
        name = self.pf.text(receiver) if receiver.type == "identifier" else None

        # Possible store of fragments into a local container.
        root = self._store_root(receiver)
        root_name = self.pf.text(root) if root is not None else None
        if root_name is not None and root_name not in self._may_be and (
                self._kinds.get(root_name) == _PLAIN or root_name in self._group_of):
            stored, _ = self._group_info(args)
            if stored is not None:
                self._weak_group(root_name, (stored, False))

        # PLAIN receiver: stays PLAIN only for PLAIN arguments.
        if name is not None and self._kinds.get(name) == _PLAIN:
            if any(self._kind(a) != _PLAIN for a in args):
                self._pop_kind(name)
            return

        if name is not None:
            g = self._group_of.get(name)
            target = g if g is not None and name in self._may_be else None
        else:
            g, may_be = self._group_info([receiver])
            target = g if may_be else None
        fragment_name = name is not None and self._kinds.get(name) not in (None, _PLAIN, _RAW_SQL_OBJECT)
        if target is None and not fragment_name:
            return
        fm = self._known_fragment_method(call)
        if fm is not None:
            added = CLEAN
            if fm[0] == FRAGMENT_METHOD_APPEND:
                # Known effect: a same-kind fragment is composed (its SQL
                # text and bound values join the receiver's); anything else
                # becomes raw SQL text of the receiver. The kind is kept.
                for a in fm[3]:
                    value = self._expr_taint(a)
                    if self._append_arg_role(a, fm[1]) == _ROLE_SPLICE_FRAGMENT:
                        added = labels.join(added, labels.keep_only_kind(value, SQL_BOUND_KIND))
                    else:
                        added = labels.join(added, labels.restore(value))
            elif fm[0] != FRAGMENT_METHOD_SQL_TEXT:
                return                          # a setting / runs the query: no change
            else:
                for a in fm[3]:
                    added = labels.join(added, labels.restore(self._expr_taint(a)))
            if fragment_name:
                self._taint_weak(name, added)
            if target is not None:
                self._add_group_taint(target, added)
            return
        added = CLEAN
        for a in args:
            added = labels.join(added, labels.restore(self._expr_taint(a)))
        if fragment_name:
            # A fragment-kind receiver is also updated directly (its own
            # entry, as before alias groups); the group below covers every
            # alias.
            self._pop_kind(name)
            self._taint_weak(name, added)
        if target is not None:
            self._mutate_group(target, added)

    def _add_group_taint(self, g: int, added: Taint):
        """`added` reaches every member of group `g` (lazily, when read);
        the members' kind is kept -- the fragments were not replaced or
        changed in an unknown way."""
        if not added.is_clean:
            root = self._find(g)
            self._group_added[root] = labels.join(self._group_added.get(root, CLEAN), added)

    def _mutate_group(self, g: int, added: Taint):
        """The fragments of group `g` may have been changed in place: every
        member's kind is void and `added` reaches every member's taint
        (both applied lazily, when a member is read)."""
        root = self._find(g)
        if root not in self._group_mutated:
            self._group_mutated.add(root)
            self._kind_state_changed()
        if not added.is_clean:
            self._group_added[root] = labels.join(self._group_added.get(root, CLEAN), added)

    @staticmethod
    def _join_kinds(a: str | None, b: str | None) -> str | None:
        return a if a is not None and a == b else None

    @staticmethod
    def _binding_elements(arg: Node) -> list[Node]:
        """The values one bindings argument supplies: the elements of an array
        literal, the property values of an object literal, the elements of a
        spread array literal; otherwise the argument itself. An object with
        anything but plain `key: value` / shorthand / spread members (methods,
        getters, setters) is kept whole, so `_kind` classifies it UNKNOWN."""
        node = _unwrap_transparent(arg)
        if node is not None and node.type == "spread_element":
            inner = _unwrap_transparent(next((c for c in node.named_children if c.type != "comment"), None))
            if inner is None:
                return [arg]
            node = inner
            if node.type != "array":
                return [node]
        if node is None:
            return [arg]
        if node.type == "array":
            out = []
            for el in node.named_children:
                if el.type == "comment":
                    continue
                if el.type == "spread_element":
                    inner = next((c for c in el.named_children if c.type != "comment"), None)
                    out.append(inner if inner is not None else el)
                else:
                    out.append(el)
            return out
        if node.type == "object":
            out = []
            for member in node.named_children:
                t = member.type
                if t == "comment":
                    continue
                if t == "pair":
                    value = member.child_by_field_name("value")
                    if value is None:
                        return [arg]
                    out.append(value)
                elif t == "shorthand_property_identifier":
                    out.append(member)
                elif t == "spread_element":
                    inner = next((c for c in member.named_children if c.type != "comment"), None)
                    if inner is None:
                        return [arg]
                    out.append(inner)
                else:
                    return [arg]  # method, getter, setter, ...: classify whole (UNKNOWN)
            return out
        return [arg]

    def _contribute(self, frame: list, child_index: int, value: Taint) -> Taint:
        """Fold one child's value into the frame's accumulator."""
        mode, acc = frame[0], frame[3]
        if value.is_clean:
            return acc
        if mode == _JOIN:
            if frame[4] is _STRIP_SQL and value.sanitized:
                value = labels.drop_kind(value, SQL_BOUND_KIND)
            return labels.join(acc, value)
        if mode == _SQL_FRAGMENT:
            role = frame[4][child_index]
            if role == _ROLE_BIND:
                return labels.join(acc, labels.bind_sql(value))
            if role == _ROLE_SPLICE_FRAGMENT:
                # Spliced as SQL: its own text taint applies as is, and its
                # bindings stay bound. Nothing else survives.
                return labels.join(acc, labels.keep_only_kind(value, SQL_BOUND_KIND))
            if role == _ROLE_SELF:
                return labels.join(acc, value)          # the same object, as is
            return labels.join(acc, labels.restore(value))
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
            label = f"`{path}(...)`"
            found = self._check_sink_arguments(node, sink, node.child_by_field_name("arguments"), label)
            if not found and sink.vuln_class == VulnClass.SQLI:
                self._check_spliced_bindings(node, sink, label)

    def _check_spliced_bindings(self, node: Node, sink: SinkDef, sink_label: str):
        """A SQL sink that is also an origin-verified fragment builder
        (`knex.raw(sql, bindings)`): bindings the library may splice into the
        SQL -- fragments, and anything not provably a plain value -- are
        checked for SQLI like the SQL text. Plain bindings are bound
        parameters and are never checked here."""
        spec = self._fragment_spec_of_call(node)
        if spec is None:
            return
        callee = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node is not None else []
        receiver = callee.child_by_field_name("object") if callee is not None else None
        if (node.start_byte, node.end_byte) in self._spliced_calls and spec.text_index < len(args):
            # This call is written inline as a binding of an enclosing
            # builder, which splices it: its SQL text counts as spliced SQL
            # text, with phase 2A sanitization restored (unknown-call rule).
            value = labels.restore(self._expr_taint(args[spec.text_index]))
            if value.is_live_for(sink.vuln_class):
                self._report(node, sink, value, sink_label)
                return
        for child, role in self._fragment_children(spec, receiver, args):
            if role == _ROLE_SPLICE_FRAGMENT:
                inner = self._fragment_chain_base(child)
                if inner is not None and inner.type == "call_expression" \
                        and self._fragment_spec_of_call(inner) is not None:
                    # An inline builder call, possibly behind known fragment
                    # methods (`knex.raw(...).wrap('(', ')')`: literal SQL
                    # text, or settings that never become SQL): the walker
                    # visits it next and checks it there (above), so it is
                    # not evaluated here -- re-evaluating each nested level
                    # from every enclosing one would be quadratic in the
                    # nesting depth.
                    self._spliced_calls.add((inner.start_byte, inner.end_byte))
                    continue
                value = labels.keep_only_kind(self._expr_taint(child), SQL_BOUND_KIND)
            elif role == _ROLE_SPLICE_UNKNOWN:
                value = labels.restore(self._expr_taint(child))
            else:
                continue
            if value.is_live_for(sink.vuln_class):
                self._report(node, sink, value, sink_label)
                return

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

    def _check_sink_arguments(self, node: Node, sink: SinkDef, args_node: Node | None, sink_label: str) -> bool:
        """Check the sink's argument positions; True if a finding was added."""
        if args_node is None:
            return False
        if args_node.type == "template_string":
            if sink.tag_kind is not None and self._track_kinds:
                # `` prisma.$queryRaw`...${v}` `` (D15): the method builds the
                # statement with its tag's semantics -- PLAIN values bound,
                # Prisma fragments merged, anything else SQL text.
                plan = self._statement_plan(args_node, _TAG_SPEC_BY_KIND[sink.tag_kind])
                value = plan if type(plan) is Taint else self._eval_plan(plan)
                if value.is_live_for(sink.vuln_class):
                    self._report(node, sink, value, sink_label)
                    return True
                return False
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
            if text_node is not None:
                # The config's SQL text is used as a string: a fragment's
                # `sql-bound` guarantee does not apply to it.
                value = labels.drop_kind(self._expr_taint(text_node), SQL_BOUND_KIND)
            else:
                value = self._expr_taint(args[idx])
                if sink.tag_kind is not None and value.sanitized \
                        and self._kind_if_tracked(args[idx]) != sink.tag_kind:
                    # `prisma.$queryRaw(x)` (D16): only a verified Prisma
                    # fragment is trusted. Prisma duck-types anything with
                    # `sql` / `raw` (`req.body`, another library's statement,
                    # an UNKNOWN value), so its SQL text is checked as is.
                    value = labels.drop_kind(value, SQL_BOUND_KIND)
            if value.is_live_for(sink.vuln_class):
                self._report(node, sink, value, sink_label)
                return True
        return False

    def _report(self, node: Node, sink: SinkDef, value: Taint, sink_label: str):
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
        name = self.pf.text(name_node)
        if augmented:
            self._taint_weak(name, value)
            self._pop_kind(name)
            self._weak_group(name, self._group_info_if_tracked(value_node))
        else:
            self._bind(name, value)
            self._set_kind(name, self._kind_if_tracked(value_node), self._group_info_if_tracked(value_node))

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

    def _record_store(self, target: Node, value: Taint, kind: str | None = None,
                      group: _GroupInfo = (None, False)):
        """`o.x = v` / `o[k] = v`. Field-insensitive: a tainted store taints
        the whole root object `o` (weak update -- a safe store never clears
        it, since other fields may still hold tainted data).

        Exception: a store into a sink property (`el.innerHTML = v`) does not
        taint the receiver. The danger is reported at the sink itself; the
        element object does not become attacker-controlled data, and tainting
        it made every later read of `el.id` / `el.value` a false positive.

        A sanitized value is joined too, so the object carries its sanitized
        state; a live value already in the object stays live (join). The
        object is not a fragment, so a stored fragment's `sql-bound` state is
        dropped.

        `kind` is the stored value's kind (P1 phase 2B-2a): the root keeps a
        PLAIN kind only if the stored value is PLAIN too; any other store --
        including into a fragment -- makes the root UNKNOWN. This happens
        before the early returns, so a clean store still invalidates it.

        Alias groups: a store into a fragment (`alias.sql = v`, the root may
        be a fragment) or into a part that may be one (`o.f.sql = v`, the
        root may contain one) mutates the fragment's whole alias group, like
        a mutating method call (see _call_side_effects); so does a store into
        any other object expression that may be one (`keep(r).sql = v`,
        `(c ? r : s).sql = v`). The root then also contains the stored
        value's group (`o.f = r`)."""
        root = self._store_root(target)
        if self._track_kinds and root is not None:
            name = self.pf.text(root)
            g = self._group_of.get(name)
            if g is not None:
                obj = _unwrap_transparent(target.child_by_field_name("object"))
                if name in self._may_be or obj is None or obj.type != "identifier":
                    self._mutate_group(g, labels.restore(value))
            elif self._tags_present:
                # The root holds no fragment, but the object written may
                # still be one reached through it (`Prisma.empty.strings[0]
                # = v`: a shared constant, D19).
                obj = target.child_by_field_name("object")
                og, may_be = self._group_info([obj]) if obj is not None else (None, False)
                if og is not None and may_be:
                    self._mutate_group(og, labels.restore(value))
            if not (kind == _PLAIN and self._kinds.get(name) == _PLAIN):
                self._pop_kind(name)
            self._weak_group(name, (group[0], False))
        elif self._track_kinds:
            obj = target.child_by_field_name("object")
            g, may_be = self._group_info([obj]) if obj is not None else (None, False)
            if g is not None and may_be:
                self._mutate_group(g, labels.restore(value))
        if value.is_clean:
            return
        if self._property_sink_for(target) is not None:
            return
        if root is not None:
            self._taint_weak(self.pf.text(root), labels.drop_kind(value, SQL_BOUND_KIND))

    def _bind_pattern(self, pattern: Node, value_node: Node | None, *, taint: Taint | None = None,
                      kind: str | None | object = _KIND_FROM_NODE, group: _GroupInfo | None = None):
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
        # Every name bound here is a *part* of the value (a property, an
        # element, the rest), never a fragment object itself.
        taint = labels.drop_kind(taint, SQL_BOUND_KIND)
        # Kind (P1 phase 2B-2a): parts of a PLAIN value are PLAIN; parts of
        # anything else are UNKNOWN.
        if kind is _KIND_FROM_NODE:
            kind = self._kind_if_tracked(value_node)
        part_kind = _PLAIN if kind == _PLAIN else None
        # Alias group: any part of a value that is or contains fragments may
        # be one of them (field-insensitive).
        if group is None:
            group = self._group_info_if_tracked(value_node)
        part_group: _GroupInfo = (group[0], group[0] is not None)

        # (pattern node, taint, access path or None, kind, alias group)
        work: list[tuple[Node, Taint, str | None, str | None, _GroupInfo]] = [
            (pattern, taint, root_path, part_kind, part_group)]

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
            node, value, path, slot_kind, slot_group = work.pop()
            t = node.type

            if t in ("identifier", "shorthand_property_identifier_pattern"):
                self._bind(self.pf.text(node), value)
                self._set_kind(self.pf.text(node), slot_kind, slot_group)

            elif t == "object_pattern":
                for child in reversed(node.named_children):
                    if child.type == "shorthand_property_identifier_pattern":
                        work.append((child, *child_state(value, path, self.pf.text(child)), slot_kind, slot_group))
                    elif child.type == "pair_pattern":
                        key_node = child.child_by_field_name("key")
                        value_pat = child.child_by_field_name("value")
                        if value_pat is None:
                            continue
                        key = self._pattern_key(key_node)
                        work.append((value_pat, *child_state(value, path, key), slot_kind, slot_group))
                    elif child.type == "object_assignment_pattern":
                        # `{ a = dflt }`: compute the slot's own state now (it
                        # depends only on the value), but defer the default to
                        # the generic branch below, so it is evaluated after
                        # earlier siblings are bound.
                        left = child.child_by_field_name("left")
                        if left is None:
                            continue
                        key = self.pf.text(left) if left.type == "shorthand_property_identifier_pattern" else None
                        work.append((child, *child_state(value, path, key), slot_kind, slot_group))
                    elif child.type == "rest_pattern" and child.named_children:
                        # `...rest` holds the remaining own properties of the value.
                        work.append((child.named_children[0], value, None, slot_kind, slot_group))

            elif t == "array_pattern":
                # Elements of a tainted iterable are tainted. Index access adds no
                # path segment (`process.argv[2]` flattens to `process.argv`), so
                # elements keep the parent's access path.
                for child in reversed(node.named_children):
                    work.append((child, value, path, slot_kind, slot_group))

            elif t == "rest_pattern" and node.named_children:
                work.append((node.named_children[0], value, path, slot_kind, slot_group))

            elif t in ("assignment_pattern", "object_assignment_pattern"):
                left = node.child_by_field_name("left")
                if left is not None:
                    default = node.child_by_field_name("right")
                    default_kind = self._kind_if_tracked(default) if default is not None else slot_kind
                    dg, dd = self._group_info_if_tracked(default)
                    default_group = (self._union(slot_group[0], dg), slot_group[1] or dd)
                    work.append((left, self._with_default(value, default), path,
                                 self._join_kinds(slot_kind, default_kind), default_group))

            elif t in ("member_expression", "subscript_expression"):
                # Assignment destructuring into a property: `({ a: o.p } = r)`.
                self._record_store(node, value, slot_kind, slot_group)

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
        op = node.child_by_field_name("operator")
        is_in = op is not None and op.type == "in"
        if not value.is_clean:
            kind = "key" if is_in else "element"
            value = labels.map_origins(value, lambda desc: f"{kind} of {desc}")
        # A key or element is not the iterated object: `sql-bound` is dropped.
        value = labels.drop_kind(value, SQL_BOUND_KIND)
        # Keys are strings; elements of a PLAIN value are PLAIN.
        # An element of a value holding fragments may be one of them.
        if is_in:
            item_kind: str | None = _PLAIN
            item_group: _GroupInfo = (None, False)
        else:
            item_kind = _PLAIN if self._kind_if_tracked(right) == _PLAIN else None
            g, _ = self._group_info_if_tracked(right)
            item_group = (g, g is not None)
        if left.type == "identifier":
            self._bind(self.pf.text(left), value)
            self._set_kind(self.pf.text(left), item_kind, item_group)
        elif left.type in ("member_expression", "subscript_expression"):
            self._record_store(left, value, item_kind, item_group)
        else:
            # Element/key of `right`: no extra access-path segment applies.
            self._bind_pattern(left, None, taint=value, kind=item_kind, group=item_group)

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
        # Kind of the value passed along the chain (P1 phase 2B-2a).
        kind = self._kind_if_tracked(value_node) if value_node is not None else None
        group = self._group_info_if_tracked(value_node)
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
            # Arithmetic `op=` (`+=`, `-=`, ...) yields a primitive: a
            # fragment operand is converted, so `sql-bound` is dropped and
            # the result is PLAIN. Logical `||=`, `&&=`, `??=` may store the
            # right-hand value itself: kinds join.
            arithmetic = False
            if augmented:
                op = link.child_by_field_name("operator")
                arithmetic = op is None or op.type not in _LOGICAL_ASSIGN_OPS
                if arithmetic:
                    incoming = labels.drop_kind(incoming, SQL_BOUND_KIND)
            old_kind = self._kinds.get(self.pf.text(left)) if left.type == "identifier" else None
            if not augmented:
                stored_kind = kind
                stored_group = group
            elif arithmetic:
                stored_kind = _PLAIN
                stored_group = (None, False)
            else:
                stored_kind = self._join_kinds(old_kind, kind)
                if left.type == "identifier":
                    old_name = self.pf.text(left)
                    stored_group = (self._union(self._group_of.get(old_name), group[0]),
                                    old_name in self._may_be or group[1])
                else:
                    stored_group = group

            if left.type in ("member_expression", "subscript_expression"):
                self._check_property_assignment_sink(link, left, None, taint=incoming)
                self._record_store(left, incoming, stored_kind, stored_group)
            elif left.type in ("object_pattern", "array_pattern"):
                self._bind_pattern(left, path_value, taint=incoming, kind=stored_kind, group=stored_group)
            elif left.type == "identifier":
                if augmented:
                    self._taint_weak(self.pf.text(left), incoming)  # old op new
                else:
                    self._bind(self.pf.text(left), incoming)       # definite replace
                self._set_kind(self.pf.text(left), stored_kind, stored_group)

            if augmented:
                # `t op= v` evaluates to (old t) op v. The target has just
                # been joined with `incoming`, so reading it back gives that.
                if incoming.live != labels.ALL_CLASSES:
                    taint = labels.join(incoming, self._expr_taint(left))
                if arithmetic:
                    taint = labels.drop_kind(taint, SQL_BOUND_KIND)
                path_value = None
            if augmented:
                kind = stored_kind  # the link's value is the combined one
                group = stored_group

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
            if self._track_kinds and (self._kinds or self._group_of):
                self._call_side_effects(node)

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


def mentions_tag_sinks(pf: ParsedFile) -> bool:
    """Whether the source mentions a raw-SQL sink with tag semantics
    (`$queryRaw`, `$executeRaw`; P1 phase 2B-2b-2). A plain substring scan:
    a mention in a comment or string only costs kind bookkeeping."""
    source = pf.source
    return any(name in source for name in _TAG_SINK_NAMES)


def analyze_file(pf: ParsedFile, file_relpath: str) -> list[Finding]:
    findings: list[Finding] = []
    path_cache: PathCache = {}  # shared by every scope of this file
    shadowed = find_shadowed_builtins(pf)  # one O(n) pass per file
    origins = resolve_origins(pf, _is_binding_or_assignment_target)  # once per file
    tag_sinks = mentions_tag_sinks(pf)
    for scope_root in collect_scope_roots(pf.root):
        analyzer = FunctionTaintAnalyzer(pf, file_relpath, path_cache,
                                         shadowed_builtins=shadowed, origins=origins,
                                         tag_sinks_present=tag_sinks)
        findings.extend(analyzer.analyze(scope_root))
    return findings
