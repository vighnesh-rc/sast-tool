"""Ancestor lookups without repeated `.parent` (P1 phase 2B-1 follow-up).

In tree-sitter 0.21 every `Node.parent` call re-descends from the root, so
climbing an N-segment member chain one `.parent` at a time is O(N^2).
`sast.parser.ancestors` yields the same nodes from a root cursor in O(N).
Its callers are `record_declarator` (origins), `_is_dotted_namespace_root`
and `_reassigned_builtin` (built-in shadowing).

These tests check that:
  * `ancestors` yields exactly what repeated `.parent` yields, including the
    0.21 zero-width-node quirk it deliberately keeps;
  * declaration detection, namespace-root detection, reassignment through
    a member chain, and shadowing are unchanged on ordinary and deeply
    nested code;
  * deep chains take the cursor path (no `.parent` fallback) and stay fast.
"""
import time

import pytest

import sast.parser as parser_module
from sast.parser import _PARENT_STEPS, _cursor_ancestors, ancestors, parse_source, walk
from sast.taint.origins import resolve_origins
from sast.taint.tracker import _is_binding_or_assignment_target, _reassigned_builtin, find_shadowed_builtins


def parent_chain(node):
    out = []
    parent = node.parent
    while parent is not None:
        out.append(parent)
        parent = parent.parent
    return out


def origins_of(src: str, language: str = "javascript"):
    pf = parse_source(src, language)
    assert not pf.root.has_error
    return resolve_origins(pf, _is_binding_or_assignment_target)


def shadowed(src: str, language: str = "typescript") -> frozenset[str]:
    pf = parse_source(src, language)
    assert not pf.root.has_error, f"{src[:60]!r} did not parse as {language}"
    return find_shadowed_builtins(pf)


def dotted(prefix: str, n: int, sep: str = "m") -> str:
    return prefix + "." + ".".join(f"{sep}{i}" for i in range(n))


@pytest.fixture
def no_parent_fallback(monkeypatch):
    """Fail if `ancestors` falls back to `.parent` for a non-empty node, i.e.
    prove that the lookup really went through the cursor."""
    original = parser_module._parent_chain

    def guarded(node):
        assert node.start_byte == node.end_byte, f"cursor descent failed for {node.type} {node.byte_range}"
        return original(node)

    monkeypatch.setattr(parser_module, "_parent_chain", guarded)


# --- ancestors() == repeated .parent ------------------------------------------

CORPUS = [
    ("const { Pool } = require('pg'); const pool = new Pool(); pool.query('S ' + a.b.c);", "javascript"),
    ("db.query`SELECT * FROM t WHERE a = ${1} AND b = ${id.x.y}`;", "javascript"),  # template substitutions
    ("const j = <A b={c.d}>{e.f} text</A>;", "tsx"),
    ("namespace parseInt.A.B {} module X.Y { export const z = 1; }", "typescript"),
    ("const p = new (require('pg').Pool)(); const x = (a.b)?.c!(d) as T;", "typescript"),
    ("function f(a, { b: [c = 1] }, ...d) { for (const k in o) { x[k] = y?.[k]; } }", "javascript"),
    ("function h(){ ", "javascript"),            # error recovery: MISSING "}" (zero-width)
    ("const x = ;; function ( { a.b.", "javascript"),
    ("", "javascript"),
]


@pytest.mark.parametrize("src,language", CORPUS)
def test_ancestors_match_parent_chain_for_every_node(src, language):
    pf = parse_source(src, language)
    for node in walk(pf.root):
        assert list(ancestors(pf.root, node)) == parent_chain(node), (node.type, node.byte_range)


def test_zero_width_nodes_keep_parent_answer():
    # In 0.21, `.parent` of the MISSING "}" names its sibling "{"; callers saw
    # that answer before, so `ancestors` returns the same chain.
    pf = parse_source("function h(){ ", "javascript")
    missing = [n for n in walk(pf.root) if n.is_missing]
    assert missing
    for node in missing:
        assert list(ancestors(pf.root, node)) == parent_chain(node)


def test_non_empty_nodes_use_the_cursor(no_parent_fallback):
    for src, language in CORPUS:
        pf = parse_source(src, language)
        for node in walk(pf.root):
            list(ancestors(pf.root, node))  # the fixture fails on a fallback


@pytest.mark.parametrize("src,language", CORPUS)
def test_cursor_path_matches_parent_chain_for_every_node(src, language, no_parent_fallback):
    # `ancestors` only reaches the cursor after _PARENT_STEPS levels, so check
    # the cursor descent directly from every non-empty node.
    pf = parse_source(src, language)
    for node in walk(pf.root):
        if node.start_byte != node.end_byte and node != pf.root:
            assert list(_cursor_ancestors(pf.root, node)) == parent_chain(node), (node.type, node.byte_range)


def test_short_climbs_use_parent_and_long_ones_the_cursor():
    pf = parse_source("const x = " + dotted("pg", 50) + ";", "javascript")
    leaf = next(n for n in walk(pf.root) if pf.text(n) == "pg")
    got = list(ancestors(pf.root, leaf))
    assert len(got) > _PARENT_STEPS + 40 and got == parent_chain(leaf)


def test_ancestors_of_root_is_empty():
    pf = parse_source("a.b;", "javascript")
    assert list(ancestors(pf.root, pf.root)) == []


@pytest.mark.parametrize("template", [
    "const x = {chain};",
    "const t = `a ${{{chain}}} b`;",
    "f({chain}(1).q, ({chain}));",
])
def test_ancestors_on_deep_member_chain(template, no_parent_fallback):
    n = 1000
    pf = parse_source(template.format(chain=dotted("pg", n)), "javascript")
    leaf = next(node for node in walk(pf.root) if node.type == "identifier" and pf.text(node) == "pg")
    got = list(ancestors(pf.root, leaf))
    assert got == parent_chain(leaf)
    assert sum(1 for a in got if a.type == "member_expression") >= n


# --- record_declarator: ordinary declarations ---------------------------------

def test_ordinary_declarations_are_recorded():
    o = origins_of("const { Pool } = require('pg'); const pool = new Pool();"
                   " async function f() { const client = await pool.connect(); }")
    assert o.trusted_names.get("pool") == ("entity", "pg.client")
    assert o.trusted_names.get("client") == ("entity", "pg.client")
    o = origins_of("const pg = require('pg'); const { Pool: P } = pg; const pool = new P();")
    assert o.trusted_names.get("pool") == ("entity", "pg.client")
    o = origins_of("const mysql = require('mysql2'); const conn = mysql.createConnection({});")
    assert o.trusted_names.get("conn") is not None


def test_non_declarator_positions_are_not_recorded():
    # An assignment, or a chain that is an argument rather than the
    # initialiser, declares nothing.
    o = origins_of("const { Pool } = require('pg'); let pool; pool = new Pool();")
    assert o.trusted_names.get("pool") is None
    o = origins_of("const { Pool } = require('pg'); const pool = wrap(new Pool());")
    assert o.trusted_names.get("pool") is None
    o = origins_of("const { Pool } = require('pg'); const pool = new Pool().x + 1;")
    assert o.trusted_names.get("pool") is None


def test_deep_chain_declarations(no_parent_fallback):
    n = 4000
    # The deep chain is the initialiser: `x` is declared (and resolves to no
    # recognised API); `pg` stays the module.
    o = origins_of("const pg = require('pg'); const x = " + dotted("pg", n) + ";")
    assert o.trusted_names.get("x") is None
    assert o.trusted_names.get("pg") == ("module", "pg", ())
    # The same chain as an argument declares nothing.
    o = origins_of("const pg = require('pg'); const y = f(" + dotted("pg", n) + ");")
    assert o.trusted_names.get("y") is None
    # A shadowing redeclaration still makes the name untrusted.
    o = origins_of("const { Pool } = require('pg'); const pool = new Pool();"
                   " const z = " + dotted("pool", n) + "; function g(pool) {}")
    assert o.trusted_names.get("pool") is None


def test_deep_parenthesised_initialiser_is_recorded(no_parent_fallback):
    depth = 3000
    o = origins_of("const { Pool } = require('pg');\nconst pool = " + "(" * depth + "new Pool()" + ")" * depth + ";")
    assert o.trusted_names.get("pool") == ("entity", "pg.client")


# --- _is_dotted_namespace_root: ordinary and deep -----------------------------

@pytest.mark.parametrize("src,expected", [
    ("namespace parseInt.Inner { }", {"parseInt"}),
    ("namespace Number.A.B { }", {"Number"}),
    ("module parseInt.X { }", {"parseInt"}),
    ("namespace A.parseInt { }", set()),           # only the root segment binds
    ("namespace A.B.parseInt { }", set()),
    ("const y = parseInt.a.b;", set()),            # a read, not a namespace name
    ("parseInt.a.b = 1;", {"parseInt"}),           # write through the name: conservatively
                                                   # untrusted (_reassigned_builtin)
])
def test_namespace_root_ordinary(src, expected):
    assert shadowed(src) == frozenset(expected)


def test_namespace_root_deep(no_parent_fallback):
    n = 4000
    assert shadowed("namespace " + dotted("parseInt", n, "M") + " { }") == frozenset({"parseInt"})
    assert shadowed("namespace " + dotted("A", n, "M") + ".parseInt { }") == frozenset()
    assert shadowed("const y = " + dotted("parseInt", n) + ";") == frozenset()


def test_namespace_root_predicate_directly():
    pf = parse_source("namespace parseInt.A.B { } const q = Number.A.B;", "typescript")
    ids = {pf.text(n): n for n in walk(pf.root) if n.type == "identifier"}
    assert _is_binding_or_assignment_target(ids["parseInt"], pf.root)
    assert not _is_binding_or_assignment_target(ids["Number"], pf.root)


# --- _reassigned_builtin: ordinary and deep ----------------------------------

@pytest.mark.parametrize("src,expected", [
    ("Number.parseInt = f;", {"Number"}),
    ("window.parseInt = f;", {"parseInt"}),
    ("globalThis.Number.parseInt = f;", {"Number"}),
    ("Number.parseInt += f;", {"Number"}),
    ("x.parseInt = f;", set()),                    # not a global object
    ("window.x.parseInt = f;", set()),
    ("a = Number.parseInt;", set()),               # read on the right-hand side
    ("obj[Number.parseInt] = 1;", set()),          # chain is a key, not the target
    ("foo(window.parseInt);", set()),
])
def test_reassigned_builtin_ordinary(src, expected):
    assert shadowed(src, "javascript") == frozenset(expected)


def test_reassigned_builtin_deep(no_parent_fallback):
    n = 4000
    assert shadowed(dotted("window.parseInt", n) + " = f;", "javascript") == frozenset({"parseInt"})
    assert shadowed(dotted("x", n) + ".parseInt = f;", "javascript") == frozenset()
    assert shadowed("const y = " + dotted("window.parseInt", n) + ";", "javascript") == frozenset()
    assert shadowed("const y = " + dotted("parseInt", n) + ";", "javascript") == frozenset()



def test_reassigned_builtin_requires_a_member_chain():
    # Only a name inside a member chain written by an assignment counts here;
    # a bare `parseInt = f` is a binding, handled by the binding predicate.
    pf = parse_source("parseInt = f; window.parseInt = g;", "javascript")
    names = [n for n in walk(pf.root) if pf.text(n) == "parseInt"]
    bare, prop = names
    assert bare.type == "identifier" and _reassigned_builtin(bare, pf) is None
    assert prop.type == "property_identifier" and _reassigned_builtin(prop, pf) == "parseInt"

# --- Performance -------------------------------------------------------------
# The quadratic cost was inside tree-sitter (.parent re-descends from the
# root), so the work counters cannot see it; the no_parent_fallback fixture
# above checks the mechanism. This is a coarse wall-clock guard with a wide
# margin: at 16,000 segments the old lookups took over a minute; the cursor
# version takes well under 0.1s.

def test_deep_chains_stay_fast():
    n = 16000
    pf = parse_source("const pg = require('pg'); const x = " + dotted("pg", n) + ";", "javascript")
    ns = parse_source("namespace " + dotted("parseInt", n, "M") + " { }", "typescript")
    rd = parse_source("const y = " + dotted("parseInt", n) + "; " + dotted("window.Number", n) + " = f;", "javascript")
    start = time.perf_counter()
    o = resolve_origins(pf, _is_binding_or_assignment_target)
    s = find_shadowed_builtins(ns)
    r = find_shadowed_builtins(rd)
    elapsed = time.perf_counter() - start
    assert o.trusted_names.get("x") is None and s == frozenset({"parseInt"}) and r == frozenset({"Number"})
    assert elapsed < 5.0, elapsed
