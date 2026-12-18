"""P1 phase 2B-2a -- `sql-bound` taint and Knex bindings.

knex.raw(sql, bindings) on an origin-verified Knex instance returns a
fragment whose taint is:

  * its SQL text's taint (unknown-call rule: phase 2A sanitization restored);
  * each plain binding as `sql-bound`: SQLI neutralized, every other class
    live (the value still exists and can reach any other sink);
  * each binding that is (or may be) a fragment as is -- Knex splices a Raw
    passed as a binding into the SQL.

Before this phase the bindings were dropped for all six classes (a 2B-1
regression: `eval(knex.raw('x', [id]))` was not reported).
"""
import pytest

from sast.models import VulnClass
from sast.parser import parse_source
from sast.rules.sinks_sources import (
    PRESERVING_FUNCTIONS,
    PRESERVING_METHODS,
    SQL_BOUND_KIND,
    SQL_BOUND_NEUTRALIZES,
)
from sast.taint import labels
from sast.taint.origins import resolve_origins
from sast.taint.tracker import (
    FunctionTaintAnalyzer,
    _is_binding_or_assignment_target,
    analyze_file,
    collect_scope_roots,
    find_shadowed_builtins,
)

KNEX = "const knex = require('knex')({ client: 'pg' });"


def findings(src: str, language: str = "typescript"):
    pf = parse_source(src, language, virtual_path="t.ts")
    assert not pf.root.has_error, "test source must parse cleanly"
    return analyze_file(pf, "t.ts")


def module(prelude: str, body: str) -> str:
    return (f"{prelude}\nexport async function h(req: any, res: any, db: any, el: any, c: any) "
            f"{{ const id = req.query.id; {body} }}")


def found(body: str, prelude: str = KNEX) -> set[tuple[str, str]]:
    return {(f.vuln_class.name, f.sink) for f in findings(module(prelude, body))}


def classes(body: str, prelude: str = KNEX) -> set[str]:
    return {c for c, _ in found(body, prelude)}


def sqli_sinks(body: str, prelude: str = KNEX) -> set[str]:
    return {s for c, s in found(body, prelude) if c == "SQLI"}


SQLI = VulnClass.SQLI
NON_SQLI = [c for c in labels.CLASS_BIT if c != SQLI]


# --- labels: the sql-bound kind ---------------------------------------------------

def test_sql_bound_neutralizes_sqli_only():
    assert SQL_BOUND_NEUTRALIZES == frozenset({SQLI})
    t = labels.bind_sql(labels.source("req"))
    assert not t.is_live_for(SQLI)
    for c in NON_SQLI:
        assert t.is_live_for(c), c
    assert t.sanitized == ((SQL_BOUND_KIND, labels.CLASS_BIT[SQLI]),)


def test_sql_bound_is_not_preserved_by_any_allowlist():
    for table in (PRESERVING_METHODS, PRESERVING_FUNCTIONS):
        assert SQL_BOUND_KIND not in table


@pytest.mark.parametrize("kind, mask", [
    ("numeric", labels.class_mask(c for c in labels.CLASS_BIT if c != VulnClass.SSRF)),
    ("boolean", labels.ALL_CLASSES),
])
def test_bind_sql_restores_earlier_sanitization_first(kind, mask):
    sanitized = labels.coerce(labels.source("req"), kind, mask)
    bound = labels.bind_sql(sanitized)
    # Only SQLI is neutralized; the earlier sanitizer guarantee is gone.
    assert bound.sanitized == ((SQL_BOUND_KIND, labels.CLASS_BIT[SQLI]),)
    for c in NON_SQLI:
        assert bound.is_live_for(c), c


def test_bind_sql_of_clean_is_clean():
    assert labels.bind_sql(labels.CLEAN) is labels.CLEAN


XSS_BIT, SQLI_BIT = labels.CLASS_BIT[VulnClass.XSS], labels.CLASS_BIT[SQLI]
# XSS sanitized by `numeric`, SQLI sanitized by `sql-bound`, nothing live.
BOTH = labels.Taint(0, (("numeric", XSS_BIT), (SQL_BOUND_KIND, SQLI_BIT)), labels.source("a").origins)


def test_drop_kind_restores_only_that_kind():
    dropped = labels.drop_kind(BOTH, SQL_BOUND_KIND)
    assert dropped.is_live_for(SQLI) and not dropped.is_live_for(VulnClass.XSS)
    assert dropped.sanitized == (("numeric", XSS_BIT),)
    numeric = labels.coerce(labels.source("a"), "numeric", XSS_BIT)
    assert labels.drop_kind(numeric, SQL_BOUND_KIND) == numeric


def test_keep_only_kind_restores_other_kinds():
    kept = labels.keep_only_kind(BOTH, SQL_BOUND_KIND)
    assert kept.is_live_for(VulnClass.XSS) and not kept.is_live_for(SQLI)
    assert kept.sanitized == ((SQL_BOUND_KIND, SQLI_BIT),)


def test_restore_undoes_sql_bound():
    assert labels.restore(labels.bind_sql(labels.source("a"))).is_live_for(SQLI)


# --- D1: bindings keep every non-SQLI class -----------------------------------------
# One positive/negative pair per class. The negative control is a genuinely
# clean literal binding.

SIX_CLASS_PAIRS = [
    ("CODE_INJECTION", "eval(knex.raw('x', [{v}]));"),
    ("COMMAND_INJECTION", "exec(knex.raw('x', {{ a: {v} }}));"),
    ("PATH_TRAVERSAL", "fs.readFile(knex.raw('x', {v}));"),
    ("SSRF", "fetch(knex.raw('x', [{v}]));"),
    ("XSS", "el.innerHTML = knex.raw('x', [{v}]);"),
    ("XSS", "res.send(await knex.raw('select ?', [{v}]));"),
]


@pytest.mark.parametrize("cls, tpl", SIX_CLASS_PAIRS)
def test_knex_binding_taint_reaches_other_sinks(cls, tpl):
    assert cls in classes(tpl.format(v="id"))
    assert cls not in classes(tpl.format(v="'lit'"))
    assert cls not in classes(tpl.format(v="1"))


@pytest.mark.parametrize("cls, use", [
    ("CODE_INJECTION", "eval(r);"),
    ("COMMAND_INJECTION", "exec(r);"),
    ("PATH_TRAVERSAL", "fs.readFile(r);"),
    ("SSRF", "fetch(r);"),
    ("XSS", "el.innerHTML = r;"),
    ("XSS", "res.send(r);"),
])
def test_knex_binding_taint_reaches_other_sinks_through_variables(cls, use):
    assert cls in classes("const r = knex.raw('x', [id]); " + use)
    assert cls not in classes("const r = knex.raw('x', ['lit']); " + use)


@pytest.mark.parametrize("binding", ["Number(id)", "Boolean(id)", "parseInt(id)"])
def test_coerced_bindings_lose_2a_sanitization_inside_knex_raw(binding):
    # A9: bind_sql restores first -- knex.raw is not identity-preserving.
    assert "SSRF" in classes(f"fetch(knex.raw('x', [{binding}]));")
    assert "CODE_INJECTION" in classes(f"eval(knex.raw('x', [{binding}]));")
    assert "XSS" in classes(f"el.innerHTML = knex.raw('x', [{binding}]);")


@pytest.mark.parametrize("body, cls", [
    # 2A unchanged outside the new Knex operation.
    ("fetch(Boolean(id));", None),
    ("fetch(Number(id));", "SSRF"),
    ("eval(Number(id));", None),
    ("await db.query('S ' + Number(id));", None),
    ("el.innerHTML = String(Number(id));", None),
])
def test_2a_coercions_unchanged_outside_knex(body, cls):
    got = classes(body)
    if cls is None:
        assert not got
    else:
        assert cls in got
    # The same with no Knex in the file at all.
    got2 = classes(body, prelude="")
    assert got == got2


def test_sqli_still_neutralized_for_plain_bindings():
    assert not sqli_sinks("await knex('t').whereRaw(knex.raw('a = ?', [id]));")
    assert not sqli_sinks("await knex.raw('a = ?', [id]);")
    assert not sqli_sinks("await db.query(knex.raw('a = ?', [id]));")  # D3


# --- PLAIN bindings (A2) ---------------------------------------------------------

@pytest.mark.parametrize("binding", [
    "[id]", "id", "{ id }", "{ v: id }", "[1, id]", "['a', id]", "[[id, 1]]",
    "[id.trim()]", "[id.toLowerCase().trim()]", "[String(id)]", "[Number(id)]", "[Boolean(id)]",
    "[req.body.x || 'd']", "[c ? id : 'x']", "[`a${id}`]", "['a' + id]", "[-id]", "[typeof id]",
    "[req.query]", "[req.params.id]", "[id as any]", "[(id)]", "[id!]", "[...[id]]", "{ ...{ id } }",
    "[await id]", "[id.split(',').join(',')]",
])
def test_plain_bindings_are_bound(binding):
    body = f"await knex('t').whereRaw(knex.raw('a = ?', {binding}));"
    assert not sqli_sinks(body), binding
    assert not sqli_sinks(f"await knex.raw('a = ?', {binding});"), binding


@pytest.mark.parametrize("prelude, binding", [
    (KNEX + " function Number(x: any) { return x; }", "[Number(id)]"),   # shadowed built-in
    (KNEX + " const String = (x: any) => x;", "[String(id)]"),
    (KNEX + " let parseInt: any;", "[parseInt(id)]"),
    (KNEX, "[myLib.Number(id)]"),                                         # not the built-in
    (KNEX, "[window.Number.call(null, id)]"),
    (KNEX + " function f(window: any) {}", "[window.Number(id)]"),        # shadowed global object
])
def test_shadowed_or_lookalike_coercions_are_not_plain(prelude, binding):
    # A2 keeps the phase 2A shadowing rules: not PLAIN, so possibly spliced.
    assert "`knex.raw(...)`" in sqli_sinks(f"await knex.raw('a = ?', {binding});", prelude), binding


@pytest.mark.parametrize("decl", [
    "const b = [id];", "const b = { id };", "const { b } = req.query;", "const [b] = [id];",
    "let b = 'a'; b += id;", "let b = 1; b -= id;", "const b = id;", "const b = req.query.id;",
    "let b; b = id;", "const b = id || 'x';",
])
def test_plain_bindings_held_in_variables(decl):
    assert not sqli_sinks(f"{decl} await knex('t').whereRaw(knex.raw('a = ?', [b]));"), decl
    assert not sqli_sinks(f"{decl} await knex.raw('a = ?', b);"), decl


def test_for_of_and_for_in_items_of_plain_values_are_plain():
    assert not sqli_sinks("for (const v of req.body.list) { await knex.raw('?', [v]); }")
    assert not sqli_sinks("for (const k in req.body) { await knex.raw('?', [k]); }")
    # Elements of an UNKNOWN iterable are UNKNOWN.
    assert sqli_sinks("for (const v of f(id)) { await knex.raw('?', [v]); }")


# --- D2 / A1 / A6: UNKNOWN bindings are possibly spliced ------------------------------

UNKNOWN_BINDINGS = [
    "[await getId(id)]", "[getId(id)]", "[lib.parse(id)]", "[new Wrapper(id)]",
    "[id.custom()]", "[f(id).trim()]", "[obj.f(id)]", "[tag`${id}`]",
    "[id.trim`x`]", "[id.toLowerCase`x`]",          # tagged calls: unknown semantics
    "[c ? getId(id) : 'x']", "[getId(id) || 'x']", "[(x = getId(id))]",
    # A method/getter makes the whole object UNKNOWN (it is not opened), so
    # its plain `v: id` is not trusted as a bound value either.
    "{ v: id, m() { return 1; } }", "{ v: id, get w() { return 1; } }",
]


@pytest.mark.parametrize("binding", UNKNOWN_BINDINGS)
def test_unknown_tainted_bindings_are_treated_as_spliced(binding):
    prelude = KNEX + " let x: any;"
    sinks = sqli_sinks(f"await knex('t').whereRaw(knex.raw('a = ?', {binding}));", prelude)
    assert "`knex.whereRaw(...)`" in sinks, binding
    # A1: the recognised knex.raw sink checks spliced bindings itself.
    assert "`knex.raw(...)`" in sqli_sinks(f"await knex.raw('a = ?', {binding});", prelude), binding


@pytest.mark.parametrize("binding", ["[getId(1)]", "[lib.parse('x')]", "[f()]"])
def test_unknown_clean_bindings_are_not_reported(binding):
    assert not sqli_sinks(f"await knex('t').whereRaw(knex.raw('a = ?', {binding}));")
    assert not sqli_sinks(f"await knex.raw('a = ?', {binding});")


def test_unknown_binding_reports_once_per_call():
    fs = [f for f in findings(module(KNEX, "await knex.raw('a = ' + id, [getId(id)]);"))
          if f.vuln_class.name == "SQLI"]
    assert len(fs) == 1


def test_name_matched_raw_builders_still_ignore_bindings():
    # A1 applies to the origin-verified knex.raw sink only (D4).
    assert not sqli_sinks("await db('t').whereRaw('a = ?', [getId(id)]);")
    assert not sqli_sinks("await knex('t').whereRaw('a = ?', [getId(id)]);")


# --- Nested fragments ----------------------------------------------------------

@pytest.mark.parametrize("inner", [
    "knex.raw('?', [id])", "knex.raw('b = ?', { id })", "knex.raw('b')",
    "knex.raw('?', [knex.raw('?', [id])])",                     # three levels
])
def test_parameterised_nested_fragments_are_not_reported(inner):
    assert not sqli_sinks(f"await knex('t').whereRaw(knex.raw('a = ?', [{inner}]));")
    assert not sqli_sinks(f"await knex.raw('a = ?', [{inner}]);")
    assert not sqli_sinks(f"const r = {inner}; await knex.raw('a = ?', [r]);")
    assert not sqli_sinks(f"const r = {inner}; await knex('t').whereRaw(knex.raw('?', r));")


def test_spliced_fragment_keeps_its_text_taint():
    # The inner knex.raw sink sees Number(id) as SQLI-safe (2A), but the
    # fragment restores it, and Knex splices it into the outer SQL.
    body = "const r = knex.raw(Number(id)); await knex.raw('select ?', [r]);"
    assert sqli_sinks(body) == {"`knex.raw(...)`"}
    body = "await knex('t').whereRaw(knex.raw('select ?', [knex.raw(Number(id))]));"
    assert "`knex.whereRaw(...)`" in sqli_sinks(body)
    # Inline nested fragment executed directly: reported once, at the
    # spliced (inner) call; nested deeper still reported.
    for body in ("await knex.raw('select ?', [knex.raw(Number(id))]);",
                 "await knex.raw('select ?', [(knex.raw(Number(id)) as any)]);",
                 "await knex.raw('?', [knex.raw('?', [knex.raw(Number(id))])]);"):
        fs = [f for f in findings(module(KNEX, body)) if f.vuln_class.name == "SQLI"]
        assert len(fs) == 1 and fs[0].sink == "`knex.raw(...)`", body
    # The knex.raw sink itself still sees Number() as SQLI-safe (2A) ...
    assert not sqli_sinks("await knex.raw(Number(id), [id]);")
    # ... while the fragment value restores it, as in phase 2B-1
    # (test_knex_raw_keeps_phase_2a_sanitization_rules).
    assert sqli_sinks("await db.query(knex.raw(Number(id)));") == {"`db.query(...)`"}


def test_spliced_fragment_keeps_non_sqli_taint_of_its_bindings():
    assert "CODE_INJECTION" in classes("eval(knex.raw('?', [knex.raw('?', [id])]));")


def test_fragment_in_array_variable_is_conservative():
    # Documented limitation: a Raw inside a variable-held array is UNKNOWN.
    body = "const bs = [knex.raw('?', [id])]; await knex('t').whereRaw(knex.raw('?', bs));"
    assert "`knex.whereRaw(...)`" in sqli_sinks(body)


# --- D3 / D5 / A3 / A7: where sql-bound survives ------------------------------------

@pytest.mark.parametrize("use", [
    "await db.query(r);", "await knex('t').whereRaw(r);", "await db.query((r));",
    "await db.query(r as any);", "await db.query(c ? r : 'S 1');", "const r2 = r; await db.query(r2);",
    "let r3; r3 = r; await db.query(r3);",
])
def test_fragment_object_itself_stays_sqli_safe(use):
    assert not sqli_sinks("const r = knex.raw('a = ?', [id]); " + use), use


@pytest.mark.parametrize("use", [
    "await db.query(r.sql);",                    # D5: property reads
    "await db.query(r.bindings);",
    "await db.query(r['sql']);",
    "await db.query(r?.sql);",
    "await db.query('S ' + r);",                 # A7: string conversion
    "await db.query(`S ${r}`);",
    "await db.query([r]);",
    "await db.query({ q: r });",
    "await db.query(...[r]);",
    "await db.query(await r);",                  # A3: awaiting runs the query
    "await db.query(r.toString());",             # unknown method
    "await db.query(r.toQuery());",
    "await db.query(String(r));",                # not an allowlisted kind
    "await db.query(wrap(r));",                  # unknown call
    "const { sql } = r; await db.query(sql);",   # destructuring reads parts
    "const [s0] = r; await db.query(s0);",
    "for (const s of r) { await db.query(s); }",
    "const o: any = {}; o.q = r; await db.query(o);",   # a store is not the fragment
    "let s = ''; s += r; await db.query(s);",
    "const s = (r as any) + ''; await db.query(s);",
    "await db.query`S ${r}`;",                   # unknown tag on a sink
    "await pool.query({ text: r, values: [] });",
])
def test_sql_bound_is_dropped_outside_the_fragment_object(use):
    prelude = KNEX + " import { Pool } from 'pg'; const pool = new Pool();"
    assert sqli_sinks("const r = knex.raw('a = ?', [id]); " + use, prelude), use


def test_chained_arithmetic_assignment_value_drops_sql_bound():
    # `a = s += r`: the value passed to `a` is the converted string.
    assert sqli_sinks("let s: any = ''; let a: any; a = s += r; await db.query(a);".replace(
        "let s", "const r = knex.raw('a = ?', [id]); let s"))


def test_logical_compound_assignment_keeps_fragment():
    assert not sqli_sinks("let r: any = null; r ??= knex.raw('a = ?', [id]); await db.query(r);")
    assert sqli_sinks("let r: any = null; r ??= 'S ' + id; await db.query(r);")


# --- Kind map upkeep: reassignment, mutation, weak updates -------------------------------

@pytest.mark.parametrize("body", [
    # reassigned to a tainted string after being a fragment
    "let r: any = knex.raw('a = ?', [id]); r = 'a = ' + id; await knex('t').whereRaw(r);",
    # reassigned to an unknown value, then used as a binding
    "let r: any = knex.raw('?', [1]); r = getX(id); await knex.raw('?', [r]);",
    # PLAIN variable reassigned to an unknown value
    "let b: any = id; b = getX(id); await knex.raw('?', [b]);",
    # PLAIN array mutated with a non-PLAIN value
    "let b: any[] = [id]; b.push(f()); await knex.raw('?', b);",
    # store of a non-PLAIN value into a PLAIN object
    "const b: any = { v: id }; b.w = f(); await knex.raw('?', b);",
    # fragment mutated by a method with arguments (Raw.wrap adds raw SQL text)
    "const r = knex.raw('a = ?', [1]); r.wrap(id, ')'); await knex('t').whereRaw(r);",
    "const r = knex.raw('a = ?', [1]); r.wrap(id, ')'); await knex.raw('?', [r]);",
    # logical compound assignment joins kinds
    "let q: any = c; q ??= f(id); await knex.raw('?', [q]);",
    # destructuring from an UNKNOWN value
    "const { v } = getObj(id); await knex.raw('?', [v]);",
    # destructuring default of UNKNOWN kind
    "const { v = getX(id) } = req.query; await knex.raw('?', [v]);",
])
def test_kind_knowledge_is_invalidated(body):
    assert sqli_sinks(body), body


@pytest.mark.parametrize("body", [
    "let b: any = f(); b = id; await knex.raw('?', [b]);",          # definite PLAIN write
    "const r = knex.raw('?', [id]); r.toString(); await knex.raw('?', [r]);",  # no-arg method
    "let b: any[] = [id]; b.push(id); await knex.raw('?', b);",      # PLAIN push
    "const b: any = { v: id }; b.w = 'x'; await knex.raw('?', b);",  # PLAIN store
    "let q = 'a'; q += id; await knex.raw('?', [q]);",               # arithmetic op= (A4)
    "let q = 1; q *= id; await knex.raw('?', [q]);",
])
def test_kind_knowledge_is_kept_when_sound(body):
    assert not sqli_sinks(body), body


def test_kinds_are_per_scope():
    src = (KNEX + "\nfunction a(req: any) { const r = knex.raw('?', [1]); }"
                  "\nexport async function h(req: any) { await knex.raw('?', [r]); const r = req.query.x; }")
    # `r` in h is not the fragment from a(): UNKNOWN (and tainted later only)
    assert not [f for f in findings(src) if f.vuln_class.name == "SQLI"]
    src2 = (KNEX + "\nconst frag = knex.raw('?', [1]);"
                   "\nexport async function h(req: any) { const r = getR(req.query.x); await knex.raw('?', [r]); }")
    assert [f for f in findings(src2) if f.vuln_class.name == "SQLI"]


# --- Alias mutation: a fragment is one mutable object, whatever name reaches it ---
#
# `Raw.wrap(before, after)` (and stores such as `raw.sql = ...`) change the
# fragment in place. Every name that may refer to the same fragment must see
# that: its taint gains the mutation's arguments (sanitization restored) and
# its kind becomes UNKNOWN. Tracked by alias groups (one per knex.raw call
# site, merged by union-find); merging too much only adds findings.

RAW = "const r = knex.raw('SELECT * FROM users WHERE id = ?', [id]); "
RAW2 = "const r2 = knex.raw('SELECT * FROM t WHERE x = ?', [id]); "


def test_mutation_through_alias_reaches_the_original():
    assert sqli_sinks(RAW + "const alias = r; alias.wrap(req.query.prefix, ')'); await db.query(r);")


def test_mutation_through_original_reaches_the_alias():
    assert sqli_sinks(RAW + "const alias = r; r.wrap(req.query.prefix, ')'); await db.query(alias);")


@pytest.mark.parametrize("mutated", ["r", "a", "b", "c"])
@pytest.mark.parametrize("queried", ["r", "a", "b", "c"])
def test_mutation_reaches_every_alias(mutated, queried):
    body = (RAW + "const a = r; const b = a; let c: any; c = b; "
            f"{mutated}.wrap(req.query.prefix, ')'); await db.query({queried});")
    assert sqli_sinks(body), body


@pytest.mark.parametrize("body", [
    # aliases made by assignment, destructuring, for-of, containers, chains
    RAW + "let alias: any = null; alias = r; alias.wrap(req.query.p, ''); await db.query(r);",
    RAW + "const [alias] = [r]; alias.wrap(req.query.p, ''); await db.query(r);",
    RAW + "const { f } = { f: r }; f.wrap(req.query.p, ''); await db.query(r);",
    RAW + "for (const x of [r]) { x.wrap(req.query.p, ''); } await db.query(r);",
    RAW + "const o = { f: r }; o.f.wrap(req.query.p, ''); await db.query(r);",
    RAW + "const list = [r]; list[0].wrap(req.query.p, ''); await db.query(r);",
    RAW + "const list: any[] = []; list.push(r); list[0].wrap(req.query.p, ''); await db.query(r);",
    RAW + "const o: any = {}; o.f = r; o.f.wrap(req.query.p, ''); await db.query(r);",
    RAW + "const alias = (r as any)!; alias.wrap(req.query.p, ''); await db.query(r);",
    # wrap() returns the fragment itself
    RAW + "const w = r.wrap('(', ')'); w.wrap(req.query.p, ''); await db.query(r);",
    RAW + "r.wrap('(', ')').wrap(req.query.p, ''); await db.query(r);",
    # an alias that may be either of two fragments
    RAW + RAW2 + "const a = c ? r : r2; a.wrap(req.query.p, ''); await db.query(r);",
    RAW + RAW2 + "const a = c ? r : r2; a.wrap(req.query.p, ''); await db.query(r2);",
    RAW + RAW2 + "const a = r || r2; a.wrap(req.query.p, ''); await db.query(r2);",
    # property store into the fragment through an alias
    RAW + "const alias: any = r; alias.sql = req.query.p; await db.query(r);",
    # property store whose object is not a plain name
    RAW + "keep(r).sql = req.query.p; await db.query(r);",
    RAW + "(c ? r : r).sql = req.query.p; await db.query(r);",
    # a wrap() chain inside a binding (its memo entry is r's own group)
    RAW + "const xs = [r.wrap('(', ')').wrap(req.query.p, '')]; await db.query(r);",
    RAW + "const o = { f: r }; (o.f as any).sql = req.query.p; await db.query(r);",
    # a fragment spliced into another is part of it
    RAW + "const outer = knex.raw('? AND 1', [r]); r.wrap(req.query.p, ''); await db.query(outer);",
    RAW + "const alias = r; const outer = knex.raw('?', [r]); alias.wrap(req.query.p, ''); await db.query(outer);",
    # mutation after the alias is passed through an unknown call
    RAW + "const alias = keep(r); alias.wrap(req.query.p, ''); await db.query(r);",
    # logical compound assignment may store the fragment
    RAW + "let alias: any = null; alias ??= r; alias.wrap(req.query.p, ''); await db.query(r);",
    # groups merged *after* a mutation keep its taint (through an alias, so
    # only the group carries it; union order puts r's group under r2's)
    RAW + RAW2 + "const alias = r; alias.wrap(req.query.p, ''); const both = [r, r2]; await db.query(r);",
])
def test_mutation_through_any_alias_path(body):
    assert sqli_sinks(body), body


@pytest.mark.parametrize("use", [
    "await knex.raw('?', [r]);",            # spliced binding: kind now UNKNOWN
    "await knex('t').whereRaw(r);",
])
def test_mutation_through_alias_voids_kind_knowledge(use):
    # Even with clean arguments: the fragment is no longer known to be the
    # one knex.raw built (same rule as a direct `r.wrap(...)`).
    assert sqli_sinks(RAW + f"const alias = r; alias.wrap(req.query.p, ''); {use}")


def test_literal_wrap_keeps_the_fragment_for_aliases():
    # P2-2 (was a pinned false positive): `wrap` with literal SQL text keeps
    # the fragment knex.raw built (Knex: `this._wrappedBefore = before; ...
    # return this;`), so its plain binding stays bound -- directly and
    # through an alias.
    direct = RAW + "r.wrap('(', ')'); await knex.raw('?', [r]);"
    via_alias = RAW + "const alias = r; alias.wrap('(', ')'); await knex.raw('?', [r]);"
    assert not sqli_sinks(direct) and not sqli_sinks(via_alias)
    assert not sqli_sinks(RAW + RAW2 + "const alias = r; alias.wrap('(', ')'); const both = [r, r2]; "
                                       "await knex.raw('?', [r]);")


def test_kind_is_voided_for_aliases_with_clean_non_literal_wrap_arguments():
    # A wrap argument that is not literal SQL text is a mutation of unknown
    # effect even when its taint is clean: r is UNKNOWN (possibly spliced)
    # and the restored binding is reported (direct-mutation parity).
    prefix = "const prefix = c.p; "
    direct = RAW + prefix + "r.wrap(prefix, ')'); await knex.raw('?', [r]);"
    via_alias = RAW + prefix + "const alias = r; alias.wrap(prefix, ')'); await knex.raw('?', [r]);"
    assert sqli_sinks(direct) and sqli_sinks(via_alias)
    # ... and a group merged after the mutation stays mutated
    assert sqli_sinks(RAW + RAW2 + prefix + "const alias = r; alias.wrap(prefix, ')'); "
                                            "const both = [r, r2]; await knex.raw('?', [r]);")


# --- Known fragment methods (P2-2): wrap / config / execute ----------------
# Semantics verified against knex master (lib/raw.js,
# lib/builder-interface-augmenter.js): wrap() stores raw SQL text and
# returns the Raw; timeout/options/connection/debug/transacting/
# queryContext/on store a setting and return the Raw; then/catch/finally/
# asCallback run the query and return a Promise.

BOUND = "const r = knex.raw('SELECT * FROM users WHERE id = ?', [id]); "
PLAIN_R = "const r = knex.raw('SELECT * FROM users'); "


@pytest.mark.parametrize("body", [
    # wrap with literal SQL text: statement, alias, chained, template
    BOUND + "r.wrap('(', ')'); await knex.raw('select * from t where id in ?', [r]);",
    BOUND + "const a = r; a.wrap('(', ') as t'); await knex.raw('select ?', [r, a]);",
    "const sub = knex.raw('select id from u where a = ?', [id]).wrap('(', ')'); "
    "await knex.raw('select * from t where id in ?', [sub]);",
    "await knex.raw('select * from t where id in ?', "
    "[knex.raw('select id from u where a = ?', [id]).wrap('(', ')')]);",
    BOUND + "r.wrap(`(`, `)`); await knex.raw('select ?', [r]);",
    BOUND + "r.wrap('(', undefined); r.wrap(null, ')'); await knex.raw('select ?', [r]);",
    BOUND + "r.wrap('(', ')').wrap('(', ')'); await knex.raw('select ?', [r]);",
    BOUND + "await knex.raw('select ?', [r.wrap('(', ')').wrap('[', ']')]);",
    # config methods: statement and chained, clean arguments
    BOUND + "r.timeout(1000); await knex.raw('select ?', [r]);",
    BOUND + "r.timeout(1000, { cancel: true }); await knex.raw('select ?', [r]);",
    BOUND + "r.options({ nestTables: true }); await knex.raw('select ?', [r]);",
    BOUND + "r.connection(c); await knex.raw('select ?', [r]);",
    BOUND + "r.debug(true); await knex.raw('select ?', [r]);",
    BOUND + "r.transacting(c); await knex.raw('select ?', [r]);",
    BOUND + "r.queryContext({ a: 1 }); await knex.raw('select ?', [r]);",
    BOUND + "r.on('query', (q: any) => q); await knex.raw('select ?', [r]);",
    "const sub = knex.raw('select id from u where a = ?', [id]).timeout(1000).debug(true); "
    "await knex.raw('select * from t where id in ?', [sub]);",
    BOUND + "await knex.raw('select ?', [r.timeout(1000).wrap('(', ')')]);",
    # execute methods do not change the fragment
    BOUND + "r.then((x: any) => x); await knex.raw('select ?', [r]);",
    BOUND + "r.catch((e: any) => e); await knex.raw('select ?', [r]);",
    BOUND + "r.finally(() => 0); await knex.raw('select ?', [r]);",
    BOUND + "r.asCallback((e: any) => e); await knex.raw('select ?', [r]);",
    # the fragment as is still reaches raw sinks with its binding bound
    BOUND + "r.wrap('(', ')'); r.timeout(5); await knex('t').whereRaw(r); await db.query(r);",
])
def test_known_fragment_methods_keep_the_fragment(body):
    assert not sqli_sinks(body), body


def test_tainted_config_argument_does_not_become_sql():
    # A setting is never SQL text: no SQLI from a tainted timeout/option,
    # as a statement, inline, through an alias, or after string conversion.
    assert not sqli_sinks(PLAIN_R + "r.timeout(req.query.timeout); await knex.raw('SELECT ?', [r]);")
    assert not sqli_sinks(PLAIN_R + "await knex.raw('SELECT ?', [r.timeout(req.query.timeout)]);")
    assert not sqli_sinks(PLAIN_R + "const a = r; a.options(req.body.opts); await knex.raw('SELECT ?', [r]);")
    assert not sqli_sinks(PLAIN_R + "r.timeout(req.query.timeout); await db.query(r.toString());")
    assert not sqli_sinks(PLAIN_R + "r.timeout(req.query.timeout); await knex('t').whereRaw(r);")


@pytest.mark.parametrize("config", [
    "r.timeout(req.query.timeout)", "r.options(req.body.opts)", "r.connection(req.body.conn)",
    "r.debug(req.query.debug)", "r.transacting(req.body.trx)", "r.queryContext(req.body.ctx)",
    "r.on('query', req.body.cb)",
])
def test_tainted_config_argument_does_not_taint_the_fragment_or_results(config):
    # Nor is it a binding or result data: the query result, the fragment
    # itself and the call's value carry no taint from it, for any class.
    assert found(PLAIN_R + f"{config}; res.send(await r);") == set()
    assert found(PLAIN_R + f"{config}; eval(r); res.send(r);") == set()
    assert found(PLAIN_R + f"res.send(await {config}); eval({config});") == set()


def test_config_methods_keep_genuine_taint():
    # A genuinely tainted fragment (binding) still taints its results, also
    # behind config calls; and a tainted wrap argument is still SQL text.
    bound = "const r = knex.raw('SELECT * FROM users WHERE name = ?', [req.query.name]); "
    assert "XSS" in classes(bound + "res.send(await r);")
    assert "XSS" in classes(bound + "r.timeout(1000); res.send(await r);")
    assert "XSS" in classes(bound + "r.timeout(req.query.timeout); res.send(await r);")
    assert "XSS" in classes(bound + "res.send(await r.timeout(1000).debug(true));")
    assert "XSS" in classes(PLAIN_R + "r.timeout(req.query.timeout); res.send(await r.wrap(req.query.p, ''));")
    assert sqli_sinks(PLAIN_R + "r.timeout(req.query.timeout); r.wrap(req.query.prefix, ''); "
                                "await knex.raw('SELECT ?', [r]);")
    # the argument's own flows are unaffected (it is still evaluated where used)
    assert "XSS" in classes(PLAIN_R + "const t = req.query.timeout; r.timeout(t); res.send(t);")


@pytest.mark.parametrize("body", [
    # wrap arguments are SQL text: tainted ones are reported ...
    PLAIN_R + "r.wrap(req.query.prefix, ''); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "r.wrap('(', req.query.suffix); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "r.wrap(`(${req.query.p}`, ')'); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "const a = r; a.wrap(req.query.prefix, ''); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "const o: any = { f: r }; o.f.wrap(req.query.prefix, ''); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "await knex.raw('SELECT ?', [r.wrap(req.query.prefix, '')]);",
    "await knex.raw('SELECT ?', [knex.raw('SELECT 1').wrap(req.query.prefix, '')]);",
    # ... also after a safe literal wrap or a config call, and mixed in a chain
    PLAIN_R + "r.wrap('(', ')'); r.wrap(req.query.prefix, ''); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "r.timeout(1); r.wrap(req.query.prefix, ''); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "r.wrap('(', ')').wrap(req.query.prefix, ''); await knex.raw('SELECT ?', [r]);",
    PLAIN_R + "await knex.raw('SELECT ?', [r.timeout(1).wrap(req.query.prefix, '')]);",
    PLAIN_R + "await knex('t').whereRaw(r.wrap(req.query.prefix, ''));",
    # a non-literal (clean) wrap argument voids the kind: bound binding restored
    BOUND + "const p = c.p; r.wrap(p, ''); await knex.raw('SELECT ?', [r]);",
    # set() replaces the SQL: still a mutation of unknown effect
    PLAIN_R + "r.set(req.query.sql, []); await knex.raw('SELECT ?', [r]);",
    BOUND + "r.set('SELECT 2', []); await knex.raw('SELECT ?', [r]);",
    # then/catch return a Promise, never a fragment: possibly spliced
    BOUND + "await knex.raw('SELECT ?', [r.then((x: any) => x)]);",
    BOUND + "await knex.raw('SELECT ?', [r.catch((e: any) => e)]);",
    # a getter call returns the setting, not the fragment
    BOUND + "await knex.raw('SELECT ?', [r.queryContext()]);",
    # the SQL text of an inline builder behind safe methods is still checked
    "await knex.raw('SELECT ?', [knex.raw(`a = ${req.query.p}`).wrap('(', ')')]);",
    "await knex.raw('SELECT ?', [knex.raw(String(Number(req.query.p))).wrap('(', ')')]);",
    # a mutated (UNKNOWN) receiver: config calls do not make it known again
    BOUND + "const p = c.p; r.wrap(p, ''); r.timeout(1); await knex.raw('SELECT ?', [r]);",
])
def test_unsafe_fragment_mutations_are_still_detected(body):
    assert sqli_sinks(body), body


def test_mandated_wrap_and_timeout_examples():
    assert not sqli_sinks("const r = knex.raw('SELECT * FROM users'); r.timeout(req.query.timeout); "
                          "await knex.raw('SELECT ?', [r]);")
    assert sqli_sinks("const r = knex.raw('SELECT * FROM users'); r.wrap(req.query.prefix, ''); "
                      "await knex.raw('SELECT ?', [r]);")


@pytest.mark.parametrize("body", [
    # receivers that are not known fragments: a method named like a Knex
    # one behaves exactly like any other unknown method
    "const o = getObj(id); o.wrap('(', ')'); await knex.raw('SELECT ?', [o]);",
    "const o = getObj(id); o.timeout(1); await knex.raw('SELECT ?', [o]);",
    "const o = getObj(id); await knex.raw('SELECT ?', [o.timeout(1)]);",
    "const v: any = Number(id); await db.query(v.timeout(1));",
    "const v: any = Number(id); v.timeout(1); await db.query(v);",
    "const o = { f: knex.raw('a = ?', [id]) }; await knex.raw('SELECT ?', [o.f.wrap('(', ')')]);",
])
def test_fragment_methods_need_a_known_fragment(body):
    renamed = body.replace(".wrap(", ".zz(").replace(".timeout(", ".zz(")
    assert found(body) == found(renamed), body


def test_fragment_methods_keep_sql_bound_only_on_fragments():
    # Number() sanitization is not kept through `.timeout()` on a non-fragment
    assert sqli_sinks("const v: any = Number(id); await db.query(v.timeout(1));")
    # without a Knex origin nothing is a fragment
    assert found("const r = knex.raw('a = ?', [id]).wrap('(', ')'); eval(r);", prelude="") == \
        found("const r = knex.raw('a = ?', [id]).zz('(', ')'); eval(r);", prelude="")


@pytest.mark.parametrize("body", [
    # one alias reassigned before the mutation: it no longer reaches r
    RAW + "let alias: any = r; alias = knex.raw('SELECT 1'); alias.wrap(req.query.p, ')'); await db.query(r);",
    RAW + "let alias: any = r; alias = 'x'; alias.concat(req.query.p); await db.query(r);",
    RAW + "let alias: any = r; alias = getOther(); alias.wrap(req.query.p, ''); await db.query(r);",
    # an alias rebound to a string leaves the group: a later mutation
    # through the original does not reach it
    RAW + "let alias: any = r; alias = 'SELECT 1'; r.wrap(req.query.p, ''); await db.query(alias);",
    # the original rebound to a new fragment; the alias keeps the old one
    "let r: any = knex.raw('a = ?', [id]); const alias = r; r = knex.raw('SELECT 1'); "
    "r.wrap(req.query.p, ''); await db.query(alias);",
    # an unrelated fragment is mutated
    RAW + RAW2 + "const alias = r2; alias.wrap(req.query.p, ''); await db.query(r);",
    # arithmetic copy is a string, not the fragment
    RAW + "let s: any = ''; s += r; s.concat(req.query.p); await db.query(r);",
    # a call written next to a fragment is not that fragment: mutating
    # methods on it later do not reach r (per-call memo, not per-statement)
    RAW + "const both = [r, knex('t').where('id', req.query.p)]; await db.query(r);",
    RAW + "const both = [r, mk(1).m(req.query.p)]; await db.query(r);",
    # awaiting a (thenable) fragment yields the query result, not the fragment
    RAW + "const rows: any = await r; rows.filter(req.query.p); await db.query(r);",
])
def test_reassigned_or_unrelated_aliases_do_not_mutate(body):
    assert not sqli_sinks(body), body


@pytest.mark.parametrize("call", [
    "alias.toString()", "alias.toSQL()", "alias.toQuery()",     # no arguments
    "String(alias)", "console.log(alias)",                       # alias passed, not mutated
    "console.log(alias, req.query.p)",
])
def test_non_mutating_uses_of_an_alias_keep_the_fragment(call):
    assert not sqli_sinks(RAW + f"const alias = r; {call}; await db.query(r); await knex('t').whereRaw(r);")


@pytest.mark.parametrize("body", [
    # a container holding the fragment is not the fragment: its own
    # methods do not mutate the element
    RAW + "const list: any[] = [r]; list.push(req.query.p); await db.query(r);",
    RAW + "const o: any = { f: r }; o.g = req.query.p; await db.query(r);",
    # a mutation with clean arguments adds no taint
    RAW + "const alias = r; alias.wrap('(', ')'); await db.query(r);",
    RAW + "const alias: any = r; alias.sql = 'SELECT 1'; await db.query(r);",
])
def test_container_writes_and_clean_mutations_add_no_taint(body):
    assert not sqli_sinks(body), body


def test_aliases_keep_existing_knex_binding_behaviour():
    # SQLI stays neutralized for plain bindings through any alias ...
    assert not sqli_sinks(RAW + "const a = r; const b = a; await db.query(b); "
                                "await knex('t').whereRaw(a); await knex.raw('? OR ?', [a, b]);")
    # ... every other class stays live through aliases ...
    assert "CODE_INJECTION" in classes(RAW + "const a = r; eval(a);")
    assert "XSS" in classes(RAW + "const a = r; el.innerHTML = a;")
    # ... and a tainted SQL text is still reported through an alias.
    assert sqli_sinks("const r = knex.raw('a = ' + id); const a = r; await db.query(a);")


def test_aliases_keep_2a_sanitization_rules():
    # Coerced bindings still lose 2A sanitization inside knex.raw (A9): an
    # alias does not change that.
    assert "SSRF" in classes("const r = knex.raw('?', [Boolean(id)]); const a = r; await fetch(a);")
    assert not sqli_sinks("const r = knex.raw('?', [Number(id)]); const a = r; await db.query(a);")


def test_alias_groups_are_per_scope():
    # Same names, same call-site shapes, different functions: a mutation in
    # one scope does not reach the other.
    src = (KNEX + "\nexport function a(req: any) { const r = knex.raw('?', [req.query.id]); "
                  "const alias = r; alias.wrap(req.query.p, ''); }"
                  "\nexport async function b(req: any, db: any) { const r = knex.raw('?', [req.query.id]); "
                  "await db.query(r); }")
    assert not [f for f in findings(src) if f.vuln_class.name == "SQLI"]


def test_alias_tracking_only_with_a_knex_origin():
    def analyzer(src):
        pf = parse_source(src, "javascript")
        origins = resolve_origins(pf, _is_binding_or_assignment_target)
        a = FunctionTaintAnalyzer(pf, "t.js", {}, origins=origins)
        a.analyze(pf.root)
        return a
    assert analyzer(KNEX + " const r = knex.raw('?', [1]); const a = r;")._group_of
    a = analyzer("const r = db.raw('?', [1]); const a = r; a.wrap(x);")
    assert not a._group_of and a.kind_node_visits == 0



def test_union_find_merges_and_compresses_paths():
    pf = parse_source(KNEX, "javascript")
    a = FunctionTaintAnalyzer(pf, "t.js", {}, origins=resolve_origins(pf, _is_binding_or_assignment_target))
    ids = list(range(1, 51))
    for g in ids:
        a._uf[g] = g
    a._mutate_group(1, labels.source("req.query.p"))
    for prev, g in zip(ids, ids[1:]):            # each new id becomes the root: one long chain
        assert a._union(g, prev) == g
    assert a._union(None, 7) == a._find(7) == a._union(7, None) == 50
    assert a._union(3, 9) == 50                  # already one group
    # the first group's mutation moved to the final root ...
    assert a._group_mutated == {50} and set(a._group_added) == {50}
    # ... and a find flattens the whole path (path compression)
    assert a._find(1) == 50
    assert all(a._uf[g] == 50 for g in ids)

# Remaining limitations (documented). Strict: an XPASS means it was fixed.

@pytest.mark.xfail(strict=True, reason="closures are separate scopes: a nested function's "
                                       "mutation of an outer fragment is not seen")
def test_mutation_inside_a_closure_is_missed():
    assert sqli_sinks(RAW + "const alias = r; [req.query.p].forEach((p: any) => alias.wrap(p, '')); "
                            "await db.query(r);")


@pytest.mark.xfail(strict=True, reason="a fragment from an outer scope is UNKNOWN inside the "
                                       "function; a method call does not taint an UNKNOWN receiver")
def test_mutation_of_an_outer_scope_fragment_is_missed():
    src = (KNEX + "\nconst r = knex.raw('?', [1]);"
                  "\nexport async function h(req: any, db: any) { const alias = r; "
                  "alias.wrap(req.query.p, ''); await db.query(alias); }")
    assert [f for f in findings(src) if f.vuln_class.name == "SQLI"]


@pytest.mark.xfail(strict=True, reason="intraprocedural: a callee mutating its fragment argument "
                                       "is not modelled")
def test_mutation_by_a_callee_is_missed():
    assert sqli_sinks(RAW + "addPrefix(r, req.query.p); await db.query(r);")


@pytest.mark.xfail(strict=True, reason="stores through methods are tracked only into local "
                                       "literal containers, not e.g. a Map")
def test_store_into_an_opaque_container_is_missed():
    assert sqli_sinks(RAW + "const m = new Map(); m.set('k', r); m.get('k').wrap(req.query.p, ''); "
                            "await db.query(r);")


@pytest.mark.xfail(strict=True, reason="groups are merged, not directional: mutating a fragment "
                                       "that contains r is treated as mutating r (conservative FP)")
def test_mutating_an_outer_fragment_does_not_reach_the_inner_one():
    assert not sqli_sinks(RAW + "const outer = knex.raw('?', [r]); outer.wrap(req.query.p, ''); "
                                "await db.query(r);")


# --- Origins: only verified knex.raw calls build fragments --------------------------------

@pytest.mark.parametrize("prelude, call", [
    ("", "db.raw('?', [id])"),                                                   # no origin
    ("const o = { raw: (...a: any[]) => a };", "o.raw('?', [id])"),              # spoofed object
    ("import knex from './knex'; const db = knex({});", "db.raw('?', [id])"),    # relative module
    (KNEX + " function f(knex: any) {}", "knex.raw('?', [id])"),                 # shadowed
    ("import postgres from 'postgres'; const sql = postgres();", "sql.raw('?', [id])"),  # other library
    (KNEX, "makeRaw('?', [id])"),                                                # unknown call
    (KNEX, "knex.raw`?${id}`"),                                                  # tagged
    (KNEX, "knex.other('?', [id])"),                                             # other method
    (KNEX, "knex('t').raw('?', [id])"),                                          # untraceable chain
])
def test_untrusted_raw_calls_are_not_fragments(prelude, call):
    # Not a fragment: its result is an unknown call, so the binding taint
    # reaches the outer builder and, as a binding, it is spliced (UNKNOWN).
    assert sqli_sinks(f"await knex('t').whereRaw({call});", prelude)
    assert sqli_sinks(f"const r = {call}; await db.query(r);", prelude)
    if prelude == KNEX:
        assert "`knex.raw(...)`" in sqli_sinks(f"const r = {call}; await knex.raw('?', [r]);", prelude)


def test_kind_tracking_only_with_a_knex_origin():
    def analyzers(src):
        pf = parse_source(src, "javascript")
        origins = resolve_origins(pf, _is_binding_or_assignment_target)
        return [FunctionTaintAnalyzer(pf, "t.js", {}, origins=origins)]
    assert analyzers(KNEX)[0]._track_kinds
    assert analyzers("import knex from 'knex';")[0]._track_kinds
    assert not analyzers("const x = 1;")[0]._track_kinds
    assert not analyzers("import { Pool } from 'pg';")[0]._track_kinds
    assert not analyzers("import knex from './knex';")[0]._track_kinds


def test_existing_examples_from_phase_2b1_still_hold():
    assert not sqli_sinks("await knex('users').whereRaw(knex.raw('id = ?', [id]));")
    assert sqli_sinks("await knex('t').whereRaw(knex.raw('a = ' + id));")
    assert "CODE_INJECTION" in classes("eval(knex.raw('x = ' + id, []));")


# --- Performance: operation counts only ------------------------------------------

def _work(src: str) -> tuple[int, int, list]:
    pf = parse_source(src, "javascript")
    assert not pf.root.has_error
    shadowed = find_shadowed_builtins(pf)
    origins = resolve_origins(pf, _is_binding_or_assignment_target)
    evals = kinds = 0
    out = []
    for scope in collect_scope_roots(pf.root):
        a = FunctionTaintAnalyzer(pf, "t.js", {}, shadowed_builtins=shadowed, origins=origins)
        out += a.analyze(scope)
        evals += a.eval_node_visits
        kinds += a.kind_node_visits
    return evals, kinds, out


def test_many_knex_raw_calls_are_linear():
    def src(n):
        body = "".join(f"const r{i} = knex.raw('a = ?', [req.query.v{i}, r{i - 1 if i else 0}]);\n"
                       f"knex('t').whereRaw(r{i});\n" for i in range(n))
        return KNEX + "\nfunction h(req) {\n" + body + "}"
    e1, k1, _ = _work(src(500))
    e2, k2, f2 = _work(src(1000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert k2 <= 20 * 1000
    assert not [f for f in f2 if f.vuln_class.name == "SQLI"]


def test_large_binding_arrays_are_linear():
    def src(n):
        items = ", ".join(f"req.query.v{i}" for i in range(n))
        return KNEX + f"\nfunction h(req) {{ knex('t').whereRaw(knex.raw('?', [{items}])); }}"
    _, k1, _ = _work(src(2000))
    _, k2, _ = _work(src(4000))
    assert k2 <= 2.5 * k1 + 10, (k1, k2)


@pytest.mark.parametrize("make", [
    lambda d: "[" * d + "req.query.id" + "]" * d,                          # nested arrays
    lambda d: "(" * d + "req.query.id" + ")" * d,                          # nested parentheses
    lambda d: " || ".join(["req.query.id"] * d),                           # long logical chain
    lambda d: "c ? " * d + "req.query.id" + " : 'x'" * d,                   # nested ternaries
    lambda d: "req.query.id" + ".trim()" * d,                              # long inert chain
])
def test_deep_bindings_do_not_recurse(make):
    depth = 3000
    src = KNEX + f"\nfunction h(req, c) {{ knex('t').whereRaw(knex.raw('?', [{make(depth)}])); }}"
    _, kinds, out = _work(src)
    assert kinds <= 6 * depth + 50
    assert not [f for f in out if f.vuln_class.name == "SQLI"]


def test_deeply_nested_fragments_are_linear():
    def src(n):
        expr = "knex.raw('?', [req.query.id])"
        for _ in range(n):
            expr = f"knex.raw('?', [{expr}])"
        return KNEX + f"\nfunction h(req) {{ knex('t').whereRaw({expr}); }}"
    e1, k1, f1 = _work(src(300))
    e2, k2, f2 = _work(src(600))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert not [f for f in f2 if f.vuln_class.name == "SQLI"]


def test_files_without_knex_do_no_kind_work():
    n = 2000
    body = "".join(f"const a{i} = [req.query.v{i}]; db.query('S ' + a{i}.x);\n" for i in range(n))
    _, kinds, out = _work("function h(req) {\n" + body + "}")
    assert kinds == 0
    assert len([f for f in out if f.vuln_class.name == "SQLI"]) == n


def test_long_assignment_chains_stay_linear_with_kinds():
    def src(n):
        return KNEX + "\nfunction h(req) { " + " = ".join(f"a{i}" for i in range(n)) + " = [req.query.id]; }"
    e1, k1, _ = _work(src(2000))
    e2, k2, _ = _work(src(4000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)


def test_many_aliases_and_mutations_are_linear():
    def src(n):
        body = "".join(f"const r{i} = knex.raw('a = ?', [req.query.v{i}]); const a{i} = r{i}; "
                       f"const b{i} = a{i}; b{i}.wrap(req.query.p{i}, ''); db.query(r{i});\n" for i in range(n))
        return KNEX + "\nfunction h(req, db) {\n" + body + "}"
    e1, k1, f1 = _work(src(500))
    e2, k2, f2 = _work(src(1000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert len([f for f in f2 if f.vuln_class.name == "SQLI"]) == 1000


def test_mutations_of_one_large_group_are_linear():
    # Every fragment contains the previous one (one alias group) and each is
    # mutated: lazy group taint keeps this linear (no per-member update).
    def src(n):
        body = "".join(f"const r{i} = knex.raw('?', [req.query.v{i}, r{i - 1 if i else 0}]); "
                       f"r{i}.wrap(req.query.p{i}, '');\n" for i in range(n))
        return KNEX + "\nfunction h(req, db) {\n" + body + "db.query(r0);\n}"
    e1, k1, f1 = _work(src(500))
    e2, k2, f2 = _work(src(1000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert [f for f in f2 if f.vuln_class.name == "SQLI"]


@pytest.mark.parametrize("make", [
    lambda d: "r" + ".wrap(req.query.p, '')" * d,                          # long mutating chain
    lambda d: "list.push(" + "keep(" * d + "r" + ")" * d + ")",            # deeply nested calls
    lambda d: "list.push(" + "o.m(" * d + "r" + ")" * d + ")",             # nested method calls
])
def test_deep_alias_expressions_do_not_recurse_and_are_linear(make):
    def src(d):
        return (KNEX + "\nfunction h(req, db, keep, o) { const r = knex.raw('?', [req.query.id]); "
                f"const list = []; {make(d)}; db.query(r); }}")
    e1, k1, _ = _work(src(1500))
    e2, k2, out = _work(src(3000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)


@pytest.mark.parametrize("make, sqli, d", [
    # long chains of known fragment methods: each link's kind is computed
    # once per chain (_fragment_chain_kind), not once per link
    (lambda d: "r" + ".wrap('(', ')').timeout(1)" * d, False, 1500),
    (lambda d: "await knex.raw('?', [r" + ".wrap('(', ')').timeout(1)" * d + "])", False, 1500),
    (lambda d: "await knex.raw('?', [r" + ".timeout(1)" * d + ".wrap(req.query.p, '')])", True, 1500),
    # nested builders behind a safe method: each inner builder is deferred
    # to the walker, not re-evaluated by every enclosing level (depth as in
    # test_deeply_nested_fragments_are_linear: origin resolution, outside
    # this phase, is slower on very deep nesting)
    (lambda d: "await " + "knex.raw('?', [" * d + "req.query.id" + "]).wrap('(', ')')" * d, False, 300),
])
def test_fragment_method_chains_are_linear(make, sqli, d):
    def src(d):
        return (KNEX + "\nasync function h(req) { const r = knex.raw('a = ?', [req.query.id]); "
                f"{make(d)}; }}")
    e1, k1, _ = _work(src(d))
    e2, k2, out = _work(src(2 * d))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert bool([f for f in out if f.vuln_class.name == "SQLI"]) == sqli
