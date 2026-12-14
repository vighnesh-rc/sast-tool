"""P1 phase 1 -- pattern binding: destructuring, shorthand properties,
for...of / for...in bindings and (field-insensitive) object stores.

Each feature has positive tests (taint must reach the sink) and negative
tests (no taint, no finding). Known, deliberately-accepted imprecision is
pinned with strict xfails so a later phase that fixes it is noticed.
"""
import pytest

from sast.parser import parse_source
from sast.taint.tracker import analyze_file


def findings(src: str, language: str = "javascript"):
    pf = parse_source(src, language, virtual_path="t.js")
    return analyze_file(pf, "t.js")


def classes(src: str, language: str = "javascript") -> set[str]:
    return {f.vuln_class.name for f in findings(src, language)}


def xfail(reason: str):
    return pytest.mark.xfail(reason=reason, strict=True)


# --- Object destructuring: positive -------------------------------------------

@pytest.mark.parametrize("src", [
    # renamed key
    "function h(req){ const { id: userId } = req.query; eval(userId); }",
    # nested pattern
    "function h(req){ const { a: { b } } = req.body; eval(b); }",
    # destructuring the request object itself: `{ query } = req` reads req.query
    "function h(req){ const { query } = req; eval(query.a); }",
    "function h(req){ const { body: { cmd } } = req; eval(cmd); }",
    # string-literal key
    "function h(req){ const { 'id': x } = req.query; eval(x); }",
    # default value does not hide a tainted property
    "function h(req){ const { a = 'x' } = req.query; eval(a); }",
    # a tainted default taints the binding even for a safe object
    "function h(req){ const { a = req.query.x } = {}; eval(a); }",
    "function h(req){ const { a: b = req.query.x } = {}; eval(b); }",
    # object rest
    "function h(req){ const { id, ...rest } = req.body; eval(rest.x); }",
    # var / let declarations
    "function h(req){ var { a } = req.body; eval(a); }",
    "function h(req){ let { a } = req.body; eval(a); }",
])
def test_object_destructuring_propagates_taint(src):
    assert "CODE_INJECTION" in classes(src)


def test_destructuring_from_source_member_reports_virtual_path():
    fs = findings("function h(req){ const { query } = req; eval(query.a); }")
    assert len(fs) == 1
    assert "req.query" in fs[0].tainted_source


def test_typescript_typed_destructuring():
    src = "function h(req: any){ const { id }: { id: string } = req.body; eval(id); }"
    assert "CODE_INJECTION" in classes(src, language="typescript")


# --- Object destructuring: negative -------------------------------------------

@pytest.mark.parametrize("src", [
    # literal object
    "function h(){ const { a } = { a: 'x' }; eval(a); }",
    # a key that happens to be named like a source on a non-source object
    "function h(db){ const { query } = db; eval(query); }",
    # untainted default
    "function h(){ const { a = 'x' } = {}; eval(a); }",
    # computed key from a safe object
    "function h(k){ const { [k]: v } = { a: 1 }; eval(v); }",
    # the virtual path is not built through a call: `req()` is not a request
    "function h(req){ const { query } = req(); eval(query); }",
    # reassignment after destructuring clears taint (strong update)
    "function h(req){ let { a } = req.query; a = 's'; eval(a); }",
    # a non-source property of the request object
    "function h(req){ const { method } = req; eval(method); }",
])
def test_object_destructuring_safe_values_not_flagged(src):
    assert "CODE_INJECTION" not in classes(src)


def test_pattern_declaration_without_initializer_binds_nothing():
    # `const { a };` is a syntax error, but tree-sitter recovers it as a
    # variable_declarator whose name is an object_pattern and which has no
    # value. That reaches the "pattern without initializer" branch, which
    # must neither crash nor bind anything.
    assert "CODE_INJECTION" not in classes("function h(req){ const { a }; eval(a); }")


def test_pattern_declaration_without_initializer_keeps_existing_taint():
    # The recovered `const { a };` must not *clear* an earlier tainted `a`
    # either: no value means no assignment happened.
    assert "CODE_INJECTION" in classes("function h(req){ let a = req.query.x; const { a: b }; eval(a); }")


def test_plain_declaration_without_initializer_is_untainted():
    # `let y;` (plain identifier, no value) leaves `y` untainted even though
    # another variable in the scope is tainted.
    assert "CODE_INJECTION" not in classes("function h(req){ let x = req.query.a; let y; eval(y); }")


# --- Array destructuring ---------------------------------------------------------

@pytest.mark.parametrize("src", [
    "function h(req){ const [first] = req.body.list; eval(first); }",
    "function h(){ const [, , script] = process.argv; eval(script); }",
    "function h(req){ const [a, ...more] = req.body.list; eval(more); }",
    "function h(req){ const [x = 'd'] = req.body.list; eval(x); }",
    "function h(req){ const [x = req.query.d] = []; eval(x); }",
    "function h(req){ const [[inner]] = req.body.m; eval(inner); }",
    "function h(req){ const [{ cmd }] = req.body.jobs; eval(cmd); }",
])
def test_array_destructuring_propagates_taint(src):
    assert "CODE_INJECTION" in classes(src)


@pytest.mark.parametrize("src", [
    "function h(){ const [a] = ['x']; eval(a); }",
    "function h(){ const [a = 'd'] = []; eval(a); }",
])
def test_array_destructuring_safe_values_not_flagged(src):
    assert "CODE_INJECTION" not in classes(src)


# --- Assignment destructuring ---------------------------------------------------

def test_assignment_destructuring_propagates_taint():
    assert "CODE_INJECTION" in classes("function h(req){ let a; ({ a } = req.body); eval(a); }")
    assert "CODE_INJECTION" in classes("function h(req){ let a; [a] = req.body.l; eval(a); }")


def test_assignment_destructuring_into_property_taints_object():
    assert "CODE_INJECTION" in classes("function h(req){ const o = {}; ({ a: o.p } = req.body); eval(o.p); }")


def test_assignment_destructuring_from_safe_value_clears_taint():
    assert "CODE_INJECTION" not in classes(
        "function h(req){ let a = req.query.a; ({ a } = { a: 's' }); eval(a); }")


# --- Shorthand properties -----------------------------------------------------

@pytest.mark.parametrize("src", [
    "function h(req){ const cmd = req.query.c; eval(JSON.stringify({ cmd })); }",
    "function h(req){ const cmd = req.query.c; const o = { cmd, mode: 'x' }; eval(o); }",
    "function h(req){ const cmd = req.query.c; eval({ outer: { cmd } }); }",
])
def test_shorthand_property_propagates_taint(src):
    assert "CODE_INJECTION" in classes(src)


def test_shorthand_property_with_safe_value_not_flagged():
    assert "SSRF" not in classes("function h(){ const url = 'https://example.com'; axios.get({ url }); }")


def test_shorthand_property_name_alone_is_not_taint():
    # `{ query }` reads a *local* named query, not req.query.
    assert "CODE_INJECTION" not in classes("function h(req){ const query = 's'; eval({ query }); }")


# --- for...of / for...in -------------------------------------------------------

@pytest.mark.parametrize("src", [
    "function h(req){ for (const [k, v] of Object.entries(req.query)) { eval(v); } }",
    "function h(req){ for (const { cmd } of req.body.jobs) { eval(cmd); } }",
    # keys of a parsed request body are attacker-chosen
    "function h(req){ for (const k in req.body) { eval(k); } }",
    # loop variable without a declaration
    "function h(req){ let k; for (k of req.query.l) { eval(k); } }",
    "async function h(req){ for await (const k of req.body.s) { eval(k); } }",
    # store into a property as the loop target
    "function h(req){ const o = {}; for (o.x of req.query.l) { eval(o.x); } }",
    # var loop binding is still visible after the loop
    "function h(req){ for (var k of req.query.l) {} eval(k); }",
])
def test_for_loop_binding_propagates_taint(src):
    assert "CODE_INJECTION" in classes(src)


def test_for_of_origin_description():
    fs = findings("function h(req){ for (const k of req.query.list) { eval(k); } }")
    assert len(fs) == 1
    assert fs[0].tainted_source.startswith("element of")


@pytest.mark.parametrize("src", [
    "function h(){ for (const k of ['a', 'b']) { eval(k); } }",
    "function h(){ for (const k in { a: 1 }) { eval(k); } }",
    # re-binding an existing tainted variable from a safe iterable
    "function h(req){ let k = req.query.a; for (k of ['x']) {} eval(k); }",
    # classic for loops are unaffected
    "function h(req){ for (let i = 0; i < 3; i++) { eval(i); } }",
])
def test_for_loop_binding_safe_values_not_flagged(src):
    assert "CODE_INJECTION" not in classes(src)


# --- Object / property stores (field-insensitive, weak update) -----------------

@pytest.mark.parametrize("src", [
    "function h(req){ const o = {}; o.a.b = req.query.x; eval(o.a.b); }",
    "function h(req, k){ const o = {}; o[k] = req.query.x; eval(o[k]); }",
    "function h(req){ const o = {}; o.x += req.query.x; eval(o.x); }",
    # a later safe store must not clear taint held by another field (weak update)
    "function h(req){ const o = {}; o.x = req.query.a; o.y = 'safe'; eval(o.x); }",
])
def test_property_store_taints_object(src):
    assert "CODE_INJECTION" in classes(src)


@pytest.mark.parametrize("src", [
    "function h(){ const o = {}; o.x = 'safe'; eval(o.x); }",
    "function h(req){ const a = {}, b = {}; a.x = req.query.q; eval(b.x); }",
])
def test_property_store_safe_or_unrelated_not_flagged(src):
    assert "CODE_INJECTION" not in classes(src)


@pytest.mark.parametrize("src", [
    # A store whose root is not a variable must taint *nothing*. Each case
    # reads a local whose name matches a node inside the store target, so a
    # root resolver that wrongly returned the property name (`x`), the
    # callee (`get`) or the index (`k`) would produce a finding here.
    "function h(req){ const x = 's'; this.x = req.query.q; eval(x); }",
    "function h(req){ const get = 's'; get().x = req.query.q; eval(get); }",
    "function h(req){ const x = 's'; get().x = req.query.q; eval(x); }",
    "function h(req){ const k = 's'; this[k] = req.query.q; eval(k); }",
])
def test_store_through_non_variable_root_taints_nothing(src):
    assert "CODE_INJECTION" not in classes(src)


def test_property_sink_still_reported_on_store():
    # The store-tracking path must not bypass the existing DOM sink check.
    assert "XSS" in classes("function h(req){ el.innerHTML = req.query.a; }")
    assert "XSS" in classes("function h(req){ el.innerHTML += req.query.a; }")


# --- Sink-property stores do not taint the receiver ---------------------------

@pytest.mark.parametrize("prop", ["innerHTML", "outerHTML"])
def test_sink_property_store_reports_sink_but_does_not_taint_receiver(prop):
    src = f"function h(req){{ el.{prop} = req.query.a; eval(el.id); db.query('S' + el.value); }}"
    found = classes(src)
    assert "XSS" in found                    # the sink itself is still reported
    assert "CODE_INJECTION" not in found     # ...but `el` is not tainted data
    assert "SQLI" not in found


def test_sink_property_augmented_store_does_not_taint_receiver():
    found = classes("function h(req){ el.innerHTML += req.query.a; eval(el.id); }")
    assert "XSS" in found and "CODE_INJECTION" not in found


def test_non_sink_property_store_still_taints_receiver():
    # The exemption is only for sink properties; ordinary fields keep the
    # (field-insensitive) behaviour.
    assert "CODE_INJECTION" in classes("function h(req){ const o = {}; o.html = req.query.a; eval(o.html); }")


# --- Destructuring source paths: key validity ----------------------------------

@pytest.mark.parametrize("src", [
    # "query.x" is ONE property name, not the path req.query.x
    "function h(req){ const { 'query.x': v } = req; eval(v); }",
    "function h(req){ const { 'body.cmd': v } = req; eval(v); }",
    # non-identifier string keys and numeric keys never extend the path
    "function h(req){ const { 'query-x': v } = req; eval(v); }",
    "function h(req){ const { 0: v } = req; eval(v); }",
    "function h(req){ const { '': v } = req; eval(v); }",
])
def test_non_identifier_keys_do_not_fabricate_source_paths(src):
    assert "CODE_INJECTION" not in classes(src)


@pytest.mark.parametrize("src", [
    # a quoted key that IS a valid identifier still reads req.query
    "function h(req){ const { 'query': q } = req; eval(q.a); }",
    "function h(req){ const { \"body\": b } = req; eval(b); }",
    # non-identifier keys on an already-tainted value are still tainted
    "function h(req){ const { 'x-forwarded-for': ip } = req.headers; eval(ip); }",
    "function h(req){ const { 0: first } = req.body.list; eval(first); }",
])
def test_identifier_string_keys_and_tainted_values_still_propagate(src):
    assert "CODE_INJECTION" in classes(src)


# --- TypeScript wrappers are transparent ---------------------------------------

@pytest.mark.parametrize("src", [
    "function h(req: any){ const { query } = req as any; eval(query.a); }",
    "function h(req: any){ const { query } = req!; eval(query.a); }",
    "function h(req: any){ const { query } = req satisfies object; eval(query.a); }",
    "function h(req: any){ const { query } = (req as any)!; eval(query.a); }",
    "function h(req: any){ const { cmd } = (req as Request).body; eval(cmd); }",
    "function h(req: any){ eval((req as any).query.a); }",
    "function h(req: any){ eval(req!.query.a); }",
    "function h(req: any){ const o = {}; (o as any).x = req.query.a; eval(o); }",
    "function h(req: any){ const o: any = {}; o!.x = req.query.a; eval(o); }",
])
def test_typescript_wrappers_are_transparent(src):
    assert "CODE_INJECTION" in classes(src, language="typescript")


@pytest.mark.parametrize("src", [
    "function h(db: any){ const { query } = db as any; eval(query); }",
    "function h(){ const { a } = ({ a: 's' } as any); eval(a); }",
    "function h(req: any){ const o: any = {}; (o as any).x = 's'; eval(o); }",
])
def test_typescript_wrappers_do_not_create_taint(src):
    assert "CODE_INJECTION" not in classes(src, language="typescript")


# --- Default values are evaluated in binding order -------------------------------

@pytest.mark.parametrize("src", [
    "function h(req){ const { a = req.query.x, b = a } = {}; eval(b); }",
    "function h(req){ const [a = req.query.x, b = a] = []; eval(b); }",
    "function h(req){ const { a = req.query.x, c: { b = a } = {} } = {}; eval(b); }",
])
def test_later_default_sees_earlier_binding(src):
    assert "CODE_INJECTION" in classes(src)


def test_later_default_sees_new_safe_binding_not_old_taint():
    # The outer `a` is tainted, but the pattern rebinds `a` to 's' before
    # `b = a` is evaluated, so `b` is safe.
    assert "CODE_INJECTION" not in classes(
        "function h(req){ let a = req.query.x, b; ({ a = 's', b = a } = {}); eval(b); }")


def test_value_is_evaluated_before_any_binding():
    # Swap semantics: the RHS is evaluated once, before the targets change.
    assert "CODE_INJECTION" in classes(
        "function h(req){ let a = req.query.x, b = 's'; [a, b] = [b, a]; eval(b); }")


# --- Sequential declarators -------------------------------------------------

def test_sequential_declarators_see_earlier_pattern_bindings():
    assert "CODE_INJECTION" in classes("function h(req){ const { a } = req.body, b = a; eval(b); }")
    assert "CODE_INJECTION" in classes("function h(req){ const [a] = req.body.l, { c } = { c: a }; eval(c); }")


def test_sequential_declarators_safe():
    assert "CODE_INJECTION" not in classes("function h(req){ const { a } = { a: 1 }, b = a; eval(b); }")


# --- JSX / TSX ----------------------------------------------------------------

@pytest.mark.parametrize("language", ["javascript", "tsx"])
def test_destructuring_inside_component(language):
    param = "req: any" if language == "tsx" else "req"
    src = (f"const C = ({param}) => {{ const {{ a }} = req.query; const o = {{ a }};"
           f" for (const k of req.body.l) {{ eval(k); }} eval(o); return <div>{{a}}</div>; }};")
    pf = parse_source(src, language, virtual_path="t.jsx")
    found = analyze_file(pf, "t.jsx")
    assert len([f for f in found if f.vuln_class.name == "CODE_INJECTION"]) == 2


def test_tsx_safe_component_not_flagged():
    src = "const C = () => { const { a } = { a: 's' }; eval(a); return <div>{a}</div>; };"
    assert "CODE_INJECTION" not in classes(src, language="tsx")


# --- One finding per sink -------------------------------------------------------

def test_one_finding_per_sink_despite_multiple_taint_routes():
    # `k` is tainted via destructuring, shorthand, a store and a loop; the
    # single sink must still yield exactly one finding.
    src = """
    function h(req) {
      const { a } = req.body;
      const o = { a };
      o.y = a;
      for (const k of [o, a]) { eval(k + a + o.y); }
    }
    """
    fs = findings(src)
    assert len(fs) == 1
    assert fs[0].vuln_class.name == "CODE_INJECTION"


def test_findings_are_unique_by_location():
    src = """
    function h(req) {
      const { a } = req.body;
      eval(a); db.query('S' + a); el.innerHTML = a; exec(a);
    }
    """
    fs = findings(src)
    keys = [(f.line, f.column, f.rule_id) for f in fs]
    assert len(keys) == len(set(keys)) == 4


# --- Recursion safety (P0 guarantee) ----------------------------------------

def test_deeply_nested_object_pattern_does_not_crash():
    depth = 3000
    pattern = "{ a: " * depth + "{ leaf }" + " }" * depth
    src = f"function h(req) {{ const {pattern} = req.body; eval(leaf); }}"
    assert "CODE_INJECTION" in classes(src)


def test_deeply_nested_array_pattern_does_not_crash():
    depth = 3000
    src = f"function h(req) {{ const {'[' * depth}leaf{']' * depth} = req.body.l; eval(leaf); }}"
    assert "CODE_INJECTION" in classes(src)


def test_wide_pattern_does_not_crash():
    keys = ", ".join(f"k{i}" for i in range(5000))
    src = f"function h(req) {{ const {{ {keys} }} = req.body; eval(k4999); }}"
    assert "CODE_INJECTION" in classes(src)


# --- Known limitations introduced or left by phase 1 --------------------------

@xfail("P2: field-insensitive -- a tainted store taints every field of the object")
def test_fp_field_insensitive_store():
    assert "CODE_INJECTION" not in classes("function h(req){ const o = {}; o.x = req.query.a; eval(o.y); }")


@xfail("P2: field-insensitive weak update -- a safe store never clears an earlier tainted one")
def test_fp_overwritten_field_stays_tainted():
    assert "CODE_INJECTION" not in classes(
        "function h(req){ const o = {}; o.x = req.query.a; o.x = 'safe'; eval(o.x); }")


@xfail("P2: stores through `this` are not tracked (needs access paths)")
def test_fn_this_property_store():
    assert "CODE_INJECTION" in classes("function h(req){ this.x = req.query.a; eval(this.x); }")


@xfail("P1 phase 3: a for-of loop variable shadows, not overwrites, an outer binding")
def test_fn_for_of_shadowing_clears_outer():
    assert "CODE_INJECTION" in classes(
        "function h(req){ const k = req.query.a; for (const k of ['x']) {} eval(k); }")


@xfail("P2: callback parameters of iteration methods (forEach/map) are not tainted")
def test_fn_foreach_callback_parameter():
    assert "CODE_INJECTION" in classes("function h(req){ req.query.list.forEach((k) => { eval(k); }); }")


# Accepted false positives of field-insensitive stores into framework objects
# (D1). One-level tracking of parameter objects is planned for phase 3.

@xfail("P1 phase 3: storing into req.session taints all of req (field-insensitive)")
def test_fp_req_session_store_taints_request():
    assert "SQLI" not in classes(
        "function h(req){ req.session.user = req.body.user; db.query('S' + req.user.id); }")


@xfail("P1 phase 3: storing into res.locals taints all of res (field-insensitive)")
def test_fp_res_locals_store_taints_response():
    assert "XSS" not in classes(
        "function h(req, res){ res.locals.user = req.body.user; res.send(res.statusCode); }")


def test_framework_store_still_taints_the_stored_field():
    # The intended flow through the stored field is a true positive, and must
    # survive any future precision work on the false positives above.
    assert "XSS" in classes("function h(req, res){ res.locals.u = req.body.u; res.send(res.locals.u); }")


# Parameters and catch clauses are not bound yet (phase 3 introduces binding
# resolution, which handles every binding form in one place).

@xfail("P1 phase 3: parameter default values are not bound")
def test_fn_parameter_default_value():
    assert "CODE_INJECTION" in classes("function h(req, x = req.query.a){ eval(x); }")


@xfail("P1 phase 3: destructured parameters with defaults are not bound")
def test_fn_destructured_parameter_default():
    assert "CODE_INJECTION" in classes("function h(req, { a } = req.body){ eval(a); }")


def test_parameter_default_with_safe_value_not_flagged():
    assert "CODE_INJECTION" not in classes("function h(req, x = 's'){ eval(x); }")


@xfail("P1 phase 3: catch-clause parameters (including destructuring) are not bound")
def test_fn_catch_clause_destructuring():
    assert "CODE_INJECTION" in classes(
        "function h(req){ try { run(req.body.s) } catch ({ message = req.query.m }) { eval(message); } }")


def test_catch_clause_destructuring_safe():
    assert "CODE_INJECTION" not in classes(
        "function h(){ try { run() } catch ({ message }) { eval(message); } }")
