"""P1 phase 2A -- class-specific taint and numeric/boolean coercions.

Coercions are the only sanitizers in phase 2A:
  * Number / parseInt / parseFloat / BigInt (+ Number.parseInt/parseFloat)
    neutralize SQLI, COMMAND_INJECTION, XSS, CODE_INJECTION, PATH_TRAVERSAL,
    but NOT SSRF (a number can be a decimal IP or a port);
  * Boolean neutralizes all six classes.
Only real, unshadowed built-ins count. Sanitization survives data movement
and an explicit list of operations; any other call restores taint.
"""
import pytest

from sast.models import VulnClass
from sast.parser import parse_source
from sast.taint import labels
from sast.taint.tracker import (
    FunctionTaintAnalyzer,
    analyze_file,
    collect_scope_roots,
    find_shadowed_builtins,
)


def findings(src: str, language: str = "javascript"):
    pf = parse_source(src, language, virtual_path="t.js")
    return analyze_file(pf, "t.js")


def classes(src: str, language: str = "javascript") -> set[str]:
    return {f.vuln_class.name for f in findings(src, language)}


def fn(body: str, prelude: str = "") -> str:
    return f"{prelude}\nfunction h(req) {{ {body} }}"


def xfail(reason: str):
    return pytest.mark.xfail(reason=reason, strict=True)


# One sink per taint class; `{v}` is the value under test.
SINKS = {
    "SQLI": "db.query('SELECT * FROM t WHERE id = ' + {v});",
    "COMMAND_INJECTION": "exec('kill ' + {v});",
    "XSS": "el.innerHTML = '<b>' + {v};",
    "CODE_INJECTION": "eval({v});",
    "PATH_TRAVERSAL": "fs.readFile('./files/' + {v});",
    "SSRF": "axios.get('http://' + {v} + '/x');",
}
NON_SSRF = [c for c in SINKS if c != "SSRF"]
NUMERIC = ["Number", "parseInt", "parseFloat", "BigInt", "Number.parseInt", "Number.parseFloat"]


def at_sink(cls: str, value: str, prelude: str = "") -> set[str]:
    return classes(fn(SINKS[cls].format(v=value), prelude))


# --- Coercions: class-specific -------------------------------------------------

@pytest.mark.parametrize("coercion", NUMERIC)
@pytest.mark.parametrize("cls", NON_SSRF)
def test_numeric_coercion_neutralizes_non_ssrf_classes(coercion, cls):
    assert cls not in at_sink(cls, f"{coercion}(req.query.a)")


@pytest.mark.parametrize("coercion", NUMERIC)
def test_numeric_coercion_does_not_neutralize_ssrf(coercion):
    assert "SSRF" in at_sink("SSRF", f"{coercion}(req.query.a)")


def test_decimal_ip_and_port_ssrf_are_reported():
    assert "SSRF" in classes(fn("axios.get('http://' + Number(req.query.ip));"))          # 2130706433
    assert "SSRF" in classes(fn("fetch('http://internal:' + parseInt(req.query.p) + '/');"))  # port scan


@pytest.mark.parametrize("cls", list(SINKS))
def test_boolean_neutralizes_every_class(cls):
    assert cls not in at_sink(cls, "Boolean(req.query.a)")


@pytest.mark.parametrize("cls", list(SINKS))
def test_raw_value_reaches_every_sink(cls):
    # Control: the sink table itself detects raw input for every class.
    assert cls in at_sink(cls, "req.query.a")


@pytest.mark.parametrize("call", [
    "window.Number(req.query.a)", "globalThis.parseInt(req.query.a)",
    "global.parseFloat(req.query.a)", "self.Boolean(req.query.a)",
    "(Number as any)(req.query.a)",
])
def test_coercion_through_global_object_or_ts_wrapper(call):
    src = fn(f"eval({call});")
    assert "CODE_INJECTION" not in classes(src, language="typescript")


# --- Coercions: exact built-ins only ---------------------------------------------

@pytest.mark.parametrize("call", [
    "myLib.Number(req.query.a)", "v.parseFloat(req.query.a)", "obj.parseInt(req.query.a)",
    "utils.Boolean(req.query.a)", "x.Number.parseInt(req.query.a)",
    "getNumber()(req.query.a)", "Number(req.query.a)(req.query.b)", "(0, Number)(req.query.a)",
    "Number['parseInt'](req.query.a)", "new Number(req.query.a)",
])
def test_lookalike_calls_are_not_coercions(call):
    assert "CODE_INJECTION" in classes(fn(f"eval({call});"))


@pytest.mark.parametrize("prelude", [
    "function parseInt(s) { return s; }",
    "const parseInt = (s) => s;",
    "let { parseInt } = helpers;",
    "const [parseInt] = helpers;",
    "import { parseInt } from './my-parse';",
    "import parseInt from './my-parse';",
    "import * as parseInt from './my-parse';",
    "const parseInt = require('./my-parse');",
    "function other(parseInt) {}",
    "function other({ parseInt }) {}",
    "function other(parseInt = 1) {}",
    "const other = parseInt => parseInt;",
    "try {} catch (parseInt) {}",
    "for (const parseInt of helpers) {}",
    "class parseInt {}",
    "parseInt = (s) => s;",
    "window.parseInt = (s) => s;",
    "globalThis.parseInt = (s) => s;",
])
def test_shadowed_or_reassigned_builtin_is_not_trusted(prelude):
    assert "CODE_INJECTION" in classes(fn("eval(parseInt(req.query.a));", prelude))


@pytest.mark.parametrize("prelude, call", [
    ("Number.parseInt = (s) => s;", "Number.parseInt(req.query.a)"),
    ("Number.parseInt = (s) => s;", "Number(req.query.a)"),             # file-wide, conservative
    ("globalThis.Number.parseInt = (s) => s;", "Number.parseInt(req.query.a)"),
    ("const window = { parseInt: (s) => s };", "window.parseInt(req.query.a)"),
    ("function Number(s) { return s; }", "window.Number(req.query.a)"),  # conservative
])
def test_reassigned_namespace_or_global_object_is_not_trusted(prelude, call):
    assert "CODE_INJECTION" in classes(fn(f"eval({call});", prelude))


def test_shadowing_one_builtin_does_not_affect_others():
    src = fn("eval(Number(req.query.a)); eval(parseInt(req.query.b));", "function parseInt(s) { return s; }")
    fs = [f for f in findings(src) if f.vuln_class.name == "CODE_INJECTION"]
    assert len(fs) == 1 and "req.query.b" in fs[0].tainted_source


def test_reading_a_builtin_is_not_shadowing():
    # Reads / property keys / method names must not be mistaken for bindings.
    prelude = ("const f = parseInt; const o = { parseInt: 1, Number }; o.parseInt = 2;"
               " class C { parseInt() {} } console.log(Number.MAX_VALUE);")
    assert "CODE_INJECTION" not in classes(fn("eval(parseInt(req.query.a));", prelude))


def test_find_shadowed_builtins_reports_names():
    pf = parse_source("function parseInt(s){} window.Number = 1; const self = this; String(1);", "javascript")
    assert find_shadowed_builtins(pf) == frozenset({"parseInt", "Number", "self"})


@xfail("P1 phase 3: built-in shadowing is file-wide; a binding in an unrelated function disables trust")
def test_fp_file_wide_shadowing():
    src = "function other(parseInt) { return parseInt; }\nfunction h(req) { eval(parseInt(req.query.a)); }"
    assert "CODE_INJECTION" not in classes(src)


# --- Preserving operations: every method, positive and negative --------------------
# `n` is a numeric-sanitized value; `s` is its string form. Positive cases
# use literal / no arguments; negative cases give the attacker an argument
# or apply the method to a raw value.

PRELUDE_N = "const n = Number(req.query.a); const s = String(n);"

PRESERVING = {
    # method: (positive expressions, negative expressions)
    "toString": (["n.toString()", "n.toString(10)", "n.toString(2)", "n.toString(8)"],
                 ["n.toString(16)", "n.toString(36)", "n.toString(req.query.r)", "n.toString(r)",
                  "req.query.a.toString()"]),
    "toFixed": (["n.toFixed(2)", "n.toFixed()"], ["n.toFixed(req.query.d)", "req.query.a.toFixed(2)"]),
    "toPrecision": (["n.toPrecision(3)"], ["n.toPrecision(req.query.d)", "req.query.a.toPrecision(3)"]),
    "toExponential": (["n.toExponential(2)"], ["n.toExponential(req.query.d)", "req.query.a.toExponential(2)"]),
    "valueOf": (["n.valueOf()"], ["req.query.a.valueOf()", "(s + req.query.b).valueOf()"]),
    "trim": (["s.trim()"], ["req.query.a.trim()", "(s + req.query.b).trim()"]),
    "trimStart": (["s.trimStart()"], ["req.query.a.trimStart()"]),
    "trimEnd": (["s.trimEnd()"], ["req.query.a.trimEnd()"]),
    "toLowerCase": (["s.toLowerCase()"], ["req.query.a.toLowerCase()"]),
    "toUpperCase": (["s.toUpperCase()"], ["req.query.a.toUpperCase()"]),
    "slice": (["s.slice(0, 3)", "s.slice(1)"], ["s.slice(req.query.i)", "req.query.a.slice(0, 3)"]),
    "substring": (["s.substring(0, 3)"], ["s.substring(req.query.i)", "req.query.a.substring(0)"]),
    "substr": (["s.substr(1, 2)"], ["s.substr(req.query.i)", "req.query.a.substr(0)"]),
    "at": (["s.at(0)"], ["s.at(req.query.i)", "req.query.a.at(0)"]),
    "charAt": (["s.charAt(0)"], ["s.charAt(req.query.i)", "req.query.a.charAt(0)"]),
    "padStart": (["s.padStart(8, '0')", "s.padStart(8)"], ["s.padStart(8, req.query.f)", "req.query.a.padStart(8)"]),
    "padEnd": (["s.padEnd(8, '0')"], ["s.padEnd(8, req.query.f)", "req.query.a.padEnd(8)"]),
    "split": (["s.split('.')"], ["s.split(req.query.sep)", "req.query.a.split('.')"]),
    "join": (["[n, 1].join(',')", "s.split('.').join('-')"], ["[n].join(req.query.sep)", "[n, req.query.b].join(',')"]),
}


def _preserving_cases(index: int):
    return [(m, e) for m, cases in PRESERVING.items() for e in cases[index]]


@pytest.mark.parametrize("method, expr", _preserving_cases(0))
def test_preserving_method_keeps_numeric_sanitization(method, expr):
    src = fn(PRELUDE_N + f"db.query('SELECT ' + {expr}); exec('kill ' + {expr});")
    assert not ({"SQLI", "COMMAND_INJECTION"} & classes(src))
    # Guard against a vacuous pass: the same expression on raw input is flagged.
    raw = fn(f"const n = req.query.a; const s = n; db.query('SELECT ' + {expr});")
    assert "SQLI" in classes(raw)


@pytest.mark.parametrize("method, expr", _preserving_cases(1))
def test_preserving_method_with_attacker_argument_or_raw_receiver_is_tainted(method, expr):
    assert "SQLI" in classes(fn(PRELUDE_N + f"const r = req.query.r; db.query('SELECT ' + {expr});"))


@pytest.mark.parametrize("method, expr", _preserving_cases(0))
def test_preserving_method_does_not_neutralize_ssrf(method, expr):
    assert "SSRF" in classes(fn(PRELUDE_N + f"fetch('http://' + {expr});"))


@pytest.mark.parametrize("expr", [
    "[n].join(String(Number(req.query.sep)))",
    "s.padStart(8, String(Number(req.query.f)))",
    "s.slice(Number(req.query.i))",
    "n.toFixed(Number(req.query.d))",
])
def test_preserving_method_arguments_are_evaluated_independently(expr):
    # Only the *receiver* keeps its sanitization through a preserving
    # method. Arguments are independent inputs to an operation that is not
    # known to preserve *their* guarantee, so their sanitization is
    # restored. Conservative: an attacker-chosen numeric index or pad string
    # is reported (documented false-positive risk).
    assert "SQLI" in classes(fn(PRELUDE_N + f"db.query('SELECT ' + {expr});"))


def test_every_preserving_method_is_covered_by_tests():
    from sast.rules.sinks_sources import PRESERVING_METHODS
    assert set(PRESERVING) == set(PRESERVING_METHODS["numeric"]) == set(PRESERVING_METHODS["boolean"])


@pytest.mark.parametrize("expr", [
    "s.replace('1', 'x')", "s.replaceAll('1', 'x')", "s.concat('x')", "s.repeat(2)",
    "n.toLocaleString()", "s.normalize()", "s.format()", "s.anything()", "n.toString(16)",
])
def test_non_preserving_methods_restore_taint(expr):
    assert "SQLI" in classes(fn(PRELUDE_N + f"db.query('SELECT ' + {expr});"))


def test_preserving_function_string():
    assert "SQLI" not in classes(fn("db.query('S ' + String(Number(req.query.a)));"))
    assert "SQLI" not in classes(fn("db.query('S ' + String(Boolean(req.query.a)));"))
    assert "SQLI" in classes(fn("db.query('S ' + String(req.query.a));"))
    assert "SQLI" in classes(fn("db.query('S ' + String(Number(req.query.a)));", "const String = (x) => x;"))


def test_boolean_preserving_method():
    assert "SQLI" not in classes(fn("db.query('S ' + Boolean(req.query.a).toString());"))


# --- Unknown calls restore sanitization (decision 3) ------------------------------

@pytest.mark.parametrize("expr", [
    "fmt(Number(req.query.a))", "JSON.stringify(Number(req.query.a))",
    "encodeURIComponent(Number(req.query.a))", "util.format('%d', Number(req.query.a))",
    "new Wrapper(Number(req.query.a))", "lookup(n)", "obj.method(n)", "fmt(n.toFixed(2))",
])
def test_unknown_call_restores_sanitized_taint(expr):
    assert "SQLI" in classes(fn(PRELUDE_N + f"db.query('SELECT ' + {expr});"))


def test_unknown_call_on_clean_value_stays_clean():
    assert "SQLI" not in classes(fn("db.query('SELECT ' + fmt(42));"))


def test_unknown_call_origin_is_the_restored_input():
    fs = findings(fn("db.query('SELECT ' + fmt(Number(req.query.a)));"))
    assert len(fs) == 1 and "req.query.a" in fs[0].tainted_source


# --- Reassignment, compound assignment, concatenation (clarification 2) ------------

@pytest.mark.parametrize("body", [
    # raw -> sanitized: a later definite assignment replaces the raw value
    "let n = req.query.a; n = Number(n); db.query('S ' + n);",
    "let n = req.query.a; n = Number(req.query.a); n = String(n); db.query('S ' + n);",
    # sanitized -> clean literal
    "let n = Number(req.query.a); n = 5; db.query('S ' + n);",
    # compound with clean operands keeps sanitization
    "let n = Number(req.query.a); n += 1; db.query('S ' + n);",
    "let n = Number(req.query.a); n = n + 1; db.query('S ' + n);",
    # chain
    "let a, b; a = b = Number(req.query.a); db.query('S ' + a + b);",
    # declaration list
    "const a = Number(req.query.a), b = a; db.query('S ' + b);",
])
def test_definite_reassignment_and_clean_compounds(body):
    assert "SQLI" not in classes(fn(body))


@pytest.mark.parametrize("body", [
    # sanitized -> raw
    "let n = Number(req.query.a); n = req.query.b; db.query('S ' + n);",
    # compound assignment joins: raw added to a sanitized value
    "let n = Number(req.query.a); n += req.query.b; db.query('S ' + n);",
    "let n = Number(req.query.a); n = n + req.query.b; db.query('S ' + n);",
    "let n = Number(req.query.a); n ||= req.query.b; db.query('S ' + n);",
    "let n = Number(req.query.a); n ??= req.query.b; db.query('S ' + n);",
    # chain with a compound link
    "let a, n = Number(req.query.a); a = n += req.query.b; db.query('S ' + a);",
])
def test_raw_input_after_sanitization_is_tainted(body):
    assert "SQLI" in classes(fn(body))


@pytest.mark.parametrize("expr, tainted", [
    ("'S ' + Number(req.query.a)", False),
    ("`S ${Number(req.query.a)}`", False),
    ("Number(req.query.a) + req.query.b", True),
    ("`${Number(req.query.a)}${req.query.b}`", True),
    ("(c ? Number(req.query.a) : 1)", False),
    ("(c ? Number(req.query.a) : req.query.b)", True),
    ("(Number(req.query.a) || req.query.b)", True),
    ("[Number(req.query.a), 2]", False),
    ("[Number(req.query.a), req.query.b]", True),
])
def test_concatenation_and_data_movement(expr, tainted):
    assert ("SQLI" in classes(fn(f"const c = 1; db.query({expr});"))) is tainted


# --- Phase 1 paths carry class-specific state ---------------------------------

@pytest.mark.parametrize("body", [
    "const { a } = { a: Number(req.query.x) }; db.query('S ' + a);",
    "const [a] = [Number(req.query.x)]; db.query('S ' + a);",
    "const { a = 1 } = { a: Number(req.query.x) }; db.query('S ' + a);",
    "let a; ({ a } = { a: Number(req.query.x) }); db.query('S ' + a);",
    "const o = {}; o.x = Number(req.query.x); db.query('S ' + o.x);",
    "const o = {}; o.x = Number(req.query.x); o.y = 2; db.query('S ' + o.x);",
    "const o = { n: Number(req.query.x) }; db.query('S ' + o.n);",
    "for (const n of [Number(req.query.x)]) { db.query('S ' + n); }",
    "let o = {}; o.x = req.query.x; o = {}; db.query('S ' + o.x);",  # definite reassignment clears
])
def test_sanitized_state_through_phase1_paths(body):
    assert "SQLI" not in classes(fn(body))


@pytest.mark.parametrize("body", [
    # a raw default may be used instead of the sanitized value
    "const { a = req.query.y } = { a: Number(req.query.x) }; db.query('S ' + a);",
    # field-insensitive: the raw field taints the whole object
    "const { a } = { a: Number(req.query.x), b: req.query.y }; db.query('S ' + a);",
    "const o = {}; o.x = req.query.a; o.y = Number(req.query.b); db.query('S ' + o.y);",
    # a sanitized store never clears earlier raw taint (weak update)
    "const o = {}; o.x = req.query.a; o.x = Number(req.query.b); db.query('S ' + o.x);",
    "for (const n of [Number(req.query.x), req.query.y]) { db.query('S ' + n); }",
])
def test_raw_taint_survives_phase1_paths(body):
    assert "SQLI" in classes(fn(body))


@pytest.mark.parametrize("body", [
    # A value sanitized for *every* class (Boolean) is not clean: it keeps
    # its sanitized state through stores / compounds / bindings, so a later
    # unknown call can restore it.
    "const o = {}; o.x = Boolean(req.query.a); db.query('S ' + fmt(o.x));",
    "let b = 's'; b += Boolean(req.query.a); db.query('S ' + fmt(b));",
    "const { a } = { a: Boolean(req.query.x) }; db.query('S ' + fmt(a));",
    "const b = Boolean(req.query.a); db.query('S ' + fmt(b));",
])
def test_fully_sanitized_value_keeps_state_and_can_be_restored(body):
    assert "SQLI" in classes(fn(body))
    # ...while without the unknown call it is safe.
    assert "SQLI" not in classes(fn(body.replace("fmt(", "(")))


@pytest.mark.parametrize("body", [
    "const { a } = { a: Number(req.query.x) }; fetch('http://' + a);",
    "const o = {}; o.x = Number(req.query.x); fetch('http://' + o.x);",
    "let a, b; a = b = Number(req.query.x); fetch('http://' + a);",
    "for (const n of [Number(req.query.x)]) { fetch('http://' + n); }",
])
def test_numeric_value_still_reaches_ssrf_through_phase1_paths(body):
    assert "SSRF" in classes(fn(body))


# --- Origins are per class ---------------------------------------------------------

def test_finding_cites_input_live_for_its_class():
    fs = findings(fn("eval(Number(req.query.a) + req.query.b);"))
    assert len(fs) == 1 and "req.query.b" in fs[0].tainted_source
    fs = findings(fn("axios.get('http://' + Number(req.query.a) + req.query.b);"))
    assert len(fs) == 1 and "req.query.a" in fs[0].tainted_source


# --- The labels module (unit level) -------------------------------------------

def test_labels_join_live_wins_and_restore():
    numeric = labels.coerce(labels.source("src"), "numeric",
                            labels.class_mask([VulnClass.SQLI, VulnClass.XSS]))
    assert not numeric.is_live_for(VulnClass.SQLI) and numeric.is_live_for(VulnClass.SSRF)
    assert numeric.sanitized == (("numeric", labels.class_mask([VulnClass.SQLI, VulnClass.XSS])),)
    joined = labels.join(numeric, labels.source("raw"))
    assert joined.live == labels.ALL_CLASSES and joined.sanitized == ()
    assert labels.restore(numeric).live == labels.ALL_CLASSES
    assert labels.preserve(numeric, lambda k: True) == numeric
    assert labels.preserve(numeric, lambda k: False).live == labels.ALL_CLASSES
    assert labels.join(labels.CLEAN, numeric) is numeric
    assert labels.coerce(labels.CLEAN, "numeric", labels.ALL_CLASSES) is labels.CLEAN


def test_labels_join_prefers_live_origin():
    sanitized = labels.coerce(labels.source("a"), "numeric", labels.class_mask([VulnClass.SQLI]))
    joined = labels.join(sanitized, labels.source("b"))
    assert joined.origin_for(VulnClass.SQLI) == "b"
    assert joined.origin_for(VulnClass.SSRF) == "a"


# --- Performance: operation counts, no timing -----------------------------------------

N = 5000


def work(src: str) -> int:
    pf = parse_source(src, "javascript", virtual_path="t.js")
    cache: dict = {}
    shadowed = find_shadowed_builtins(pf)
    total = 0
    for scope in collect_scope_roots(pf.root):
        a = FunctionTaintAnalyzer(pf, "t.js", cache, shadowed_builtins=shadowed)
        a.analyze(scope)
        total += a.eval_node_visits
    return total


def test_concatenation_of_sanitized_terms_is_linear():
    # No early exit is possible (every term is live only for SSRF).
    terms = " + ".join(["Number(req.query.x)"] * N)
    src = f"function h(req) {{ db.query({terms}); }}"
    w = work(src)
    assert w <= 12 * N, w
    assert "SQLI" not in classes(src)


def test_nested_unknown_calls_are_linear_and_recursion_safe():
    depth = 3000
    src = "function h(req) { eval(" + "f(" * depth + "Number(req.query.x)" + ")" * depth + "); }"
    assert work(src) <= 6 * depth
    assert "CODE_INJECTION" in classes(src)


def test_long_preserving_method_chain_is_linear():
    depth = 3000
    src = "function h(req) { eval(String(Number(req.query.x))" + ".trim()" * depth + "); }"
    assert work(src) <= 6 * depth
    assert "CODE_INJECTION" not in classes(src)


def test_raw_source_still_short_circuits():
    # `+` nests to the left, so the first operand sits at the bottom of an
    # N-deep left spine; reaching it costs ~N visits (as before phase 2A).
    # Once it is found live for every class, the N right-hand literals are
    # skipped: ~N visits in total instead of ~2N.
    terms = " + ".join(["req.query.x"] + ["'a'"] * N)
    src = f"function h(req) {{ eval({terms}); }}"
    w = work(src)
    assert w <= N + 10, w
    no_source = " + ".join(["'b'"] + ["'a'"] * N)
    assert work(f"function h(req) {{ eval({no_source}); }}") >= 2 * N  # control: full walk


def test_shadow_pass_handles_deep_nesting_and_strings():
    depth = 5000
    deep = "const x = " + "[" * depth + "parseInt" + "]" * depth + ";"
    assert find_shadowed_builtins(parse_source(deep, "javascript")) == frozenset()
    deep_bind = "(" * depth + "parseInt = (s) => s" + ")" * depth + ";"
    assert find_shadowed_builtins(parse_source(deep_bind, "javascript")) == frozenset({"parseInt"})
    # Names inside strings, comments, templates, or longer names are ignored.
    text = "const a = 'parseInt = 1'; // function Number() {}\nconst b = `${'Number'}`; const parseIntX = 1, $Number = 2;"
    assert find_shadowed_builtins(parse_source(text, "javascript")) == frozenset()


# --- TypeScript declarations that shadow built-ins ------------------------------
# Parsed as TypeScript and checked for parse errors, so a negative case
# cannot pass because the parser gave up (in JavaScript, `enum` is an ERROR).

def _ts_shadowed(prelude: str, language: str = "typescript") -> frozenset[str]:
    pf = parse_source(prelude, language)
    assert not pf.root.has_error, f"{prelude!r} did not parse as {language}"
    return find_shadowed_builtins(pf)


def _ts_flags_eval(prelude: str, call: str = "parseInt", language: str = "typescript") -> bool:
    src = f"{prelude}\nfunction h(req: any) {{ eval({call}(req.query.a)); }}"
    pf = parse_source(src, language, virtual_path="t.ts")
    assert not pf.root.has_error
    return any(f.vuln_class.name == "CODE_INJECTION" for f in analyze_file(pf, "t.ts"))


TS_SHADOWING = [
    # (declaration, shadowed name)
    ("enum parseInt { A }", "parseInt"),
    ("const enum Number { A = 1 }", "Number"),
    ("declare enum parseInt { A }", "parseInt"),
    ("namespace parseInt { export const x = 1; }", "parseInt"),
    ("declare namespace parseInt { }", "parseInt"),
    ("module parseInt { }", "parseInt"),
    ("namespace parseInt.Inner { }", "parseInt"),          # dotted: root is declared
    ("namespace Number.A.B { }", "Number"),                # deeper dotted name
    ("declare function parseInt(s: string): string;", "parseInt"),
    ("function parseInt(s: string): string;\nfunction parseInt(s: any) { return s; }", "parseInt"),  # overload
    ("declare global { function parseInt(s: string): string; }", "parseInt"),  # conservative
    ("declare const parseInt: (s: string) => string;", "parseInt"),
    ("class parseInt { }", "parseInt"),                    # TS names classes with type_identifier
    ("abstract class Number { }", "Number"),
    ("declare class Number { }", "Number"),
    ("export enum parseInt { A }", "parseInt"),
]


@pytest.mark.parametrize("language", ["typescript", "tsx"])
@pytest.mark.parametrize("prelude, name", TS_SHADOWING)
def test_ts_declaration_shadows_builtin(prelude, name, language):
    assert name in _ts_shadowed(prelude, language)
    assert _ts_flags_eval(prelude, call=name, language=language)


TS_NOT_SHADOWING = [
    # (declaration, minimal-pair positive that differs only in the name position)
    ("enum E { parseInt, Number = 2 }", "enum parseInt { A }"),           # members are properties
    ("namespace Utils { export const x = parseInt('1'); }", "namespace parseInt { }"),  # read inside
    ("namespace A.parseInt { }", "namespace parseInt.A { }"),             # only the root binds
    ("namespace A.B.parseInt { }", "namespace parseInt.B.A { }"),
    ("declare module 'parseInt' { }", "module parseInt { }"),             # string name
    ("interface Number { x: 1 }", "class Number { x = 1 }"),              # type-only
    ("type parseInt = string;", "enum parseInt { A }"),                   # type-only
    ("let n: Number = 1;", "let Number = 1;"),                            # annotation
    ("function f<parseInt>(x: parseInt) { return x; }", "function f(parseInt: any) { return parseInt; }"),
]


@pytest.mark.parametrize("prelude, positive", TS_NOT_SHADOWING)
def test_ts_non_binding_occurrence_does_not_shadow(prelude, positive):
    name = "Number" if "Number" in positive else "parseInt"
    assert _ts_shadowed(prelude) == frozenset()
    assert not _ts_flags_eval(prelude, call=name)
    # Control: the minimal-pair binding *is* detected, so the negative above
    # is not passing because the name or construct is ignored entirely.
    assert name in _ts_shadowed(positive)
    assert _ts_flags_eval(positive, call=name)
