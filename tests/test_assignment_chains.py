"""Assignment chains (`a = b = c = v`, `exports.a = exports.b = ... = void 0`):
taint semantics and linear-time guarantees.

Performance is asserted with the analyzer's work counter
(`FunctionTaintAnalyzer.eval_node_visits`), never with wall-clock time, so
the tests are deterministic. The counter covers every expression node
examined during taint evaluation and every assignment-chain link collected,
so both "re-evaluate the RHS at every link" and "re-walk the chain from
every inner link" regressions show up as quadratic counts.
"""
import pytest

from sast.parser import parse_source
from sast.taint.tracker import FunctionTaintAnalyzer, analyze_file, collect_scope_roots

N = 5000


def work(src: str, language: str = "javascript") -> int:
    """Total evaluation work for analyzing `src` (mirrors analyze_file)."""
    pf = parse_source(src, language, virtual_path="t.js")
    cache: dict = {}
    total = 0
    for scope in collect_scope_roots(pf.root):
        analyzer = FunctionTaintAnalyzer(pf, "t.js", cache)
        analyzer.analyze(scope)
        total += analyzer.eval_node_visits
    return total


def classes(src: str, language: str = "javascript") -> set[str]:
    pf = parse_source(src, language, virtual_path="t.js")
    return {f.vuln_class.name for f in analyze_file(pf, "t.js")}


def property_chain(n: int, value: str = "1") -> str:
    return "function h(){ " + " = ".join(f"o.a{i}" for i in range(n)) + f" = {value}; }}"


def variable_chain(n: int, value: str = "1") -> str:
    return "function h(){ " + " = ".join(f"a{i}" for i in range(n)) + f" = {value}; }}"


def tsc_exports_chain(n: int) -> str:
    # The shape TypeScript emits for CommonJS modules.
    return ('"use strict";\nObject.defineProperty(exports, "__esModule", { value: true });\n'
            + " = ".join(f"exports.export{i}" for i in range(n)) + " = void 0;\n")


# --- Linear work (operation counts, no timing) -------------------------------

@pytest.mark.parametrize("builder", [property_chain, variable_chain, tsc_exports_chain],
                         ids=["property", "variable", "tsc-exports"])
def test_chain_work_is_linear(builder):
    w = work(builder(N))
    # Quadratic behaviour would be ~N*N/2 = 12.5M units; linear is a small multiple of N.
    assert w <= 3 * N, w
    # Doubling the chain must not quadruple the work.
    assert work(builder(2 * N)) <= 2.5 * max(w, 1) + 10


def test_declarator_initialized_with_chain_is_linear():
    src = "function h(){ const x = " + " = ".join(f"a{i}" for i in range(N)) + " = 1; }"
    assert work(src) <= 3 * N


def test_chain_value_is_evaluated_once():
    # A 1000-term innermost value must be evaluated once, not once per link.
    big_value = "+".join(["'s'"] * 1000)
    w = work(property_chain(N, big_value))
    assert w <= 3 * N + 3 * 1000, w


def test_chain_with_tainted_value_is_linear_and_detected():
    src = "function h(req){ " + " = ".join(f"a{i}" for i in range(N)) + " = req.query.x; eval(a0); }"
    assert work(src) <= 4 * N
    assert "CODE_INJECTION" in classes(src)


def test_long_chain_does_not_crash():
    # Recursion safety: chain collection is iterative.
    assert "CODE_INJECTION" not in classes(property_chain(2 * N))


# --- Chain semantics ---------------------------------------------------------

def test_every_chain_target_receives_the_value():
    src = "function h(req){ let a, b; a = b = req.query.x; eval(a); eval(b); }"
    pf = parse_source(src, "javascript")
    assert len([f for f in analyze_file(pf, "t.js") if f.vuln_class.name == "CODE_INJECTION"]) == 2


def test_chain_property_and_variable_targets():
    assert "CODE_INJECTION" in classes("function h(req){ let y; const o = {}; o.x = y = req.query.a; eval(y); }")
    assert "CODE_INJECTION" in classes("function h(req){ let y; const o = {}; y = o.x = req.query.a; eval(o.x); }")


def test_chain_with_safe_value_clears_all_targets():
    assert "CODE_INJECTION" not in classes(
        "function h(req){ let a = req.query.x, b = req.query.y; a = b = 's'; eval(a); eval(b); }")


def test_parenthesized_chain_link():
    assert "CODE_INJECTION" in classes("function h(req){ let a, b; a = (b = req.query.x); eval(a); }")


def test_augmented_link_passes_old_value_outward():
    # `b += 's'` evaluates to (old tainted b) + 's'.
    assert "CODE_INJECTION" in classes("function h(req){ let a, b = req.query.x; a = b += 's'; eval(a); }")
    assert "CODE_INJECTION" in classes("function h(req){ let a, b = 's'; a = b += req.query.x; eval(a); eval(b); }")


def test_augmented_link_with_safe_operands_stays_clean():
    assert "CODE_INJECTION" not in classes("function h(req){ let a, b = 's'; a = b += 't'; eval(a); }")


def test_destructuring_link_keeps_access_path():
    # `a = ({ query: q } = req)`: q reads req.query, a receives req itself.
    assert "CODE_INJECTION" in classes("function h(req){ let a, q; a = ({ query: q } = req); eval(q); }")


def test_sink_property_in_chain_is_reported_at_every_sink():
    src = "function h(req){ el.innerHTML = el2.innerHTML = req.query.x; }"
    pf = parse_source(src, "javascript")
    xss = [f for f in analyze_file(pf, "t.js") if f.vuln_class.name == "XSS"]
    assert len(xss) == 2
    assert {f.sink for f in xss} == {"`el.innerHTML`", "`el2.innerHTML`"}


def test_sink_property_in_middle_of_chain_still_passes_value():
    src = "function h(req){ let a; a = el.innerHTML = req.query.x; eval(a); }"
    assert {"XSS", "CODE_INJECTION"} <= classes(src)


# --- Value of an assignment expression -----------------------------------------

def test_assignment_expression_value_is_its_right_hand_side():
    # The old (tainted) value of `a` is overwritten and must not count.
    assert "CODE_INJECTION" not in classes("function h(req){ let a = req.query.x; eval(a = 's'); }")
    assert "CODE_INJECTION" in classes("function h(req){ let a; eval(a = req.query.x); }")


def test_augmented_assignment_expression_value_includes_old_value():
    assert "CODE_INJECTION" in classes("function h(req){ let s = req.query.x; eval(s += 'y'); }")
