"""Tests for the taint-tracking engine.

Run with: pytest
(requires `pip install -r requirements-dev.txt`)
"""
from sast.parser import parse_source
from sast.taint.tracker import analyze_file


def findings_for(js_source: str, language: str = "javascript"):
    pf = parse_source(js_source, language, virtual_path="test.js")
    return analyze_file(pf, "test.js")


def test_sql_injection_detected():
    src = """
    app.get('/user', (req, res) => {
      const id = req.query.id;
      const sql = "SELECT * FROM users WHERE id = " + id;
      db.query(sql);
    });
    """
    findings = findings_for(src)
    assert any(f.vuln_class.name == "SQLI" for f in findings)


def test_command_injection_detected():
    src = """
    app.get('/ping', (req, res) => {
      const host = req.query.host;
      exec("ping -c 1 " + host);
    });
    """
    findings = findings_for(src)
    assert any(f.vuln_class.name == "COMMAND_INJECTION" for f in findings)


def test_xss_via_innerhtml_detected():
    src = """
    function render(req) {
      const name = req.query.name;
      el.innerHTML = "Hello " + name;
    }
    """
    findings = findings_for(src)
    assert any(f.vuln_class.name == "XSS" for f in findings)


def test_path_traversal_detected():
    src = """
    app.get('/download', (req, res) => {
      const filename = req.query.file;
      fs.readFile("./uploads/" + filename, (err, data) => res.send(data));
    });
    """
    findings = findings_for(src)
    assert any(f.vuln_class.name == "PATH_TRAVERSAL" for f in findings)


def test_ssrf_detected():
    src = """
    app.get('/proxy', (req, res) => {
      const target = req.query.url;
      axios.get(target);
    });
    """
    findings = findings_for(src)
    assert any(f.vuln_class.name == "SSRF" for f in findings)


def test_eval_code_injection_detected():
    src = """
    app.get('/calc', (req, res) => {
      const expr = req.query.expr;
      eval(expr);
    });
    """
    findings = findings_for(src)
    assert any(f.vuln_class.name == "CODE_INJECTION" for f in findings)


def test_safe_static_query_not_flagged():
    src = """
    app.get('/safe', (req, res) => {
      db.query("SELECT * FROM users WHERE id = ?", [42]);
    });
    """
    findings = findings_for(src)
    assert not any(f.vuln_class.name == "SQLI" for f in findings)


def test_number_coercion_clears_taint():
    src = """
    app.get('/safe-user', (req, res) => {
      const id = Number(req.query.id);
      db.query("SELECT * FROM users WHERE id = " + id);
    });
    """
    findings = findings_for(src)
    assert not any(f.vuln_class.name == "SQLI" for f in findings)


def test_reassignment_clears_taint():
    src = """
    function f(req) {
      let x = req.query.q;
      x = "a safe constant";
      eval(x);
    }
    """
    findings = findings_for(src)
    assert not any(f.vuln_class.name == "CODE_INJECTION" for f in findings)


def test_typescript_source_is_parsed():
    src = """
    function handle(req: any, res: any): void {
      const bio: string = req.body.bio;
      el.innerHTML = bio;
    }
    """
    findings = findings_for(src, language="typescript")
    assert any(f.vuln_class.name == "XSS" for f in findings)


# --- P0 regression tests ------------------------------------------------------

def _classes(findings):
    return {f.vuln_class.name for f in findings}


def test_augmented_assignment_keeps_existing_taint():
    # Regression: `s += "..."` used to re-evaluate only the RHS and clear taint.
    src = """
    function h(req) {
      let s = req.query.a;
      s += " suffix";
      eval(s);
    }
    """
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_augmented_assignment_with_tainted_rhs_taints_target():
    src = """
    function h(req) {
      let s = "prefix ";
      s += req.query.a;
      eval(s);
    }
    """
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_augmented_assignment_with_safe_operands_stays_clean():
    src = """
    function h() {
      let s = "a";
      s += "b";
      eval(s);
    }
    """
    assert "CODE_INJECTION" not in _classes(findings_for(src))


def test_method_call_on_tainted_receiver_propagates():
    # Regression: `a.toLowerCase()` used to drop taint because only the call
    # arguments (not the receiver object) were inspected.
    src = """
    function h(req) {
      const a = req.query.a;
      const b = a.toLowerCase();
      eval(b);
    }
    """
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_chained_method_calls_on_tainted_receiver_propagate():
    src = """
    function h(req) {
      const a = req.query.a;
      exec(a.trim().split(" ").join(" "));
    }
    """
    assert "COMMAND_INJECTION" in _classes(findings_for(src))


def test_method_call_on_safe_receiver_stays_clean():
    src = """
    function h(req) {
      const a = "static";
      eval(a.toLowerCase());
    }
    """
    assert "CODE_INJECTION" not in _classes(findings_for(src))


def test_coercion_still_clears_taint_on_method_receiver():
    src = """
    function h(req) {
      const n = Number(req.query.id);
      db.query("SELECT * FROM t WHERE id = " + n.toFixed(0));
    }
    """
    assert "SQLI" not in _classes(findings_for(src))


def test_function_argument_body_is_not_treated_as_tainted_value():
    # Regression: the generic fallback used to descend into arrow-function
    # bodies, so `setTimeout(() => log(x))` was reported as code injection.
    src = """
    function h(req) {
      const x = req.query.a;
      setTimeout(() => { log(x); }, 10);
      setInterval(function () { log(x); }, 10);
    }
    """
    assert "CODE_INJECTION" not in _classes(findings_for(src))


def test_settimeout_with_tainted_string_still_flagged():
    src = """
    function h(req) {
      setTimeout("run(" + req.query.a + ")", 10);
    }
    """
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_new_function_constructor_detected():
    # Regression: `new Function(x)` is a new_expression, which was never checked.
    src = """
    function h(req) {
      const body = req.body.code;
      const fn = new Function(body);
    }
    """
    findings = findings_for(src)
    assert "CODE_INJECTION" in _classes(findings)
    assert any("new Function" in (f.sink or "") for f in findings)


def test_new_function_checks_every_argument():
    src = """
    function h(req) {
      new Function("a", "b", req.query.body);
    }
    """
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_new_function_with_static_body_not_flagged():
    src = """
    function h() {
      new Function("a", "return a + 1");
    }
    """
    assert "CODE_INJECTION" not in _classes(findings_for(src))


def test_new_expression_of_unrelated_class_not_flagged():
    src = """
    function h(req) {
      const u = new URL(req.query.u);
      const s = new Set([req.query.a]);
    }
    """
    assert findings_for(src) == []


def test_deeply_nested_concatenation_does_not_crash():
    # Regression: recursive evaluation hit RecursionError around ~1000 terms.
    terms = "+".join(["'a'"] * 5000)
    src = f"function h(req) {{ const s = {terms}; eval(s); }}"
    assert "CODE_INJECTION" not in _classes(findings_for(src))


def test_deeply_nested_concatenation_still_finds_taint():
    terms = "+".join(["req.query.a"] + ["'a'"] * 5000)
    src = f"function h(req) {{ eval({terms}); }}"
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_deeply_nested_blocks_do_not_crash():
    depth = 3000
    src = "function h(req) {" + "{" * depth + "eval(req.query.a);" + "}" * depth + "}"
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_long_method_chain_does_not_crash():
    chain = "".join(".then(f)" for _ in range(3000))
    src = f"function h(req) {{ eval(req.query.a{chain}); }}"
    assert "CODE_INJECTION" in _classes(findings_for(src))


def test_flatten_path_cache_matches_uncached_for_every_node():
    from pathlib import Path

    from sast.parser import walk
    from sast.taint.tracker import flatten_path

    examples = Path(__file__).parent.parent / "examples"
    src = (examples / "vulnerable_app.js").read_text(encoding="utf-8")
    src += "\nfoo.bar(1)(2).baz[qux].quux().x;\n(a.b).c;\nnew X.Y().z;\n"
    pf = parse_source(src, "javascript")
    cache: dict = {}
    nodes = list(walk(pf.root))
    # Populate the cache in reverse (outermost-last) and forward orders.
    for order in (list(reversed(nodes)), nodes):
        for node in order:
            assert flatten_path(node, pf, cache) == flatten_path(node, pf)
