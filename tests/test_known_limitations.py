"""Known limitations of the analysis engine, pinned as strict xfail tests.

Each test describes behaviour we *want* but do not have yet (see the P1/P2
items in the development roadmap). They are `strict=True`, so when a future
change makes one pass, pytest reports it as XPASS(strict) -> failure, which
is the cue to drop the marker and keep it as a normal regression test.
"""
import pytest

from sast.parser import parse_source
from sast.rules.pattern_rules import scan_lines
from sast.taint.tracker import analyze_file


def classes(src: str, language: str = "javascript") -> set[str]:
    pf = parse_source(src, language, virtual_path="t.js")
    return {f.vuln_class.name for f in analyze_file(pf, "t.js")}


def xfail(reason: str):
    return pytest.mark.xfail(reason=reason, strict=True)


# --- False negatives ------------------------------------------------------------

# Resolved in P1 phase 1 (pattern binding); kept as a regression test.
def test_fn_object_destructuring():
    assert "SQLI" in classes("function h(req){ const { id } = req.query; db.query('S' + id); }")


# Resolved in P1 phase 1 (pattern binding); kept as a regression test.
def test_fn_object_property_store():
    assert "CODE_INJECTION" in classes("function h(req){ const o = {}; o.x = req.query.a; eval(o.x); }")


# Resolved in P1 phase 1 (pattern binding); kept as a regression test.
def test_fn_shorthand_property():
    assert "SSRF" in classes(
        "function h(req){ const url = req.query.u; const opts = { url }; axios.get(opts); }")


# Resolved in P1 phase 1 (pattern binding); kept as a regression test.
def test_fn_for_of_binding():
    assert "CODE_INJECTION" in classes("function h(req){ for (const k of req.query.list) { eval(k); } }")


@xfail("P1: nested functions do not see the enclosing scope's taint (closures)")
def test_fn_closure_capture():
    assert "COMMAND_INJECTION" in classes(
        "function h(req){ const id = req.query.id; db.query('x', (e, r) => { exec(id); }); }")


@xfail("P1: module-level taint is not visible inside functions")
def test_fn_module_level_taint():
    assert "COMMAND_INJECTION" in classes("const input = process.argv[2]; function run(){ exec(input); }")


@xfail("P2: no CFG -- the last branch in document order wins")
def test_fn_if_else_branch_merge():
    assert "CODE_INJECTION" in classes(
        "function h(req, c){ let x; if (c) { x = req.query.a } else { x = 's' } eval(x); }")


@xfail("P1: block scoping / shadowing is not modelled")
def test_fn_block_shadowing():
    assert "CODE_INJECTION" in classes("function h(req){ let x = req.query.a; { let x = 's'; } eval(x); }")


@xfail("P3: fs.promises.* sinks are not registered")
def test_fn_fs_promises_sink():
    assert "PATH_TRAVERSAL" in classes("function h(req){ fs.promises.readFile(req.query.p); }")


@xfail("P3: React dangerouslySetInnerHTML is not a sink")
def test_fn_dangerously_set_inner_html():
    assert "XSS" in classes(
        "function C(req){ const x = req.query.a; return <div dangerouslySetInnerHTML={{__html: x}}/>; }")


# --- False positives ------------------------------------------------------------

@xfail("P1: sanitizers are not recognised (every call propagates taint)")
def test_fp_dompurify_sanitizer():
    assert "XSS" not in classes("function h(req){ el.innerHTML = DOMPurify.sanitize(req.query.a); }")


@xfail("P1: sink matching is suffix-based, so RegExp#exec looks like child_process.exec")
def test_fp_regexp_exec():
    assert "COMMAND_INJECTION" not in classes("function h(req){ /^[a-z]+$/.exec(req.query.a); }")


@xfail("P1: process.env is treated as attacker-controlled")
def test_fp_process_env_url():
    assert "SSRF" not in classes("function h(){ axios.get(`${process.env.API_URL}/users`); }")


@xfail("P1: sources are name-based, with no binding resolution")
def test_fp_local_object_named_req():
    assert "CODE_INJECTION" not in classes("function h(){ const req = {query: {id: 1}}; eval(req.query.id); }")


# --- Pattern rules --------------------------------------------------------------

@xfail("P3: the secret regex needs a word boundary, so prefixed names are missed")
def test_fn_prefixed_secret_name():
    assert scan_lines('const DB_PASSWORD = "s3cr3tvalue1";', "a.js")


@xfail("P3: quoted JSON-style keys are not matched")
def test_fn_quoted_secret_key():
    assert scan_lines('{"password": "s3cr3tvalue1"}', "a.js")


@xfail("P3: defensive __proto__ guards are flagged")
def test_fp_proto_guard():
    assert not scan_lines("if (key === '__proto__') continue;", "a.js")


@xfail("P3: block comments are not skipped")
def test_fp_block_comment():
    assert not scan_lines("/* Math.random() is bad */", "a.js")
