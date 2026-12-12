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
