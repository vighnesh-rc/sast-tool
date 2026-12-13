"""Regression tests for report rendering (console / JSON / HTML)."""
import json

from sast.models import Finding, ScanResult, Severity, VulnClass
from sast.report import to_console, to_html, to_json

PAYLOAD = '<img src=x onerror="alert(1)">&'


def _hostile_finding() -> Finding:
    return Finding(
        rule_id="taint.xss",
        vuln_class=VulnClass.XSS,
        severity=Severity.HIGH,
        file_path=f"dir/{PAYLOAD}.js",
        line=1,
        column=1,
        message=f"msg {PAYLOAD}",
        snippet=f"snippet {PAYLOAD}",
        tainted_source=f"source {PAYLOAD}",
        sink=f"sink {PAYLOAD}",
        cwe=f"CWE-79{PAYLOAD}",
    )


def test_html_report_escapes_every_finding_field():
    # Regression: only `<`/`>` in the snippet were escaped; message, sink,
    # source, file and CWE were interpolated raw.
    html = to_html(ScanResult(findings=[_hostile_finding()], files_scanned=1))
    assert "<img" not in html
    assert 'onerror="' not in html
    assert html.count("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;") == 6


def test_html_report_escapes_taint_engine_output_end_to_end():
    from sast.parser import parse_source
    from sast.taint.tracker import analyze_file

    pf = parse_source("function h(req){ `<img src=x onerror=alert(1)>`.exec(req.query.a); }",
                      "javascript", "t.js")
    findings = analyze_file(pf, "t.js")
    assert findings, "precondition: the crafted file should produce a finding"
    html = to_html(ScanResult(findings=findings, files_scanned=1))
    assert "<img" not in html


def test_html_report_with_no_findings():
    html = to_html(ScanResult(files_scanned=3))
    assert "No findings" in html
    assert "Scanned 3 file(s)" in html


def test_console_report_is_ascii_safe_when_clean():
    # Regression: the clean-scan message contained an emoji that crashed
    # `print()` on Windows code pages such as cp1252.
    text = to_console(ScanResult(files_scanned=2), use_color=False)
    text.encode("cp1252")
    assert "no findings" in text


def test_console_report_without_color_has_no_ansi_codes():
    text = to_console(ScanResult(findings=[_hostile_finding()], files_scanned=1), use_color=False)
    assert "\033[" not in text


def test_json_report_is_valid_and_ascii():
    out = to_json(ScanResult(findings=[_hostile_finding()], files_scanned=1))
    out.encode("ascii")
    data = json.loads(out)
    assert data["findings"][0]["message"] == f"msg {PAYLOAD}"
