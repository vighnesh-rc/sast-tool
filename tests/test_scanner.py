from pathlib import Path

from sast.scanner import scan_path

EXAMPLES_DIR = Path(__file__).parent.parent / "examples"


def test_scans_example_js_app_and_finds_expected_vuln_classes():
    result = scan_path(EXAMPLES_DIR / "vulnerable_app.js")
    classes_found = {f.vuln_class.name for f in result.findings}
    expected = {
        "SQLI", "COMMAND_INJECTION", "XSS", "PATH_TRAVERSAL",
        "SSRF", "CODE_INJECTION", "HARDCODED_SECRET", "INSECURE_RANDOMNESS",
    }
    assert expected.issubset(classes_found)
    assert result.files_scanned == 1


def test_scans_example_ts_app():
    result = scan_path(EXAMPLES_DIR / "vulnerable_app.ts")
    classes_found = {f.vuln_class.name for f in result.findings}
    assert "COMMAND_INJECTION" in classes_found
    assert "XSS" in classes_found
