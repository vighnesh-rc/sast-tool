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


# --- P0 regression tests ------------------------------------------------------

import sast.scanner as scanner_mod
from sast.scanner import discover_files

VULN_JS = "function h(req) { eval(req.query.a); }\n"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_example_safe_routes_are_not_flagged():
    result = scan_path(EXAMPLES_DIR / "vulnerable_app.js")
    # Lines 60-69 hold the "safe" routes in the example app.
    assert not [f for f in result.findings if f.line >= 60]


def test_project_under_ignored_dir_name_is_still_scanned(tmp_path):
    # Regression: ignore-dir matching used the absolute path, so a project
    # living under e.g. `.../build/` or `.../vendor/` scanned 0 files.
    project = tmp_path / "build" / "vendor" / "myapp"
    _write(project / "src" / "app.js", VULN_JS)
    files = discover_files(project)
    assert [p.name for p in files] == ["app.js"]
    result = scan_path(project)
    assert result.files_scanned == 1
    assert any(f.vuln_class.name == "CODE_INJECTION" for f in result.findings)


def test_ignored_dirs_inside_target_are_pruned(tmp_path):
    _write(tmp_path / "src" / "app.js", VULN_JS)
    _write(tmp_path / "node_modules" / "lib" / "index.js", VULN_JS)
    _write(tmp_path / "src" / "dist" / "bundle.js", VULN_JS)
    files = discover_files(tmp_path)
    assert [p.relative_to(tmp_path).as_posix() for p in files] == ["src/app.js"]


def test_explicit_empty_ignore_set_disables_ignoring(tmp_path):
    _write(tmp_path / "node_modules" / "index.js", VULN_JS)
    assert len(discover_files(tmp_path, ignore_dirs=set())) == 1


def test_discovery_skips_non_source_files(tmp_path):
    _write(tmp_path / "a.js", VULN_JS)
    _write(tmp_path / "README.md", "eval(req.query.a)")
    assert [p.name for p in discover_files(tmp_path)] == ["a.js"]


def test_analysis_crash_in_one_file_does_not_abort_scan(tmp_path, monkeypatch):
    # Regression: only parsing was guarded; an exception in the taint engine
    # aborted the whole scan.
    bad = _write(tmp_path / "bad.js", VULN_JS)
    _write(tmp_path / "good.js", VULN_JS)
    real = scanner_mod.analyze_file

    def flaky(parsed, rel):
        if parsed.path == bad:
            raise RuntimeError("boom")
        return real(parsed, rel)

    monkeypatch.setattr(scanner_mod, "analyze_file", flaky)
    result = scan_path(tmp_path)
    assert result.files_scanned == 1
    assert any("bad.js" in s and "boom" in s for s in result.files_skipped)
    assert [f.file_path for f in result.findings if f.vuln_class.name == "CODE_INJECTION"] == ["good.js"]


def test_pattern_rule_crash_in_one_file_does_not_abort_scan(tmp_path, monkeypatch):
    _write(tmp_path / "a.js", VULN_JS)
    _write(tmp_path / "b.js", VULN_JS)

    def boom(text, rel):
        if rel == "a.js":
            raise ValueError("regex exploded")
        return []

    monkeypatch.setattr(scanner_mod, "scan_lines", boom)
    result = scan_path(tmp_path)
    assert result.files_scanned == 1
    assert any("a.js" in s for s in result.files_skipped)


def test_oversized_file_is_skipped_with_reason(tmp_path):
    big = _write(tmp_path / "big.js", "// x\n" * 1000)
    _write(tmp_path / "small.js", VULN_JS)
    result = scan_path(tmp_path, max_file_bytes=big.stat().st_size - 1)
    assert result.files_scanned == 1
    assert any("big.js" in s and "size" in s for s in result.files_skipped)


def test_minified_files_are_skipped_with_reason(tmp_path):
    _write(tmp_path / "vendor.min.js", VULN_JS)
    _write(tmp_path / "app.js", VULN_JS)
    result = scan_path(tmp_path)
    assert result.files_scanned == 1
    assert any("vendor.min.js" in s and "minified" in s for s in result.files_skipped)


def test_explicit_single_minified_file_is_still_scanned(tmp_path):
    # Naming a file directly is an explicit request; don't second-guess it.
    target = _write(tmp_path / "vendor.min.js", VULN_JS)
    result = scan_path(target)
    assert result.files_scanned == 1


def test_huge_minified_style_line_does_not_crash(tmp_path):
    terms = "+".join(["'a'"] * 5000)
    _write(tmp_path / "gen.js", f"var s={terms};eval(req.query.a);")
    result = scan_path(tmp_path)
    assert result.files_scanned == 1
    assert result.files_skipped == []
