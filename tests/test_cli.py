"""Regression tests for the command-line entry point."""
import io
import sys

import pytest

import sast.cli as cli
from sast.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def _cp1252_stdout(monkeypatch) -> io.BytesIO:
    """Emulate stdout redirected to a file/pipe on a Windows cp1252 console."""
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", write_through=True)
    monkeypatch.setattr(sys, "stdout", stream)
    return raw


def test_clean_scan_on_cp1252_stdout_exits_ok(tmp_path, monkeypatch):
    # Regression: UnicodeEncodeError on the "no findings" emoji -> exit 1.
    target = tmp_path / "clean.js"
    target.write_text("const a = 1;\n", encoding="utf-8")
    raw = _cp1252_stdout(monkeypatch)
    assert main([str(target)]) == EXIT_OK
    assert b"no findings" in raw.getvalue()


@pytest.mark.parametrize("fmt", ["console", "html", "json"])
def test_non_ascii_source_on_cp1252_stdout_does_not_crash(tmp_path, monkeypatch, fmt):
    target = tmp_path / "app.js"
    # Non-ASCII inside the sink call so it lands in the finding's snippet.
    target.write_text('function h(req) { eval(req.query.a + "\u6f22\u5b57 \U0001F600"); }\n',
                      encoding="utf-8")
    raw = _cp1252_stdout(monkeypatch)
    assert main([str(target), "-f", fmt]) == EXIT_OK
    assert raw.getvalue()


def test_fail_on_threshold_returns_findings_exit_code(tmp_path, capsys):
    target = tmp_path / "app.js"
    target.write_text("function h(req) { eval(req.query.a); }\n", encoding="utf-8")
    assert main([str(target), "--fail-on", "HIGH"]) == EXIT_FINDINGS
    assert main([str(target), "--fail-on", "CRITICAL"]) == EXIT_FINDINGS


def test_fail_on_below_threshold_returns_ok(tmp_path, capsys):
    target = tmp_path / "app.js"
    target.write_text("const t = Math.random();\n", encoding="utf-8")  # MEDIUM only
    assert main([str(target), "--fail-on", "HIGH"]) == EXIT_OK


def test_missing_target_returns_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope")]) == EXIT_ERROR


def test_internal_scan_error_returns_error_exit_code(tmp_path, monkeypatch, capsys):
    # Internal failures must not be confused with "findings found" (exit 1).
    def explode(*a, **kw):
        raise RuntimeError("scanner bug")

    monkeypatch.setattr(cli, "scan_path", explode)
    target = tmp_path / "a.js"
    target.write_text("const a = 1;", encoding="utf-8")
    assert main([str(target)]) == EXIT_ERROR
    assert "scanner bug" in capsys.readouterr().err


def test_unwritable_output_path_returns_error_exit_code(tmp_path, capsys):
    target = tmp_path / "a.js"
    target.write_text("const a = 1;", encoding="utf-8")
    out_dir = tmp_path / "is_a_directory"
    out_dir.mkdir()
    assert main([str(target), "-f", "json", "-o", str(out_dir)]) == EXIT_ERROR
    assert "error" in capsys.readouterr().err.lower()


def test_output_file_is_written_as_utf8(tmp_path, capsys):
    target = tmp_path / "a.js"
    target.write_text('function h(req) { eval(req.query.a + "\u6f22"); }\n', encoding="utf-8")
    out = tmp_path / "report.html"
    assert main([str(target), "-f", "html", "-o", str(out)]) == EXIT_OK
    assert "\u6f22" in out.read_text(encoding="utf-8")


def test_max_file_size_flag_skips_large_files(tmp_path, capsys):
    target = tmp_path / "a.js"
    target.write_text("function h(req) { eval(req.query.a); }\n" * 100, encoding="utf-8")
    assert main([str(tmp_path), "--max-file-size", "1", "--fail-on", "INFO"]) == EXIT_OK
    assert "skipped" in capsys.readouterr().out
