from __future__ import annotations

from pathlib import Path

from sast.models import ScanResult
from sast.parser import language_for_path, parse_file
from sast.rules.pattern_rules import scan_lines
from sast.taint.tracker import analyze_file

DEFAULT_IGNORE_DIRS = {
    "node_modules", ".git", "dist", "build", ".next", "coverage",
    "vendor", ".venv", "venv", "__pycache__",
}


def discover_files(target: Path, ignore_dirs: set[str] = None) -> list[Path]:
    ignore_dirs = ignore_dirs or DEFAULT_IGNORE_DIRS
    if target.is_file():
        return [target]

    files: list[Path] = []
    for path in target.rglob("*"):
        if not path.is_file():
            continue
        if any(part in ignore_dirs for part in path.parts):
            continue
        if language_for_path(path) is not None:
            files.append(path)
    return sorted(files)


def scan_path(target: Path, base_dir: Path | None = None) -> ScanResult:
    base_dir = base_dir or (target if target.is_dir() else target.parent)
    result = ScanResult()

    for file_path in discover_files(target):
        try:
            rel = str(file_path.relative_to(base_dir))
        except ValueError:
            rel = str(file_path)
        try:
            parsed = parse_file(file_path)
        except Exception as exc:  # pragma: no cover - defensive
            result.files_skipped.append(f"{file_path}: {exc}")
            continue

        if parsed is None:
            result.files_skipped.append(str(file_path))
            continue

        result.files_scanned += 1

        # AST + taint-tracking rules.
        result.findings.extend(analyze_file(parsed, rel))

        # Line-based pattern rules (secrets, insecure randomness, etc.).
        source_text = parsed.source.decode("utf8", errors="replace")
        result.findings.extend(scan_lines(source_text, rel))

    return result
