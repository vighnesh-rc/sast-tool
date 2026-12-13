from __future__ import annotations

import os
from pathlib import Path

from sast.models import ScanResult
from sast.parser import language_for_path, parse_file
from sast.rules.pattern_rules import scan_lines
from sast.taint.tracker import analyze_file

DEFAULT_IGNORE_DIRS = {
    "node_modules", ".git", "dist", "build", ".next", "coverage",
    "vendor", ".venv", "venv", "__pycache__",
}

# Files above this size are skipped during directory scans: in JS/TS projects
# they are almost always generated bundles, and they dominate scan time.
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB

# Conventional suffixes for minified/bundled vendor code.
_MINIFIED_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs")


def is_minified_name(path: Path) -> bool:
    return path.name.lower().endswith(_MINIFIED_SUFFIXES)


def discover_files(target: Path, ignore_dirs: set[str] | None = None) -> list[Path]:
    """Return the scannable source files under `target`, sorted.

    Ignored directory names are matched only against directories *below*
    `target` (never against the target's own location), and ignored
    directories are pruned instead of walked, so `node_modules` is never
    traversed.
    """
    if ignore_dirs is None:
        ignore_dirs = DEFAULT_IGNORE_DIRS
    if target.is_file():
        return [target]

    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in ignore_dirs]
        for name in filenames:
            path = Path(dirpath) / name
            if language_for_path(path) is not None and path.is_file():
                files.append(path)
    return sorted(files)


def scan_path(
    target: Path,
    base_dir: Path | None = None,
    max_file_bytes: int | None = DEFAULT_MAX_FILE_BYTES,
) -> ScanResult:
    """Scan a file or directory.

    Every file is processed in isolation: an exception while parsing or
    analyzing one file records it in `files_skipped` (with the reason) and
    the scan continues with the next file.

    During directory scans, files larger than `max_file_bytes` (None
    disables the limit) and conventionally-named minified files
    (`*.min.js`) are skipped with a reason. A single file named explicitly
    as the target is always scanned.
    """
    base_dir = base_dir or (target if target.is_dir() else target.parent)
    explicit_file = target.is_file()
    result = ScanResult()

    for file_path in discover_files(target):
        try:
            rel = str(file_path.relative_to(base_dir))
        except ValueError:
            rel = str(file_path)

        if not explicit_file:
            if is_minified_name(file_path):
                result.files_skipped.append(f"{rel}: skipped (minified file)")
                continue
            if max_file_bytes is not None:
                try:
                    size = file_path.stat().st_size
                except OSError as exc:
                    result.files_skipped.append(f"{rel}: {exc}")
                    continue
                if size > max_file_bytes:
                    result.files_skipped.append(
                        f"{rel}: skipped (size {size} bytes exceeds limit of {max_file_bytes} bytes)")
                    continue

        try:
            parsed = parse_file(file_path)
        except Exception as exc:
            result.files_skipped.append(f"{rel}: parse error: {type(exc).__name__}: {exc}")
            continue

        if parsed is None:
            result.files_skipped.append(f"{rel}: unsupported file type")
            continue

        try:
            # AST + taint-tracking rules.
            findings = analyze_file(parsed, rel)
            # Line-based pattern rules (secrets, insecure randomness, etc.).
            source_text = parsed.source.decode("utf8", errors="replace")
            findings.extend(scan_lines(source_text, rel))
        except Exception as exc:
            # Don't keep partial results for a file whose analysis failed.
            result.files_skipped.append(f"{rel}: analysis error: {type(exc).__name__}: {exc}")
            continue

        result.files_scanned += 1
        result.findings.extend(findings)

    return result
