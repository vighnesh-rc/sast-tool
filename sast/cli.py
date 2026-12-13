from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sast.models import Severity
from sast.report import write_report
from sast.scanner import DEFAULT_MAX_FILE_BYTES, scan_path

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

# How characters the output stream can't encode are written, per format.
# JSON is always ASCII (json.dumps escapes non-ASCII), HTML can carry them as
# character references without loss, and console text falls back to
# backslash escapes.
_ENCODE_FALLBACK = {"html": "xmlcharrefreplace", "json": "backslashreplace", "console": "backslashreplace"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sast",
        description="A lightweight AST + taint-tracking SAST scanner for JavaScript/TypeScript.",
    )
    parser.add_argument("target", type=Path, help="File or directory to scan.")
    parser.add_argument(
        "-f", "--format", choices=["console", "json", "html"], default="console",
        help="Output format (default: console).",
    )
    parser.add_argument(
        "-o", "--output", type=Path, default=None,
        help="Write the report to this file instead of stdout.",
    )
    parser.add_argument(
        "--fail-on", choices=[s.value for s in Severity], default=None,
        help="Exit with a non-zero status if any finding at or above this severity is present "
             "(useful in CI). Example: --fail-on HIGH",
    )
    parser.add_argument(
        "--max-file-size", type=int, default=DEFAULT_MAX_FILE_BYTES // 1024, metavar="KB",
        help="Skip files larger than this many KiB during directory scans "
             f"(default: {DEFAULT_MAX_FILE_BYTES // 1024}; 0 disables the limit).",
    )
    return parser


def _emit(text: str, fmt: str = "console") -> None:
    """Print to stdout without ever failing on the stream's encoding.

    When stdout is redirected on Windows its encoding is the ANSI code page
    (e.g. cp1252), which cannot represent most non-ASCII characters found in
    scanned source code. Rather than crash (and exit with a status that looks
    like "findings found"), re-encode with a lossless-as-possible fallback.
    """
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        errors = _ENCODE_FALLBACK.get(fmt, "backslashreplace")
        print(text.encode(encoding, errors=errors).decode(encoding))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target.exists():
        print(f"error: {args.target} does not exist", file=sys.stderr)
        return EXIT_ERROR

    if args.max_file_size < 0:
        print("error: --max-file-size must be >= 0", file=sys.stderr)
        return EXIT_ERROR
    max_bytes = args.max_file_size * 1024 if args.max_file_size else None

    try:
        result = scan_path(args.target, max_file_bytes=max_bytes)
        content = write_report(result, args.format, args.output)
    except OSError as exc:
        # e.g. the -o path is a directory, or not writable.
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # internal bug: must not look like "findings found"
        print(f"error: internal scanner failure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.output:
        _emit(f"Report written to {args.output}")
    else:
        _emit(content, args.format)

    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank <= threshold for f in result.findings):
            return EXIT_FINDINGS

    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
