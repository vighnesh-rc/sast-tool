from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sast.models import Severity
from sast.report import write_report
from sast.scanner import scan_path

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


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
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target.exists():
        print(f"error: {args.target} does not exist", file=sys.stderr)
        return EXIT_ERROR

    result = scan_path(args.target)
    content = write_report(result, args.format, args.output)

    if args.output:
        print(f"Report written to {args.output}")
    else:
        print(content)

    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank <= threshold for f in result.findings):
            return EXIT_FINDINGS

    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
