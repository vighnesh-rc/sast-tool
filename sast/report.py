from __future__ import annotations

import html
import json
from pathlib import Path

from sast.models import ScanResult, Severity

_COLOR = {
    Severity.CRITICAL: "\033[1;41m",  # white on red
    Severity.HIGH: "\033[1;31m",      # red
    Severity.MEDIUM: "\033[1;33m",    # yellow
    Severity.LOW: "\033[1;36m",       # cyan
    Severity.INFO: "\033[1;37m",      # white
}
_RESET = "\033[0m"


def to_console(result: ScanResult, use_color: bool = True) -> str:
    lines: list[str] = []
    findings = result.sorted_findings()

    if not findings:
        # Plain ASCII on purpose: console output must be printable on any
        # code page (e.g. Windows cp1252 when stdout is redirected).
        lines.append(f"Scanned {result.files_scanned} file(s) -- no findings.")
        if result.files_skipped:
            lines.append(f"({len(result.files_skipped)} file(s) skipped)")
        return "\n".join(lines)

    for f in findings:
        sev = f.severity.value
        if use_color:
            sev = f"{_COLOR[f.severity]}{sev}{_RESET}"
        lines.append(f"[{sev}] {f.vuln_class.value} - {f.file_path}:{f.line}")
        lines.append(f"    {f.message}")
        if f.tainted_source:
            lines.append(f"    source: {f.tainted_source}")
        if f.sink:
            lines.append(f"    sink:   {f.sink}")
        if f.cwe:
            lines.append(f"    {f.cwe}")
        lines.append(f"    > {f.snippet}")
        lines.append("")

    counts = result.counts_by_severity()
    summary = "  ".join(f"{k}: {v}" for k, v in counts.items() if v)
    lines.append(f"Scanned {result.files_scanned} file(s), found {len(findings)} issue(s)")
    lines.append(summary)
    if result.files_skipped:
        lines.append(f"({len(result.files_skipped)} file(s) skipped)")
    return "\n".join(lines)


def to_json(result: ScanResult) -> str:
    payload = {
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "summary": result.counts_by_severity(),
        "findings": [f.to_dict() for f in result.sorted_findings()],
    }
    return json.dumps(payload, indent=2)


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SAST Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; background: #0b0f14; color: #e6edf3; }}
  h1 {{ font-size: 1.4rem; }}
  .summary {{ margin-bottom: 1.5rem; color: #9aa7b0; }}
  .finding {{ border-left: 4px solid #555; background: #11161c; padding: 0.75rem 1rem; margin-bottom: 0.75rem; border-radius: 4px; }}
  .CRITICAL {{ border-color: #ff4d4f; }}
  .HIGH {{ border-color: #ff7a45; }}
  .MEDIUM {{ border-color: #ffc53d; }}
  .LOW {{ border-color: #36cfc9; }}
  .badge {{ display: inline-block; padding: 0.1rem 0.5rem; border-radius: 3px; font-size: 0.75rem; font-weight: 600; margin-right: 0.5rem; }}
  .badge.CRITICAL {{ background: #ff4d4f; color: #1a0000; }}
  .badge.HIGH {{ background: #ff7a45; color: #1a0000; }}
  .badge.MEDIUM {{ background: #ffc53d; color: #1a1200; }}
  .badge.LOW {{ background: #36cfc9; color: #001a19; }}
  .meta {{ color: #9aa7b0; font-size: 0.85rem; margin-top: 0.35rem; }}
  code, .snippet {{ font-family: SFMono-Regular, Consolas, monospace; background: #060809; padding: 0.5rem; display: block; margin-top: 0.5rem; border-radius: 3px; overflow-x: auto; }}
</style>
</head>
<body>
<h1>SAST Report</h1>
<div class="summary">Scanned {files_scanned} file(s) &middot; {finding_count} finding(s) &middot; {summary_line}</div>
{findings_html}
</body>
</html>
"""

_FINDING_TEMPLATE = """<div class="finding {sev}">
  <span class="badge {sev}">{sev}</span><strong>{vuln_class}</strong>
  <div class="meta">{file}:{line} &middot; {cwe}</div>
  <div>{message}</div>
  <div class="meta">{source_line}{sink_line}</div>
  <div class="snippet">{snippet}</div>
</div>
"""


def _esc(value: object) -> str:
    """HTML-escape a value for both text and attribute contexts.

    Every field of a finding can contain text taken from the scanned code
    (snippets, sink/source paths, file names), which may be hostile, so
    nothing is interpolated into the report unescaped.
    """
    return html.escape(str(value), quote=True)


def to_html(result: ScanResult) -> str:
    findings = result.sorted_findings()
    counts = result.counts_by_severity()
    summary_line = ", ".join(f"{k}: {v}" for k, v in counts.items() if v) or "no issues"

    blocks = []
    for f in findings:
        source_line = f"source: {_esc(f.tainted_source)}<br>" if f.tainted_source else ""
        sink_line = f"sink: {_esc(f.sink)}" if f.sink else ""
        blocks.append(_FINDING_TEMPLATE.format(
            sev=_esc(f.severity.value),
            vuln_class=_esc(f.vuln_class.value),
            file=_esc(f.file_path),
            line=_esc(f.line),
            cwe=_esc(f.cwe or ""),
            message=_esc(f.message),
            source_line=source_line,
            sink_line=sink_line,
            snippet=_esc(f.snippet),
        ))

    return _HTML_TEMPLATE.format(
        files_scanned=result.files_scanned,
        finding_count=len(findings),
        summary_line=_esc(summary_line),
        findings_html="\n".join(blocks) if blocks else "<p>No findings.</p>",
    )


def write_report(result: ScanResult, fmt: str, output_path: Path | None) -> str:
    if fmt == "json":
        content = to_json(result)
    elif fmt == "html":
        content = to_html(result)
    else:
        content = to_console(result, use_color=output_path is None)

    if output_path:
        output_path.write_text(content, encoding="utf-8")
    return content
