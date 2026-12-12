"""Core data models shared across the scanner."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order[self]


class VulnClass(str, Enum):
    XSS = "Cross-Site Scripting"
    SQLI = "SQL Injection"
    COMMAND_INJECTION = "OS Command Injection"
    PATH_TRAVERSAL = "Path Traversal"
    SSRF = "Server-Side Request Forgery"
    CODE_INJECTION = "Code Injection"
    HARDCODED_SECRET = "Hardcoded Secret"
    INSECURE_RANDOMNESS = "Insecure Randomness"
    PROTOTYPE_POLLUTION = "Prototype Pollution"


@dataclass
class Finding:
    rule_id: str
    vuln_class: VulnClass
    severity: Severity
    file_path: str
    line: int
    column: int
    message: str
    snippet: str
    tainted_source: str | None = None  # human-readable description of where the taint came from
    sink: str | None = None            # human-readable description of the dangerous sink
    cwe: str | None = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "vuln_class": self.vuln_class.value,
            "severity": self.severity.value,
            "file": self.file_path,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
            "tainted_source": self.tainted_source,
            "sink": self.sink,
            "cwe": self.cwe,
        }


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: list[str] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (f.severity.rank, f.file_path, f.line))

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
