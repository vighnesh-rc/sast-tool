"""Simple line-based pattern rules that don't need taint tracking.

These catch bug classes that are about *presence* of a pattern rather than
data flow -- hardcoded credentials, weak crypto/randomness choices, etc.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from sast.models import Finding, Severity, VulnClass


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    regex: re.Pattern
    vuln_class: VulnClass
    severity: Severity
    cwe: str
    message: str


PATTERN_RULES: list[PatternRule] = [
    PatternRule(
        rule_id="pattern.hardcoded_secret.generic",
        regex=re.compile(
            r"""(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)\b\s*[:=]\s*['"][A-Za-z0-9_\-\/+=]{8,}['"]"""
        ),
        vuln_class=VulnClass.HARDCODED_SECRET,
        severity=Severity.HIGH,
        cwe="CWE-798",
        message="Possible hardcoded credential/secret. Move this to an environment variable or secrets manager.",
    ),
    PatternRule(
        rule_id="pattern.hardcoded_secret.aws_key",
        regex=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        vuln_class=VulnClass.HARDCODED_SECRET,
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        message="Hardcoded AWS access key ID detected.",
    ),
    PatternRule(
        rule_id="pattern.hardcoded_secret.private_key",
        regex=re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        vuln_class=VulnClass.HARDCODED_SECRET,
        severity=Severity.CRITICAL,
        cwe="CWE-798",
        message="Private key material committed directly in source.",
    ),
    PatternRule(
        rule_id="pattern.insecure_randomness",
        regex=re.compile(r"\bMath\.random\s*\(\s*\)"),
        vuln_class=VulnClass.INSECURE_RANDOMNESS,
        severity=Severity.MEDIUM,
        cwe="CWE-338",
        message="Math.random() is not cryptographically secure. Use crypto.randomBytes()/crypto.getRandomValues() "
                "for tokens, IDs, or anything security-sensitive.",
    ),
    PatternRule(
        rule_id="pattern.prototype_pollution.merge",
        regex=re.compile(r"__proto__|prototype\s*\[\s*['\"]"),
        vuln_class=VulnClass.PROTOTYPE_POLLUTION,
        severity=Severity.MEDIUM,
        cwe="CWE-1321",
        message="Direct manipulation of __proto__/prototype detected -- check this can't be reached with "
                "attacker-controlled keys (e.g. a naive recursive merge/clone of request data).",
    ),
]


def scan_lines(source_text: str, file_relpath: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(source_text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue
        for rule in PATTERN_RULES:
            match = rule.regex.search(line)
            if match:
                findings.append(Finding(
                    rule_id=rule.rule_id,
                    vuln_class=rule.vuln_class,
                    severity=rule.severity,
                    file_path=file_relpath,
                    line=lineno,
                    column=match.start() + 1,
                    message=rule.message,
                    snippet=line.strip()[:160],
                    cwe=rule.cwe,
                ))
    return findings
