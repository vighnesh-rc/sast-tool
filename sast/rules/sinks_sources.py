"""Registry of taint sources, dangerous sinks, and known sanitizers.

Everything here is a *dotted-path pattern* matched against the flattened
text of a member-expression / call callee, e.g. ``req.body.username`` or
``child_process.exec``. Patterns ending in nothing extra just need to be a
prefix match against the callee text (see matching helpers in tracker.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sast.models import Severity, VulnClass


@dataclass(frozen=True)
class SourceDef:
    pattern: str          # dotted-path prefix, e.g. "req.query"
    description: str


@dataclass(frozen=True)
class SinkDef:
    pattern: str                     # dotted-path of the call callee, or property name for assignment sinks
    vuln_class: VulnClass
    severity: Severity
    cwe: str
    message: str
    arg_indices: tuple[int, ...] = field(default_factory=lambda: (0,))  # which call args to check; () = all
    is_property_assignment: bool = False  # True for things like `el.innerHTML = x`
    constructible: bool = False  # also matched as a constructor, i.e. `new Function(x)`


# --- Taint sources ----------------------------------------------------------
# Anything reachable from these is considered attacker-controlled.
SOURCES: list[SourceDef] = [
    SourceDef("req.query", "Express request query string"),
    SourceDef("req.body", "Express request body"),
    SourceDef("req.params", "Express request route params"),
    SourceDef("req.headers", "Express request headers"),
    SourceDef("req.cookies", "Express request cookies"),
    SourceDef("request.query", "HTTP request query string"),
    SourceDef("request.body", "HTTP request body"),
    SourceDef("ctx.query", "Koa request query string"),
    SourceDef("ctx.request.body", "Koa request body"),
    SourceDef("process.argv", "Command-line arguments"),
    SourceDef("process.env", "Environment variables"),
    SourceDef("location.search", "Browser URL query string"),
    SourceDef("location.hash", "Browser URL fragment"),
    SourceDef("window.location", "Browser URL"),
    SourceDef("document.location", "Browser URL"),
    SourceDef("document.referrer", "Browser referrer header"),
    SourceDef("localStorage.getItem", "Browser localStorage"),
    SourceDef("sessionStorage.getItem", "Browser sessionStorage"),
]

# --- Dangerous sinks ---------------------------------------------------------
SINKS: list[SinkDef] = [
    # --- Code injection ---
    SinkDef("eval", VulnClass.CODE_INJECTION, Severity.CRITICAL, "CWE-95",
            "Tainted data flows into eval(), allowing arbitrary code execution."),
    # `Function(...)` and `new Function(...)` both compile their arguments
    # (parameter names and body) as code, so every argument is checked.
    SinkDef("Function", VulnClass.CODE_INJECTION, Severity.CRITICAL, "CWE-95",
            "Tainted data used to construct a Function(), allowing arbitrary code execution.",
            arg_indices=(), constructible=True),
    SinkDef("setTimeout", VulnClass.CODE_INJECTION, Severity.HIGH, "CWE-95",
            "Tainted data passed as a string to setTimeout(), which evaluates it as code."),
    SinkDef("setInterval", VulnClass.CODE_INJECTION, Severity.HIGH, "CWE-95",
            "Tainted data passed as a string to setInterval(), which evaluates it as code."),

    # --- Command injection ---
    SinkDef("child_process.exec", VulnClass.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78",
            "Tainted data flows into child_process.exec(), enabling OS command injection."),
    SinkDef("child_process.execSync", VulnClass.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78",
            "Tainted data flows into child_process.execSync(), enabling OS command injection."),
    SinkDef("exec", VulnClass.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78",
            "Tainted data flows into exec(), enabling OS command injection."),
    SinkDef("execSync", VulnClass.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78",
            "Tainted data flows into execSync(), enabling OS command injection."),

    # --- XSS (DOM sinks are property assignments, not calls) ---
    SinkDef("innerHTML", VulnClass.XSS, Severity.HIGH, "CWE-79",
            "Tainted data assigned to innerHTML without sanitization/encoding.",
            is_property_assignment=True),
    SinkDef("outerHTML", VulnClass.XSS, Severity.HIGH, "CWE-79",
            "Tainted data assigned to outerHTML without sanitization/encoding.",
            is_property_assignment=True),
    SinkDef("document.write", VulnClass.XSS, Severity.HIGH, "CWE-79",
            "Tainted data passed to document.write()."),
    SinkDef("insertAdjacentHTML", VulnClass.XSS, Severity.HIGH, "CWE-79",
            "Tainted data passed to insertAdjacentHTML().", arg_indices=(1,)),
    SinkDef("res.send", VulnClass.XSS, Severity.MEDIUM, "CWE-79",
            "Tainted data reflected back in an HTTP response without encoding."),

    # --- SQL injection (heuristic: any *.query()/*.execute() call with a tainted first arg) ---
    SinkDef("query", VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
            "Tainted data concatenated into a SQL query string. Use parameterized queries instead."),
    SinkDef("execute", VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
            "Tainted data concatenated into a SQL statement. Use parameterized queries instead."),

    # --- Path traversal ---
    SinkDef("fs.readFile", VulnClass.PATH_TRAVERSAL, Severity.HIGH, "CWE-22",
            "Tainted data used to build a filesystem path."),
    SinkDef("fs.readFileSync", VulnClass.PATH_TRAVERSAL, Severity.HIGH, "CWE-22",
            "Tainted data used to build a filesystem path."),
    SinkDef("fs.writeFile", VulnClass.PATH_TRAVERSAL, Severity.HIGH, "CWE-22",
            "Tainted data used to build a filesystem path."),
    SinkDef("fs.writeFileSync", VulnClass.PATH_TRAVERSAL, Severity.HIGH, "CWE-22",
            "Tainted data used to build a filesystem path."),
    SinkDef("fs.unlink", VulnClass.PATH_TRAVERSAL, Severity.HIGH, "CWE-22",
            "Tainted data used to build a filesystem path."),
    SinkDef("fs.createReadStream", VulnClass.PATH_TRAVERSAL, Severity.HIGH, "CWE-22",
            "Tainted data used to build a filesystem path."),

    # --- SSRF ---
    SinkDef("axios.get", VulnClass.SSRF, Severity.HIGH, "CWE-918",
            "Tainted data used as a request URL, enabling server-side request forgery."),
    SinkDef("axios.post", VulnClass.SSRF, Severity.HIGH, "CWE-918",
            "Tainted data used as a request URL, enabling server-side request forgery."),
    SinkDef("http.request", VulnClass.SSRF, Severity.HIGH, "CWE-918",
            "Tainted data used as a request URL, enabling server-side request forgery."),
    SinkDef("https.request", VulnClass.SSRF, Severity.HIGH, "CWE-918",
            "Tainted data used as a request URL, enabling server-side request forgery."),
    SinkDef("fetch", VulnClass.SSRF, Severity.HIGH, "CWE-918",
            "Tainted data used as a fetch() URL, enabling server-side request forgery."),
]

# Calls that neutralize taint for *some* sinks. This is intentionally small and
# conservative -- a real tool would track sanitizer/sink pairs (e.g.
# encodeURIComponent is fine for URLs but does nothing for SQL). We only trust
# sanitizers that are essentially universal.
UNIVERSAL_SANITIZERS = {
    "Number",
    "parseInt",
    "parseFloat",
    "Boolean",
    "String.prototype.trim",  # best-effort match on `.trim()`; not a real neutralizer, kept out of use below
}
