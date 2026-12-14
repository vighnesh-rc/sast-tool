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

# --- Sanitizers ---------------------------------------------------------------
# Sanitization is vulnerability-class-specific. Each sanitizer has a *kind*
# (what kind of guarantee its output carries) and the set of taint classes
# that guarantee neutralizes. The taint engine records which kind removed
# which class, so later operations can decide whether the guarantee survives.

# The vulnerability classes tracked by taint analysis (those with sinks).
TAINT_CLASSES: tuple[VulnClass, ...] = (
    VulnClass.XSS,
    VulnClass.SQLI,
    VulnClass.COMMAND_INJECTION,
    VulnClass.PATH_TRAVERSAL,
    VulnClass.SSRF,
    VulnClass.CODE_INJECTION,
)


@dataclass(frozen=True)
class CoercionDef:
    """A JavaScript built-in whose result has a fixed, inert alphabet.

    Matched by *exact* callee path only (optionally behind a global-object
    prefix such as `window.`), and only while the root name is not shadowed
    or reassigned in the file -- `myLib.Number(x)` or a local
    `function parseInt(s) { return s }` is not a coercion.
    """
    paths: tuple[str, ...]
    kind: str
    neutralizes: frozenset[VulnClass]
    rationale: str


# Output of Number()/parseInt()/parseFloat()/BigInt() is a decimal numeric
# string: digits, `.`, `+`, `-`, `e`, or NaN / Infinity. That alphabet cannot
# form SQL, shell, HTML/JS or path-traversal syntax -- but it CAN form a host
# or port: 'http://' + Number('2130706433') is http://127.0.0.1 written in
# decimal, and 'http://internal:' + parseInt(p) is a port scan. So numeric
# coercion does NOT neutralize SSRF.
_NUMERIC_SAFE = frozenset(TAINT_CLASSES) - {VulnClass.SSRF}

COERCIONS: tuple[CoercionDef, ...] = (
    CoercionDef(
        paths=("Number", "parseInt", "parseFloat", "BigInt", "Number.parseInt", "Number.parseFloat"),
        kind="numeric",
        neutralizes=_NUMERIC_SAFE,
        rationale="decimal numeric output; still able to encode a host (decimal IP) or port, so not SSRF-safe",
    ),
    CoercionDef(
        paths=("Boolean",),
        kind="boolean",
        neutralizes=frozenset(TAINT_CLASSES),
        rationale="output is exactly `true` or `false`",
    ),
)

# Global-object prefixes under which the built-ins above are also reachable
# (`window.parseInt`, `globalThis.Number`).
GLOBAL_OBJECT_NAMES: frozenset[str] = frozenset({"window", "globalThis", "global", "self"})

# Operations that keep a sanitizer kind's guarantee, i.e. whose result is
# built only from characters of the (sanitized) receiver plus
# developer-controlled literals. Their *arguments* are always evaluated
# independently and conservatively: an attacker-controlled argument makes the
# result tainted no matter what the method is.
#
# Deliberately excluded for numeric/boolean values:
#   - toString(radix) with radix > 10: base 11..36 output contains letters, so
#     an attacker who picks the number picks a word (`whoami` in base 36,
#     `dd` in base 16). toString() with no argument or a literal radix 2..10
#     is allowed (RADIX_RESTRICTED_METHODS below; the radix check is
#     FunctionTaintAnalyzer._radix_is_inert in sast/taint/tracker.py).
#   - toLocaleString(): locale/options can add currency names, units and
#     non-ASCII punctuation; not statically verifiable.
#   - replace/replaceAll/concat/repeat and every other method: not needed and
#     not verified -- treated as unknown calls (sanitization is lost).
_INERT_ALPHABET_METHODS = frozenset({
    "toString",        # only with no args or a literal radix 2..10
    "toFixed", "toPrecision", "toExponential",  # digits, '.', '-', 'e', '+'
    "valueOf",
    "trim", "trimStart", "trimEnd",             # removes characters only
    "toLowerCase", "toUpperCase",               # 'NaN' -> 'NAN', 'true' -> 'TRUE'
    "slice", "substring", "substr", "at", "charAt",  # substrings of the receiver
    "padStart", "padEnd",                       # pad text is an (evaluated) argument
    "split", "join",                            # separator is an (evaluated) argument
})

PRESERVING_METHODS: dict[str, frozenset[str]] = {
    "numeric": _INERT_ALPHABET_METHODS,
    "boolean": _INERT_ALPHABET_METHODS,
}

# Built-in *functions* that preserve a kind when applied to a sanitized value
# (`String(Number(x))` is still a decimal string).
PRESERVING_FUNCTIONS: dict[str, frozenset[str]] = {
    "numeric": frozenset({"String"}),
    "boolean": frozenset({"String"}),
}

# Methods whose preservation additionally depends on a statically-known
# argument. toString(radix) is inert only for radix 2..10.
RADIX_RESTRICTED_METHODS: frozenset[str] = frozenset({"toString"})

# Every built-in name whose trust depends on it not being shadowed.
GUARDED_BUILTIN_NAMES: frozenset[str] = frozenset(
    {p.split(".")[0] for c in COERCIONS for p in c.paths}
    | {f for fs in PRESERVING_FUNCTIONS.values() for f in fs}
    | GLOBAL_OBJECT_NAMES
)


# DEPRECATED: not used by the engine (see COERCIONS above, which is class-
# specific). Kept only so existing imports keep working.
UNIVERSAL_SANITIZERS = {
    "Number",
    "parseInt",
    "parseFloat",
    "Boolean",
    "String.prototype.trim",  # best-effort match on `.trim()`; not a real neutralizer, kept out of use below
}
