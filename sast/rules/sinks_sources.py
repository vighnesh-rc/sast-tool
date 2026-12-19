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
    # P1 phase 2B-2b-2: a raw-SQL method that takes a SQL statement of this
    # fragment kind. Its tagged form (`` m`...${v}` ``) builds that statement
    # from the template (TagSpec semantics of the kind); in its call form
    # only an argument known to be a fragment of this kind keeps its
    # `sql-bound` state -- anything else is checked as SQL text.
    tag_kind: str | None = None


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
    # Raw-SQL APIs matched by name. These names are specific to one library
    # (Prisma's `$`-prefixed client methods; Knex's `*Raw` query-builder
    # methods), so name matching only adds findings; nothing is trusted here.
    SinkDef("$queryRawUnsafe", VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
            "Tainted data in a raw SQL string passed to $queryRawUnsafe(). Use $queryRaw with a tagged template instead."),
    SinkDef("$executeRawUnsafe", VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
            "Tainted data in a raw SQL string passed to $executeRawUnsafe(). Use $executeRaw with a tagged template instead."),
    # P1 phase 2B-2b-2 (D15/D16): Prisma's `$queryRaw` / `$executeRaw`, on any
    # receiver (transaction clients, clients imported from a local module).
    # Verified against @prisma/client 7.10.1 runtime/client.js: the query is
    # accepted when `q.raw !== undefined || q.sql !== undefined`; a template
    # (`Array.isArray(q) && Array.isArray(q.raw)`) becomes `new Sql(strings,
    # values)`, anything else is used as is -- duck typed (`q.sql` / `q.text`
    # / `q.strings`, plus `q.values`). Extra arguments of the call form are
    # dropped, so only argument 0 matters.
    *(SinkDef(m, VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
              f"Tainted data spliced into the SQL of Prisma {m}: through Prisma.raw(), an unverified "
              f"fragment or a non-fragment query object. Use {m}`...${{value}}` substitutions, which are bound.",
              tag_kind="prisma.sql")
      for m in ("$queryRaw", "$executeRaw")),
    # Knex: every *Raw method is (sql, bindings) -- only argument 0 is SQL
    # text; bindings (array, named object or single value) are escaped by
    # Knex and are never checked. Kept explicit so a change to the default
    # cannot start reporting bindings.
    *(SinkDef(m, VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
              f"Tainted data concatenated into raw SQL passed to Knex {m}(). Use `?` bindings instead.",
              arg_indices=(0,))
      for m in ("whereRaw", "orWhereRaw", "andWhereRaw", "havingRaw", "orHavingRaw",
                "orderByRaw", "groupByRaw", "joinRaw", "fromRaw")),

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

# --- Database API origins (P1 phase 2B) ----------------------------------------
# A value is treated as a recognised database API object only when its origin
# can be traced, within the file, to one of these packages (see
# sast/taint/origins.py). Nothing is ever recognised by variable or method
# name alone.

# Package name -> library family.
SQL_MODULE_FAMILIES: dict[str, str] = {
    "pg": "pg",
    "mysql": "mysql",            # mysqljs: callback API, query() only
    "mysql2": "mysql2",          # query() and execute(), .promise()
    "mysql2/promise": "mysql2",
    "postgres": "postgres",
    "knex": "knex",
    "@prisma/client": "prisma",
    # P1 phase 2B-2b-1. Neither creates a client object: sql-template-strings
    # exports the SQL tag (SQL_TAG_BUILDERS), sqlstring a raw-SQL helper
    # (RAW_SQL_OBJECT_HELPERS).
    "sql-template-strings": "sqlts",
    "sqlstring": "sqlstring",
}


@dataclass(frozen=True)
class OriginRule:
    """`new <family export path>(...)` or `<family export path>(...)` creates
    an object of kind `entity`. `path` is relative to the package's module
    object (`()` = the module / its default export)."""
    family: str
    path: tuple[str, ...]
    op: str      # "new" or "call"
    entity: str


ORIGIN_RULES: tuple[OriginRule, ...] = (
    OriginRule("pg", ("Pool",), "new", "pg.client"),
    OriginRule("pg", ("Client",), "new", "pg.client"),
    OriginRule("mysql", ("createConnection",), "call", "mysql.client"),
    OriginRule("mysql", ("createPool",), "call", "mysql.client"),
    OriginRule("mysql2", ("createConnection",), "call", "mysql2.client"),
    OriginRule("mysql2", ("createPool",), "call", "mysql2.client"),
    OriginRule("postgres", (), "call", "postgres.sql"),
    OriginRule("knex", (), "call", "knex.instance"),
    OriginRule("knex", ("knex",), "call", "knex.instance"),
    OriginRule("prisma", ("PrismaClient",), "new", "prisma.client"),
)

# `<entity>.<method>(...)` returning another recognised object (awaited or not).
ENTITY_METHOD_RULES: dict[tuple[str, str], str] = {
    ("pg.client", "connect"): "pg.client",            # pool.connect() -> client
    # mysql2 only: mysqljs `getConnection` is callback-only and it has no `.promise()`.
    ("mysql2.client", "getConnection"): "mysql2.client",  # mysql2/promise pool
    ("mysql2.client", "promise"): "mysql2.client",        # mysql2 pool.promise()
}


@dataclass(frozen=True)
class QueryConfigShape:
    """A query-config object literal accepted by a recognised client.

    At `<entity>.<method>({...})` the object is checked *only* through its
    single SQL-text key, and only if every key is listed here; anything else
    is checked as a whole, as for any other argument."""
    entity: str
    methods: frozenset[str]
    text_keys: frozenset[str]    # the SQL text (exactly one must be present)
    other_keys: frozenset[str]   # never SQL text (bound values, options)


QUERY_CONFIG_SHAPES: dict[str, QueryConfigShape] = {s.entity: s for s in (
    # pg: client.query({ text, values, name, rowMode, types })
    QueryConfigShape("pg.client", frozenset({"query"}), frozenset({"text"}),
                     frozenset({"values", "name", "rowMode", "types"})),
    # mysql (mysqljs): connection.query({ sql, values, timeout, nestTables }).
    # It has no execute(); rowsAsArray is a mysql2 extension.
    QueryConfigShape("mysql.client", frozenset({"query"}), frozenset({"sql"}),
                     frozenset({"values", "timeout", "nestTables"})),
    # mysql2: query(options) and execute(options) both read `sql` and `values`
    # from the object (BaseConnection.createQuery / execute in the mysql2
    # source; execute(options) is not in its docs). rowsAsArray is mysql2-only.
    QueryConfigShape("mysql2.client", frozenset({"query", "execute"}), frozenset({"sql"}),
                     frozenset({"values", "timeout", "nestTables", "rowsAsArray"})),
)}

# Raw-SQL methods that are sinks only on a recognised object (their names --
# `raw`, `unsafe` -- are far too generic to match by name).
PROVENANCE_SINKS: dict[tuple[str, str], SinkDef] = {
    ("knex.instance", "raw"): SinkDef(
        "knex.raw", VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
        "Tainted data concatenated into raw SQL passed to knex.raw(). Use `?` bindings instead.",
        arg_indices=(0,)),  # knex.raw(sql, bindings): only the SQL text
    ("postgres.sql", "unsafe"): SinkDef(
        "sql.unsafe", VulnClass.SQLI, Severity.CRITICAL, "CWE-89",
        "Tainted data in a raw SQL string passed to postgres sql.unsafe(). Use the sql`` tagged template instead."),
}


@dataclass(frozen=True)
class FragmentSpec:
    """A SQL-fragment builder on a recognised object (P1 phase 2B-2a).

    The call returns a library fragment object. Argument `text_index` is SQL
    text; every argument from `bindings_from` on is a binding. A binding is
    either a plain value -- sent as a bound parameter, so it cannot change the
    SQL (its SQLI taint becomes `sql-bound`, every other class stays live) --
    or a fragment of the same library, which the library splices into the SQL
    as text. A binding that cannot be shown to be a plain value is treated as
    possibly spliced (see FunctionTaintAnalyzer._kind in tracker.py)."""
    text_index: int
    bindings_from: int
    fragment_kind: str    # the kind of value the call returns (tracker.py)


# Only applied when the origin resolver (origins.py) traces the receiver to
# the package -- never to other objects or methods named `raw`.
SQL_FRAGMENT_BUILDERS: dict[tuple[str, str], FragmentSpec] = {
    # knex.raw(sql, bindings) -> Raw. Knex inlines a Raw passed as a binding
    # as SQL with its own bindings (knexjs.org/guide/raw.html). Arguments
    # after the bindings are treated as bindings too (conservative).
    ("knex.instance", "raw"): FragmentSpec(text_index=0, bindings_from=1, fragment_kind="knex.raw"),
}

# Methods of a fragment object whose semantics are known (P1 phase 2B-2a),
# per fragment kind. Any other method called with arguments on a fragment is
# treated as a mutation of unknown effect (kind voided, arguments' taint
# joined into the fragment as SQL text). Categories:
#   sql-text: the arguments become SQL text of the fragment, and the method
#             returns the fragment itself. Identity is kept only when every
#             argument is literal SQL text written in the code; otherwise it
#             is a mutation as above.
#   config:   stores a setting that never becomes SQL text, a binding or
#             query-result data, and returns the fragment itself (with no
#             arguments too, unless listed in FRAGMENT_GETTERS_WITHOUT_ARGS).
#             Its arguments add no taint to the fragment or its results.
#   execute:  runs the query and returns a Promise (not the fragment); the
#             SQL is not changed.
#   append:   (P1 phase 2B-2b-1) returns the fragment itself; an argument
#             that is a fragment of the same kind is composed (its SQL text
#             is spliced, its values stay bound); any other argument is
#             concatenated into the SQL as raw text. Unlike sql-text, the
#             effect of a non-literal argument is known exactly, so the
#             fragment keeps its kind and just gains that argument's taint
#             as SQL text.
FRAGMENT_METHOD_SQL_TEXT = "sql-text"
FRAGMENT_METHOD_CONFIG = "config"
FRAGMENT_METHOD_EXECUTE = "execute"
FRAGMENT_METHOD_APPEND = "append"

FRAGMENT_METHODS: dict[str, dict[str, str]] = {
    # Verified against knex master, lib/raw.js and
    # lib/builder-interface-augmenter.js (Raw extends EventEmitter):
    "knex.raw": {
        # `this._wrappedBefore = before; this._wrappedAfter = after; return
        # this;` -- toSQL concatenates them around the SQL as raw text.
        "wrap": FRAGMENT_METHOD_SQL_TEXT,
        # `set(sql, bindings)` replaces the SQL: deliberately not listed
        # (a mutation of unknown effect).
        "timeout": FRAGMENT_METHOD_CONFIG,       # sets _timeout / _cancelOnTimeout
        "options": FRAGMENT_METHOD_CONFIG,       # pushes driver options
        "connection": FRAGMENT_METHOD_CONFIG,    # sets the connection to use
        "debug": FRAGMENT_METHOD_CONFIG,         # sets the _debug flag
        "transacting": FRAGMENT_METHOD_CONFIG,   # switches to the transaction's client
        "queryContext": FRAGMENT_METHOD_CONFIG,  # context for wrapIdentifier hooks
        "on": FRAGMENT_METHOD_CONFIG,            # EventEmitter listener
        "then": FRAGMENT_METHOD_EXECUTE,         # client.runner(this).run().then(...)
        "catch": FRAGMENT_METHOD_EXECUTE,        # this.then().catch(...)
        "finally": FRAGMENT_METHOD_EXECUTE,      # this.then().finally(...)
        "asCallback": FRAGMENT_METHOD_EXECUTE,   # returns this.then()
    },
    # Verified against sql-template-strings 2.2.2 index.js / index.d.ts:
    "sqlts.statement": {
        # `if (statement instanceof SQLStatement) { ...merge strings, push
        # values... } else { this.strings[this.strings.length - 1] +=
        # statement } return this` -- only the first argument is used.
        "append": FRAGMENT_METHOD_APPEND,
        "setName": FRAGMENT_METHOD_CONFIG,   # `this.name = name; return this` (pg statement name)
        "useBind": FRAGMENT_METHOD_CONFIG,   # moves values <-> bind; returns this
        # Not thenable: `await statement` is the statement (and, like any
        # await, drops `sql-bound`: conservative).
    },
}

# Config methods that are getters when called without arguments (they then
# return the setting, not the fragment).
FRAGMENT_GETTERS_WITHOUT_ARGS: frozenset[str] = frozenset({"queryContext"})

# Properties of a fragment that are its SQL *text* with placeholders
# (P1 phase 2B-2b-1). The text holds only the fragment's literal SQL,
# placeholders and anything appended as raw text -- never the bound values --
# so reading it keeps the fragment's taint as is (its `sql-bound` state
# included), unlike any other property read. Applied only when the object is
# known to be a fragment of that kind.
FRAGMENT_TEXT_GETTERS: dict[str, frozenset[str]] = {
    # get text() -> strings joined with $1..$n; get sql() -> joined with ?;
    # get query() -> this.bind ? this.text : this.sql.
    "sqlts.statement": frozenset({"text", "sql", "query"}),
    # Prisma Sql (sql-template-tag 5.2.1): get sql() -> strings joined with
    # `?`; get text() -> `$n`; get statement() -> `:n`.
    "prisma.sql": frozenset({"sql", "text", "statement"}),
}


@dataclass(frozen=True)
class TagSpec:
    """A SQL template tag (P1 phase 2B-2b-1): `` tag`...${v}...` `` returns a
    fragment of `fragment_kind`. The literal parts are SQL text written in
    the code. Every substitution is a value the library binds as a
    parameter -- the tag never splices one into the SQL (see
    RAW_SQL_OBJECT_HELPERS for what a client may still do with it).

    `merges_own_fragments` (P1 phase 2B-2b-2, Prisma): a substitution that is
    a fragment of `fragment_kind` itself is merged into the SQL (its text
    spliced, its values still bound), and one that may be such a fragment
    (UNKNOWN) is treated as SQL text. A verified fragment of another library
    is not merged: it is bound like any other value (D14)."""
    fragment_kind: str
    family: str
    merges_own_fragments: bool = False


# Keyed by the origin-resolved value of the tag expression (origins.py):
# ("module", family, path). Never matched by name.
SQL_TAG_BUILDERS: dict[tuple, TagSpec] = {
    # sql-template-strings 2.2.2: `module.exports = SQL; module.exports.SQL =
    # SQL; module.exports.default = SQL`, and `function SQL(strings) { return
    # new SQLStatement(strings.slice(0), Array.from(arguments).slice(1)) }` --
    # values (even nested SQLStatements) are only stored, never inlined.
    ("module", "sqlts", ()): TagSpec("sqlts.statement", "sqlts"),
    ("module", "sqlts", ("SQL",)): TagSpec("sqlts.statement", "sqlts"),
    ("module", "sqlts", ("default",)): TagSpec("sqlts.statement", "sqlts"),
    # Prisma (P1 phase 2B-2b-2), verified against @prisma/client 7.10.1 and
    # @prisma/client-generator-js 7.10.1: the generated client sets
    # `Prisma.sql = sqltag` (sql-template-tag 5.2.1's `sql`, bundled in
    # @prisma/client-runtime-utils): `new Sql(strings, values)`, whose
    # constructor merges every value that is `instanceof Sql` (strings
    # spliced, values copied) and stores every other value as a parameter.
    # Only `Prisma` from '@prisma/client' itself (D17): not a default import,
    # a relative generated-client path or '@prisma/client/sql' (TypedSQL).
    ("module", "prisma", ("Prisma", "sql")): TagSpec("prisma.sql", "prisma", merges_own_fragments=True),
}


@dataclass(frozen=True)
class ModuleFragmentBuilder:
    """A module-level function that returns a SQL fragment (P1 phase
    2B-2b-2). Every argument from `text_from` on is SQL text (spliced as
    is). Argument `values_index` (if any) is a list of values treated like
    the substitutions of the kind's tag (TagSpec) -- an array literal is
    opened one level, anything else is classified whole."""
    fragment_kind: str
    text_from: int
    values_index: int | None = None


# Keyed by the origin-resolved value of the callee (origins.py). Never
# matched by name. sql-template-tag 5.2.1:
#   raw(value)  -> new Sql([value], [])                 (value: SQL text)
#   join(values, separator = ",", prefix = "", suffix = "")
#               -> new Sql([prefix, ...separators, suffix], values)
MODULE_FRAGMENT_BUILDERS: dict[tuple, ModuleFragmentBuilder] = {
    ("module", "prisma", ("Prisma", "raw")): ModuleFragmentBuilder("prisma.sql", text_from=0),
    ("module", "prisma", ("Prisma", "join")): ModuleFragmentBuilder("prisma.sql", text_from=1, values_index=0),
}

# Module-level fragment *objects* (P1 phase 2B-2b-2): `empty = raw("")`, one
# shared, mutable object -- every read is the same fragment (D19: one alias
# group per constant and file).
FRAGMENT_CONSTANTS: dict[tuple, str] = {
    ("module", "prisma", ("Prisma", "empty")): "prisma.sql",
}

# Raw-SQL objects (P1 phase 2B-2b-1). mysql / mysql2 `query()` format values
# into the SQL on the client with sqlstring, whose escape() inserts
# `String(val.toSqlString())` unescaped -- and escapes arrays and object
# values element by element, so a raw object nested in one is raw too. A
# template-tag substitution that may be such an object is therefore treated
# as SQL text, not as a bound value:
#   * a call of one of these (origin-verified, e.g. `import { raw } from 'mysql'`);
RAW_SQL_OBJECT_HELPERS: frozenset[tuple] = frozenset({
    ("module", "mysql", ("raw",)),
    ("module", "mysql2", ("raw",)),
    ("module", "sqlstring", ("raw",)),
})
#   * any `<receiver>.raw(...)` call (name match: it can only add findings);
RAW_SQL_OBJECT_METHOD = "raw"
#   * an object literal with a member of this name.
RAW_SQL_OBJECT_MEMBER = "toSqlString"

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

# A value passed to a SQL library as a *bound parameter* (P1 phase 2B-2a) is
# sent separately from the SQL text, so it cannot change the statement: SQL
# injection is neutralized. Nothing else is -- the value is unchanged and may
# still reach an HTML, shell, path, URL or code sink (e.g. through the
# fragment object or the query's results). This kind is deliberately absent
# from PRESERVING_METHODS / PRESERVING_FUNCTIONS: any call, method, member
# read, string conversion or await on the fragment restores SQLI.
SQL_BOUND_KIND = "sql-bound"
SQL_BOUND_NEUTRALIZES: frozenset[VulnClass] = frozenset({VulnClass.SQLI})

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
