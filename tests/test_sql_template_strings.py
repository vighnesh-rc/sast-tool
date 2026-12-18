"""P1 phase 2B-2b-1 -- sql-template-strings.

Verified against sql-template-strings 2.2.2 (index.js / index.d.ts):

  * `` SQL`...${v}...` `` only stores its values (`new SQLStatement(strings,
    values)`): every substitution is a bound parameter -- even a nested
    statement or an UNKNOWN value (D12). SQLI is neutralized (`sql-bound`);
    every other class stays live.
  * `statement.append(x)` composes a statement (strings merged, values
    bound) and concatenates anything else into the SQL as raw text; it
    returns `this` (mutation, visible through every alias).
  * `.text` / `.sql` / `.query` are the SQL text with placeholders (U2).
  * mysql / mysql2 format values on the client with sqlstring, which inserts
    `toSqlString()` results unescaped (U1): `.raw(...)` calls (except on a
    verified Knex instance), verified `raw` helpers and object literals with
    `toSqlString` are SQL text.

Every trusted form has a minimal-pair negative that is still reported.
"""
import pytest

from sast.parser import parse_source
from sast.taint.origins import resolve_origins
from sast.taint.tracker import (
    FunctionTaintAnalyzer,
    _is_binding_or_assignment_target,
    analyze_file,
    collect_scope_roots,
    find_shadowed_builtins,
)

STS = "import SQL from 'sql-template-strings';"


def findings(src: str, language: str = "typescript"):
    pf = parse_source(src, language, virtual_path="t.ts")
    assert not pf.root.has_error, "test source must parse cleanly"
    return analyze_file(pf, "t.ts")


def module(prelude: str, body: str) -> str:
    return (f"{prelude}\nexport async function h(req: any, res: any, db: any, x: any, f: any, c: any) "
            f"{{ const id = req.query.id; {body} }}")


def classes(body: str, prelude: str = STS) -> set[str]:
    return {f.vuln_class.name for f in findings(module(prelude, body))}


def sqli(body: str, prelude: str = STS) -> bool:
    return "SQLI" in classes(body, prelude)


# --- Substitutions are bound parameters (D12) --------------------------------------

@pytest.mark.parametrize("value", [
    "id",
    "req.body.name",
    "await f(id)",              # UNKNOWN: still bound (the tag never splices)
    "f(id)",
    "x.y",
    "id + 'x'",
    "Number(id)",
    "SQL`x ${id}`",             # a nested statement is a bound value, not inlined
    "SQL`x`.append(id)",        # ... even a mutated one
    "[id, id]",
    "{ a: id }",
    "c ? id : x",
])
def test_substitutions_are_bound(value):
    assert not sqli(f"db.query(SQL`SELECT * FROM t WHERE a = ${{{value}}}`);")


@pytest.mark.parametrize("sink", ["db.query", "db.execute", "pool.query", "sequelize.query"])
def test_statement_is_trusted_at_sql_sinks(sink):
    assert not sqli(f"await {sink}(SQL`SELECT ${{id}}`);")
    assert sqli(f"await {sink}('SELECT ' + id);")


def test_statement_in_a_variable_is_trusted():
    assert not sqli("const q = SQL`SELECT ${id}`; const r = q; db.query(r);")


@pytest.mark.parametrize("body", [
    # The statement is a fragment only while passed around as is (D5).
    "db.query(`${SQL`SELECT ${id}`}`);",
    "db.query(String(SQL`SELECT ${id}`));",
    "db.query(SQL`SELECT ${id}` + '');",
    "db.query(f(SQL`SELECT ${id}`));",
    "db.query(await SQL`SELECT ${id}`);",
    "db.query(SQL`SELECT ${id}`.values);",
    "db.query(SQL`SELECT ${id}`.strings);",
])
def test_statement_loses_trust_when_converted(body):
    assert sqli(body)


# --- append ------------------------------------------------------------------------

@pytest.mark.parametrize("arg", [
    "id",
    "' AND a = ' + id",
    "` AND a = ${id}`",
    "f(id)",                     # UNKNOWN: raw text unless proven a statement
    "...req.query.list",
    "SQL`x` + id",
    "String(SQL`x ${id}`)",
])
def test_append_of_non_statement_is_raw_sql(arg):
    assert sqli(f"db.query(SQL`SELECT 1`.append({arg}));")
    assert sqli(f"const q = SQL`SELECT 1`; q.append({arg}); db.query(q);")


@pytest.mark.parametrize("arg", [
    "' AND a = 1'",
    "` ORDER BY a`",
    "5",
    "SQL` AND a = ${id}`",
    "SQL` AND a = ${id}`.append(' LIMIT 1')",
    "(SQL` AND a = ${id}` as any)",
])
def test_append_of_literal_or_statement_is_safe(arg):
    assert not sqli(f"db.query(SQL`SELECT ${{id}}`.append({arg}));")
    assert not sqli(f"const q = SQL`SELECT ${{id}}`; q.append({arg}); db.query(q);")


@pytest.mark.parametrize("arg", [
    # Not a statement, so concatenated as text: earlier sanitization or
    # another library's binding does not survive (conservative, as for
    # every argument of a known operation in phase 2A).
    "Number(id)",
    "Boolean(id)",
    "knex.raw('?', [id])",
])
def test_append_restores_sanitized_non_statements(arg):
    prelude = STS + " const knex = require('knex')({});"
    assert sqli(f"db.query(SQL`SELECT 1`.append({arg}));", prelude)
    assert sqli(f"const q = SQL`SELECT 1`; q.append({arg}); db.query(q);", prelude)
    # As a substitution the value is bound -- a verified Knex Raw included:
    # it has no toSqlString, so it is escaped as an object, not SQL text.
    assert not sqli(f"db.query(SQL`SELECT 1`.append(SQL`${{{arg}}}`));", prelude)


def test_appended_statement_brings_its_raw_text():
    assert sqli("db.query(SQL`SELECT 1`.append(SQL` AND `.append(id)));")
    assert sqli("const w = SQL` AND `; w.append(id); const q = SQL`SELECT 1`; q.append(w); db.query(q);")
    assert not sqli("const w = SQL` AND ${id}`; const q = SQL`SELECT 1`; q.append(w); db.query(q);")


def test_append_mutates_every_alias():
    assert sqli("const q = SQL`SELECT 1`; const a = q; a.append(id); db.query(q);")
    assert sqli("const q = SQL`SELECT 1`; const list = [q]; list[0].append(id); db.query(q);")
    assert sqli("const q = SQL`SELECT 1`; const a = q.append(' x'); a.append(id); db.query(q);")
    assert not sqli("const q = SQL`SELECT 1`; const a = q; a.append(' x'); db.query(q);")


def test_append_after_use_does_not_reach_back():
    # Single forward pass: an append after the query is not seen by it.
    assert not sqli("const q = SQL`SELECT ${id}`; await db.query(q); q.append(' x');")


def test_reassignment_replaces_the_statement():
    assert not sqli("let q = SQL`SELECT 1`.append(id); q = SQL`SELECT ${id}`; db.query(q);")
    assert sqli("let q = SQL`SELECT ${id}`; q = 'SELECT ' + id; db.query(q);")


@pytest.mark.parametrize("call", ["setName('n')", "setName(id)", "useBind(true)", "useBind(c)", "useBind()"])
def test_config_methods_keep_the_statement(call):
    assert not sqli(f"db.query(SQL`SELECT ${{id}}`.{call});")
    assert not sqli(f"const q = SQL`SELECT ${{id}}`; q.{call}; db.query(q);")
    # ... and chain with append both ways
    assert sqli(f"db.query(SQL`SELECT 1`.{call}.append(id));")


def test_unknown_method_mutates_the_statement():
    assert sqli("const q = SQL`SELECT ${id}`; q.other(id); db.query(q);")
    assert sqli("const q = SQL`SELECT ${id}`; q.strings.push(id); db.query(q);")
    assert sqli("const q = SQL`SELECT ${id}`; q.strings = [id]; db.query(q);")


# --- Text getters (U2) ---------------------------------------------------------------

@pytest.mark.parametrize("getter", ["text", "sql", "query"])
def test_text_getters_of_a_verified_statement_keep_trust(getter):
    assert not sqli(f"const q = SQL`SELECT ${{id}}`; pool.query(q.{getter}, q.values);")
    assert not sqli(f"pool.query(SQL`SELECT ${{id}}`.{getter}, []);")
    assert not sqli(f"const q = SQL`SELECT ${{id}}`.append(' x'); pool.query(q.{getter});")
    # raw text appended is in the text
    assert sqli(f"const q = SQL`SELECT 1`; q.append(id); pool.query(q.{getter});")
    assert sqli(f"pool.query(SQL`SELECT 1`.append(id).{getter});")


@pytest.mark.parametrize("body", [
    "const q = f`SELECT ${id}`; pool.query(q.text);",                            # unverified tag
    "const q = { text: id }; pool.query(q.text);",                               # arbitrary object
    "const q = SQL`SELECT ${id}`; q.other(id); pool.query(q.text);",             # unknown mutation
    "const q = SQL`SELECT ${id}`; pool.query(q.text + ' x');",                   # string operation
    "const q = SQL`SELECT ${id}`; pool.query(q.name);",                          # not a text getter
    "const q = SQL`SELECT ${id}`; pool.query(q['text']);",                       # computed read
    "const q = SQL`SELECT ${id}`; const { text } = q; pool.query(text);",        # destructuring (limitation)
])
def test_text_getters_are_trusted_only_on_verified_statements(body):
    assert sqli(body)


def test_text_getter_keeps_other_classes():
    assert classes("exec(SQL`x ${id}`.text);") >= {"COMMAND_INJECTION"}
    assert classes("res.send(SQL`x ${id}`.sql);") >= {"XSS"}


# --- Raw-SQL objects (U1) ------------------------------------------------------------

@pytest.mark.parametrize("prelude, value", [
    (STS, "x.raw(id)"),                                                    # any receiver (name)
    (STS + " import mysql from 'mysql';", "mysql.raw(id)"),
    (STS + " import { raw } from 'mysql';", "raw(id)"),                    # verified helpers
    (STS + " import { raw } from 'mysql2';", "raw(id)"),
    (STS + " import { raw } from 'mysql2/promise';", "raw(id)"),
    (STS + " import { raw } from 'sqlstring';", "raw(id)"),
    (STS + " const SqlString = require('sqlstring');", "SqlString.raw(id)"),
    (STS + " const { raw: r } = require('sqlstring');", "r(id)"),
    (STS, "{ toSqlString: () => id }"),
    (STS, "{ toSqlString() { return id; } }"),
    (STS, "{ toSqlString: function () { return 'a' + id; } }"),
    (STS, "{ get toSqlString() { const s = id; return () => s; } }"),  # getter: its body counts
    (STS, "{ 'toSqlString': () => id }"),
    (STS, "{ ['toSqlString']: () => id }"),
    (STS, "(x.raw(id))"),                                                  # value positions
    (STS, "c ? x.raw(id) : 1"),
    (STS, "c || x.raw(id)"),
    (STS, "await x.raw(id)"),
    (STS, "(c, x.raw(id))"),
    (STS, "[1, x.raw(id)]"),                                               # escaped one by one
    (STS, "[...[x.raw(id)]]"),
    (STS, "{ a: x.raw(id) }"),
    (STS, "{ a: { toSqlString: () => id } }"),
])
def test_raw_sql_objects_in_substitutions_are_sql_text(prelude, value):
    assert sqli(f"db.query(SQL`SELECT ${{{value}}}`);", prelude)


@pytest.mark.parametrize("prelude, value", [
    (STS, "x.raw('NOW()')"),                       # raw, but constant
    (STS, "{ toSqlString: () => 'NOW()' }"),
    (STS, "x.rawValue(id)"),                       # other names
    (STS, "x.raw"),                                # not a call
    (STS, "x.raw`a ${id}`"),                       # tagged: raw() takes a string
    (STS, "f(x.raw(id))"),                         # inside an UNKNOWN call: D12 (bound)
    (STS, "{ toString: () => id }"),               # toString is not used by sqlstring
    (STS, "{ [c]: () => id }"),                    # computed key: not a literal member
    (STS, "c(x.raw(id)) ? 1 : 2"),                 # in a ternary condition, not a value
    (STS + " import { raw } from './mysql';", "raw(id)"),                  # unverified helper
    (STS + " import { raw } from 'mysql-lookalike';", "raw(id)"),
    (STS + " import { raw } from 'mysql'; function g(raw: any) {}", "raw(id)"),  # shadowed
])
def test_other_values_stay_bound(prelude, value):
    assert not sqli(f"db.query(SQL`SELECT ${{{value}}}`);", prelude)


def test_raw_sql_object_in_a_variable_is_sql_text():
    assert sqli("const r = x.raw(id); db.query(SQL`SELECT ${r}`);")
    assert sqli("const r = { toSqlString: () => id }; db.query(SQL`SELECT ${r}`);")
    assert not sqli("const r = x.raw('NOW()'); db.query(SQL`SELECT ${r}`);")
    # Reassignment replaces the kind.
    assert not sqli("let r = x.raw(id); r = id; db.query(SQL`SELECT ${r}`);")
    # Through an unknown call or a container in a variable: not followed
    # (D12 keeps UNKNOWN values bound; documented limitation).
    assert not sqli("const r = f(x.raw(id)); db.query(SQL`SELECT ${r}`);")


def test_raw_sql_object_outside_a_tag_is_unchanged():
    # Only a substitution of a verified tag is affected: elsewhere a raw
    # object's taint is what it was (its toSqlString body counts in tag files).
    assert sqli("db.query(x.raw(id));")
    assert not sqli("db.query(x.raw('NOW()'));")


# Knex Raw (knex 3.1.0 lib/raw.js and its mixins) defines no toSqlString or
# toPostgres: sqlstring / sql-escaper escape it as an ordinary object
# (objectToValues: escapeId keys, escaped values) and pg JSON-encodes it.
# Only `.raw()` on a verified Knex instance is exempt from the U1 name rule.
KNEX = STS + " const knex = require('knex')({});"
KNEX_MYSQL = KNEX + " import mysql from 'mysql';"


def test_verified_knex_raw_substitution_is_bound():
    assert not sqli("db.query(SQL`SELECT ${knex.raw('?', [id])}`);", KNEX)
    # Same value positions as any substitution.
    assert not sqli("db.query(SQL`SELECT ${[1, knex.raw('?', [id])]}`);", KNEX)


def test_verified_knex_raw_in_a_variable_is_bound():
    assert not sqli("const r = knex.raw('?', [id]); db.query(SQL`SELECT ${r}`);", KNEX)
    # A raw binding of a stored Raw is not looked for at the tag, but the
    # Knex call itself is reported (a call-result binding may be spliced).
    found = findings(module(KNEX_MYSQL, "const r = knex.raw('?', [mysql.raw(id)]); "
                                        "db.query(SQL`SELECT ${r}`);"))
    assert [f.snippet for f in found if f.vuln_class.name == "SQLI"] == ["knex.raw('?', [mysql.raw(id)])"]


def test_verified_knex_raw_with_a_raw_binding_is_sql_text():
    # sqlstring escapes the Raw's `bindings` element by element, so a raw
    # object among them is still inserted unescaped.
    assert sqli("db.query(SQL`SELECT ${knex.raw('?', [mysql.raw(id)])}`);", KNEX_MYSQL)
    assert sqli("db.query(SQL`SELECT ${knex.raw('?', [x.raw(id)])}`);", KNEX)
    assert sqli("db.query(SQL`SELECT ${knex.raw(':v', { v: mysql.raw(id) })}`);", KNEX_MYSQL)
    assert sqli("db.query(SQL`SELECT ${knex.raw('?', [knex.raw('?', [mysql.raw(id)])])}`);",
                KNEX_MYSQL)
    # Minimal pair: a constant raw binding.
    assert not sqli("db.query(SQL`SELECT ${knex.raw('?', [mysql.raw('NOW()')])}`);", KNEX_MYSQL)


@pytest.mark.parametrize("prelude, value", [
    (STS, "knex.raw('?', [id])"),                                         # knex never imported
    (STS + " const knex = require('./knex')({});", "knex.raw('?', [id])"),  # look-alike
    (STS + " const knex = require('knex-lookalike')({});", "knex.raw('?', [id])"),
    (KNEX, "x.raw(id)"),                                                  # other receiver
    (KNEX, "(knex.raw)('?', [id])"),                                      # not the recognised form
])
def test_unverified_raw_substitution_is_sql_text(prelude, value):
    assert sqli(f"db.query(SQL`SELECT ${{{value}}}`);", prelude)


# --- Imports and aliases ---------------------------------------------------------------

@pytest.mark.parametrize("prelude, tag", [
    ("import SQL from 'sql-template-strings';", "SQL"),
    ("import S from 'sql-template-strings';", "S"),
    ("import { SQL } from 'sql-template-strings';", "SQL"),
    ("import { SQL as Q } from 'sql-template-strings';", "Q"),
    ("import { default as Q } from 'sql-template-strings';", "Q"),
    ("import * as ns from 'sql-template-strings';", "ns.SQL"),
    ("import * as ns from 'sql-template-strings';", "ns.default"),
    ("import SQL = require('sql-template-strings');", "SQL"),
    ("const SQL = require('sql-template-strings');", "SQL"),
    ("const { SQL } = require('sql-template-strings');", "SQL"),
    ("const { SQL: Q } = require('sql-template-strings');", "Q"),
    ("const Q = require('sql-template-strings').SQL;", "Q"),
    ("const Q = require('sql-template-strings').default;", "Q"),
    ("const SQL = require('sql-template-strings'); const Q = SQL;", "Q"),
    ("import SQL from 'sql-template-strings';", "SQL.SQL"),
    ("import SQL from 'sql-template-strings';", "(SQL as any)"),
    ("", "require('sql-template-strings')"),
])
def test_verified_tags(prelude, tag):
    assert not sqli(f"db.query({tag}`SELECT ${{id}}`);", prelude)
    # minimal pair: the same tag with raw text appended
    assert sqli(f"db.query({tag}`SELECT 1`.append(id));", prelude)


@pytest.mark.parametrize("prelude, tag", [
    ("", "SQL"),                                                                   # no import
    ("import SQL from './sql-template-strings';", "SQL"),                          # relative
    ("import SQL from 'sql-template-strings-x';", "SQL"),                          # look-alike
    ("import SQL from 'sql-template-strings/index';", "SQL"),                      # deep path
    ("import type SQL from 'sql-template-strings';", "SQL"),                       # type-only
    ("import { type SQL } from 'sql-template-strings';", "SQL"),
    ("import { SQLStatement } from 'sql-template-strings';", "SQLStatement"),      # the class
    ("import SQL from 'sql-template-strings'; function g(SQL: any) {}", "SQL"),    # shadowed
    ("import S from 'sql-template-strings'; let SQL = S; SQL = f;", "SQL"),        # reassigned
    ("import SQL from 'sql-template-strings';", "SQL.default.SQL"),                # path not listed
    ("import SQL from 'sql-template-strings';", "SQL.raw"),
    ("import SQL from 'sql-template-strings';", "f(SQL)"),                         # through a call
    ("const req2 = require; const SQL = req2('sql-template-strings');", "SQL"),
    ("function require(m: string) { return f; } const SQL = require('sql-template-strings');", "SQL"),
    ("import { sql as SQL } from 'slonik';", "SQL"),                               # other library
    ("import Prisma from '@prisma/client';", "Prisma.sql"),                        # 2B-2b-2
])
def test_unverified_tags_are_not_trusted(prelude, tag):
    assert sqli(f"db.query({tag}`SELECT ${{id}}`);", prelude)


@pytest.mark.parametrize("body", [
    "db.query(SQL('SELECT ' + id));",                       # called without a template
    "db.query(SQL(['SELECT '], id));",                      # forged strings array
    "db.query(new SQL.SQLStatement(['SELECT ' + id], []));",
])
def test_non_tagged_uses_are_not_trusted(body):
    assert sqli(body)


# --- Cross-class taint (only SQLI is neutralized) ------------------------------------

CROSS = [
    ("eval({})", "CODE_INJECTION"),
    ("exec({})", "COMMAND_INJECTION"),
    ("res.send({})", "XSS"),
    ("el.innerHTML = {}", "XSS"),
    ("fetch({})", "SSRF"),
    ("fs.readFile({})", "PATH_TRAVERSAL"),
]


@pytest.mark.parametrize("sink, cls", CROSS)
@pytest.mark.parametrize("value", [
    "SQL`x ${id}`",
    "SQL`x ${await f(id)}`",
    "SQL`x`.append(SQL`y ${id}`)",
    "SQL`x ${id}`.setName('n')",
    "SQL`x ${id}`.text",
    "q",
    "await db.query(q)",
])
def test_other_classes_stay_live(sink, cls, value):
    body = f"const q = SQL`x ${{id}}`; {sink.format(value)};"
    assert cls in classes(body.replace("el.innerHTML", "x.innerHTML"))


def test_statement_of_constants_is_clean_everywhere():
    assert not classes("const q = SQL`SELECT ${1} ${'a'}`.append(' x'); db.query(q); eval(q); exec(q.text);")


def test_bound_coercion_is_restored():
    # bind_sql restores first (A9): Number() / Boolean() sanitization does
    # not survive the statement.
    assert {"SSRF", "COMMAND_INJECTION"} <= classes("const q = SQL`x ${Number(id)}`; fetch(q); exec(q);")
    assert "SSRF" in classes("fetch(SQL`x ${Boolean(id)}`);")


# --- Interaction with other libraries (U3) -------------------------------------------

def test_statement_as_knex_binding_is_conservative():
    # Knex inlines its own Raw bindings; how it handles a foreign statement
    # object is not modelled, so it is checked as possibly spliced.
    prelude = STS + " const knex = require('knex')({});"
    assert sqli("await knex.raw('?', [SQL`x ${id}`]);", prelude)
    assert not sqli("await knex.raw('?', [id]);", prelude)


def test_knex_behaviour_is_unchanged_in_tag_files():
    prelude = STS + " const knex = require('knex')({});"
    assert not sqli("await knex.raw('a = ?', [id]);", prelude)
    assert sqli("await knex.raw('a = ' + id);", prelude)
    assert sqli("const r = knex.raw('a = ?', [id]); r.wrap(id, ''); await knex.raw('?', [r]);", prelude)


# --- Performance: operation counts only ------------------------------------------------

def _work(src: str) -> tuple[int, int, list]:
    pf = parse_source(src, "javascript")
    assert not pf.root.has_error
    shadowed = find_shadowed_builtins(pf)
    origins = resolve_origins(pf, _is_binding_or_assignment_target)
    evals = kinds = 0
    out = []
    for scope in collect_scope_roots(pf.root):
        a = FunctionTaintAnalyzer(pf, "t.js", {}, shadowed_builtins=shadowed, origins=origins)
        out += a.analyze(scope)
        evals += a.eval_node_visits
        kinds += a.kind_node_visits
    return evals, kinds, out


PRELUDE_JS = "const SQL = require('sql-template-strings');"


def _sqli(out) -> bool:
    return any(f.vuln_class.name == "SQLI" for f in out)


@pytest.mark.parametrize("make, sqli_expected, d", [
    # nested tags: inner statements are bound values
    (lambda d: "SQL`a ${" * d + "req.query.id" + "}`" * d, False, 1000),
    # long append chains of statements / literals
    (lambda d: "SQL`a`" + ".append(SQL` b ${req.query.id}`)" * d, False, 1500),
    (lambda d: "SQL`a`" + ".append(' b').setName('n')" * d, False, 1500),
    (lambda d: "SQL`a`" + ".append(SQL` b`)" * d + ".append(req.query.id)", True, 1500),
    # nested appends: each argument is evaluated once (append memo)
    (lambda d: "SQL`a`.append(" * d + "SQL` ${req.query.id}`" + ")" * d, False, 1000),
    (lambda d: "SQL`a`.append(" * d + "req.query.id" + ")" * d, True, 1000),
    # appends nested inside substitutions
    (lambda d: "SQL`a`.append(SQL`${" * d + "req.query.id" + "}`)" * d, False, 700),
    # deep value positions of a substitution (raw-object scan)
    (lambda d: "SQL`a ${" + "c ? x.y(1) : " * d + "req.query.id}`", False, 1500),
    (lambda d: "SQL`a ${" + "c ? 1 : " * d + "x.raw(req.query.id)}`", True, 1500),
    (lambda d: "SQL`a ${" + "[" * d + "req.query.id" + "]" * d + "}`", False, 1500),
])
def test_tag_expressions_are_linear(make, sqli_expected, d):
    def src(n):
        # The named statement keeps side-effect tracking active (without
        # any tracked name the walker skips it).
        return PRELUDE_JS + (f"\nasync function h(req, db, c, x) {{ const q0 = SQL`x`; "
                             f"await db.query({make(n)}); }}")
    e1, k1, _ = _work(src(d))
    e2, k2, out = _work(src(2 * d))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert _sqli(out) == sqli_expected


def test_nested_appends_through_names_are_linear():
    def src(n):
        decls = "".join(f"const q{i} = SQL`s{i} ${{req.query.v{i}}}`;\n" for i in range(n + 1))
        expr = "".join(f"q{i}.append(" for i in range(n)) + f"q{n}" + ")" * n
        return PRELUDE_JS + f"\nasync function h(req, db) {{\n{decls}{expr};\nawait db.query(q0);\n}}"
    e1, k1, f1 = _work(src(700))
    e2, k2, f2 = _work(src(1400))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert not _sqli(f2)


def test_many_statements_aliases_and_appends_are_linear():
    def src(n):
        body = "".join(f"const q{i} = SQL`a = ${{req.query.v{i}}}`; const a{i} = q{i}; "
                       f"a{i}.append(req.query.p{i}); await db.query(q{i});\n" for i in range(n))
        return PRELUDE_JS + "\nasync function h(req, db) {\n" + body + "}"
    e1, k1, _ = _work(src(500))
    e2, k2, f2 = _work(src(1000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert len([f for f in f2 if f.vuln_class.name == "SQLI"]) == 1000


def test_files_without_tags_do_no_tag_work():
    n = 1000
    body = "".join(f"db.query(sql`a ${{req.query.v{n}}}`.text);\n" for _ in range(n))
    _, kinds, out = _work("function h(req, db) {\n" + body + "}")
    assert kinds == 0
    assert len([f for f in out if f.vuln_class.name == "SQLI"]) == n
