"""P1 phase 2B-1 -- recognised SQL APIs, inline query-config objects, raw-SQL
sinks and the tagged-sink fix.

Trust rules under test:
  * a query-config object `{ text|sql: ..., values: [...] }` is checked only
    through its SQL text, and only when the receiver is traced to pg / mysql
    (sast/taint/origins.py) and the object literal matches the approved
    shape exactly -- otherwise it is checked as a whole, as before;
  * nothing is recognised by variable or method name alone.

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


def findings(src: str, language: str = "typescript"):
    pf = parse_source(src, language, virtual_path="t.ts")
    assert not pf.root.has_error, "test source must parse cleanly"
    return analyze_file(pf, "t.ts")


def classes(src: str, language: str = "typescript") -> set[str]:
    return {f.vuln_class.name for f in findings(src, language)}


def sqli(src: str, language: str = "typescript") -> list:
    return [f for f in findings(src, language) if f.vuln_class.name == "SQLI"]


def module(prelude: str, body: str) -> str:
    return f"{prelude}\nexport async function h(req: any) {{ const id = req.query.id; {body} }}"


def origins_of(src: str, language: str = "typescript"):
    pf = parse_source(src, language)
    assert not pf.root.has_error
    return resolve_origins(pf, _is_binding_or_assignment_target)


def xfail(reason: str):
    return pytest.mark.xfail(reason=reason, strict=True)


# --- Origins of recognised clients ----------------------------------------------

PG_PRELUDES = [
    "import { Pool } from 'pg'; const pool = new Pool();",
    "import { Client } from 'pg'; const pool = new Client();",
    "import pg from 'pg'; const pool = new pg.Pool();",
    "import * as pg from 'pg'; const pool = new pg.Client();",
    "import { Pool as P } from 'pg'; const pool = new P();",
    "import { default as pg } from 'pg'; const pool = new pg.Pool();",
    "import pg = require('pg'); const pool = new pg.Pool();",
    "const { Pool } = require('pg'); const pool = new Pool();",
    "const { Pool: P } = require('pg'); const pool = new P();",
    "const pg = require('pg'); const pool = new pg.Pool();",
    "const pool = new (require('pg').Pool)();",
    "const pg = require('pg'); const { Pool } = pg; const pool = new Pool();",
    "import { Pool } from 'pg'; const p0 = new Pool(); const pool = await p0.connect();",
    "import { Pool } from 'pg'; const p0 = new Pool(); const pool = p0;",           # alias
    "import { Pool } from 'pg'; const pool = (new Pool() as any);",                 # TS wrapper
]

# mysql (mysqljs) and mysql2 are separate APIs: only mysql2 has execute(),
# rowsAsArray, a promise getConnection() and pool.promise().
MYSQL_PRELUDES = [
    "import mysql from 'mysql'; const pool = mysql.createConnection({});",
    "const mysql = require('mysql'); const pool = mysql.createPool({});",
    "import { createConnection } from 'mysql'; const pool = createConnection({});",
    "import * as mysql from 'mysql'; const pool = mysql.createPool({});",
]

MYSQL2_PRELUDES = [
    "import mysql from 'mysql2'; const pool = mysql.createPool({});",
    "import mysql from 'mysql2/promise'; const pool = await mysql.createConnection({});",
    "import { createPool } from 'mysql2'; const pool = createPool({});",
    "const mysql = require('mysql2'); const pool = mysql.createPool({}).promise();",
    "import mysql from 'mysql2/promise'; const p = mysql.createPool({}); const pool = await p.getConnection();",
]


@pytest.mark.parametrize("prelude", PG_PRELUDES)
def test_resolver_recognises_pg_clients(prelude):
    assert origins_of(prelude).trusted_names.get("pool") == ("entity", "pg.client")


@pytest.mark.parametrize("prelude", MYSQL_PRELUDES)
def test_resolver_recognises_mysql_clients(prelude):
    assert origins_of(prelude).trusted_names.get("pool") == ("entity", "mysql.client")


@pytest.mark.parametrize("prelude", MYSQL2_PRELUDES)
def test_resolver_recognises_mysql2_clients(prelude):
    assert origins_of(prelude).trusted_names.get("pool") == ("entity", "mysql2.client")


@pytest.mark.parametrize("prelude", [
    # mysqljs getConnection() is callback-only and it has no .promise().
    "import mysql from 'mysql'; const p = mysql.createPool({}); const pool = await p.getConnection();",
    "const mysql = require('mysql'); const pool = mysql.createPool({}).promise();",
])
def test_resolver_does_not_give_mysql_the_mysql2_derivations(prelude):
    assert origins_of(prelude).trusted_names.get("pool") is None


@pytest.mark.parametrize("prelude, name, entity", [
    ("import postgres from 'postgres'; const sql = postgres('url');", "sql", "postgres.sql"),
    ("const postgres = require('postgres'); const sql = postgres();", "sql", "postgres.sql"),
    ("const knex = require('knex')({ client: 'pg' });", "knex", "knex.instance"),
    ("import knex from 'knex'; const db = knex({});", "db", "knex.instance"),
    ("import { knex } from 'knex'; const db = knex({});", "db", "knex.instance"),
    ("import { PrismaClient } from '@prisma/client'; const prisma = new PrismaClient();", "prisma", "prisma.client"),
])
def test_resolver_recognises_other_libraries(prelude, name, entity):
    assert origins_of(prelude).trusted_names.get(name) == ("entity", entity)


# Preludes in which `pool` must NOT be recognised. Each differs from a
# recognised prelude by one detail.
UNTRUSTED_PRELUDES = [
    "const pool = new Pool();",                                           # no import at all
    "import { Pool } from './pg'; const pool = new Pool();",              # relative module
    "import { Pool } from 'pg-promise'; const pool = new Pool();",        # look-alike package
    "import { Pool } from '@acme/pg'; const pool = new Pool();",
    "import type { Pool } from 'pg'; const pool = new Pool();",           # type-only import
    "import { type Pool } from 'pg'; const pool = new Pool();",
    "import { Pool } from 'pg'; function f(Pool: any) {} const pool = new Pool();",  # shadowed import
    "import { Pool } from 'pg'; class Pool2 {} const Pool = 1; const pool = new Pool();",
    "import { Pool } from 'pg'; const pool = new Pool(); function g(pool: any) {}",  # shadowed client
    "import { Pool } from 'pg'; let pool = new Pool(); pool = other;",                # reassigned
    "import pg from 'pg'; pg = fake; const pool = new pg.Pool();",                     # reassigned import
    "import { Pool } from 'pg'; const pool = new Pool(); try {} catch (pool) {}",
    "import { Pool } from 'pg'; const pool = new Pool(); for (const pool of xs) {}",
    "const require = (m: string) => fake; const { Pool } = require('pg'); const pool = new Pool();",
    "const pool = { query(cfg: any) { return run(cfg.text + cfg.values); } };",       # spoofed object
    "const pg = { Pool: class { query() {} } }; const pool = new pg.Pool();",         # spoofed module
    "import { Pool } from 'pg'; const pool = Pool();",                                 # call, not new
    "import pg from 'pg'; const pool = new pg['Pool']();",                             # computed member
    "import { Pool } from 'pg'; const pool = makePool(new Pool());",                   # unknown call
    "import { Pool } from 'pg'; const p0 = new Pool(); const pool = p0.getClient();",  # unknown method
    "import { Pool } from 'pg'; const p0 = new Pool(); const pool = await p0.connect`x`;",  # tagged
    "const pg = await import('pg'); const pool = new pg.Pool();",                     # dynamic import
    "import { Pool } from 'pg'; const pool = new Pool(); export function k() { const pool = 1; }",  # 2 defs
    "import { Pool } from 'pg'; const pool = cond ? new Pool() : fake;",               # not a chain
    "import { PrismaClient } from '@prisma/client'; const pool = new PrismaClient();", # other library
]


@pytest.mark.parametrize("prelude", UNTRUSTED_PRELUDES)
def test_resolver_rejects_untraceable_or_spoofed_clients(prelude):
    assert origins_of(prelude).trusted_names.get("pool") in (None, ("entity", "prisma.client"))
    assert origins_of(prelude).trusted_names.get("pool") != ("entity", "pg.client")


def test_resolver_ignores_names_not_derived_from_a_package():
    # `a`, `b`, `c` never reach a package, so only the import is recorded.
    o = origins_of("import { Pool } from 'pg'; const a = b; const b = a; const c = d.x;")
    assert o.trusted_names == {"Pool": ("module", "pg", ("Pool",))}


# --- Inline query-config objects -----------------------------------------------

PG_SAFE = "pool.query({ text: 'SELECT * FROM t WHERE id = $1', values: [id] });"
PG_TAINTED_TEXT = "pool.query({ text: 'SELECT * FROM t WHERE id = ' + id, values: [] });"
MYSQL_SAFE = "pool.query({ sql: 'SELECT * FROM t WHERE id = ?', values: [id] });"
MYSQL_TAINTED_TEXT = "pool.query({ sql: 'SELECT * FROM t WHERE id = ' + id, values: [] });"


@pytest.mark.parametrize("prelude", PG_PRELUDES)
def test_pg_config_object_binds_values(prelude):
    assert not sqli(module(prelude, PG_SAFE))
    assert sqli(module(prelude, PG_TAINTED_TEXT))


@pytest.mark.parametrize("prelude", MYSQL2_PRELUDES)
@pytest.mark.parametrize("method", ["query", "execute"])
def test_mysql2_config_object_binds_values(prelude, method):
    assert not sqli(module(prelude, MYSQL_SAFE.replace("query", method)))
    assert sqli(module(prelude, MYSQL_TAINTED_TEXT.replace("query", method)))


@pytest.mark.parametrize("prelude", MYSQL_PRELUDES)
def test_mysql_config_object_binds_values_on_query(prelude):
    assert not sqli(module(prelude, MYSQL_SAFE))
    assert sqli(module(prelude, MYSQL_TAINTED_TEXT))


@pytest.mark.parametrize("prelude", MYSQL_PRELUDES)
@pytest.mark.parametrize("body", [
    # mysqljs has no execute(): no config-object trust there.
    "pool.execute({ sql: 'SELECT * FROM t WHERE id = ?', values: [id] });",
    # rowsAsArray is a mysql2 extension: not an allowed mysql key.
    "pool.query({ sql: 'SELECT * FROM t WHERE id = ?', values: [id], rowsAsArray: true });",
])
def test_mysql_does_not_get_mysql2_only_trust(prelude, body):
    assert sqli(module(prelude, body))
    # Control: the same object without the mysql2-only feature is trusted.
    assert not sqli(module(prelude, MYSQL_SAFE))


@pytest.mark.parametrize("prelude", MYSQL2_PRELUDES)
def test_mysql2_keeps_rows_as_array(prelude):
    body = "pool.query({ sql: 'SELECT * FROM t WHERE id = ?', values: [id], rowsAsArray: true });"
    assert not sqli(module(prelude, body))


@pytest.mark.parametrize("prelude", UNTRUSTED_PRELUDES)
def test_config_object_on_unrecognised_receiver_is_checked_whole(prelude):
    # Same object as PG_SAFE: tainted `values` are reported because the
    # receiver is not a recognised client.
    assert sqli(module(prelude, PG_SAFE))


@pytest.mark.parametrize("obj", [
    "{ 'text': 'S $1', 'values': [id] }",                         # quoted keys
    "{ text, values }",                                           # shorthand
    "{ /* c */ text: 'S $1', values: [id], name: 'q1', rowMode: 'array', types: t }",
    "{ values: [id], text: 'S $1' }",                             # order
    "{ text: 'S ' + Number(id) + ' AND x = $1', values: [id] }",  # 2A coercion in text
    "{ text: `S $1`, values: [id] }",
])
def test_pg_config_object_allowed_forms(obj):
    prelude = "import { Pool } from 'pg'; const pool = new Pool(); const text = 'S $1';"
    body = f"const values = [id]; pool.query({obj});"
    assert not sqli(module(prelude, body))


@pytest.mark.parametrize("obj", [
    "{ text: 'S $1', values: [id], ...extra }",                   # spread
    "{ ...extra, text: 'S $1', values: [id] }",
    "{ text: 'S $1', values: [id], [k]: 1 }",                     # computed key
    "{ text: 'S $1', text: 'S $2', values: [id] }",               # duplicate text key
    "{ text: 'S $1', 'text': 'S $2', values: [id] }",             # duplicate via quoted key
    "{ text: 'S $1', values: [id], values: [1] }",                # any duplicate key
    "{ get text() { return 'S $1'; }, values: [id] }",            # getter
    "{ set x(v: any) {}, text: 'S $1', values: [id] }",           # setter
    "{ text: 'S $1', values: [id], m() {} }",                     # method
    "{ text: 'S $1', values: [id], unknownKey: 1 }",              # unknown property
    "{ text: 'S $1', values: [id], __proto__: p }",
    "{ text: 'S $1', values: [id], 1: 'x' }",                     # numeric key
    "{ 'te\\x78t': 'S $1', values: [id] }",                       # escaped key
    "{ sql: 'S $1', values: [id] }",                              # mysql key on pg
    "{ values: [id] }",                                           # no text key
    "{ text: 'S $1', sql: 'S $1', values: [id] }",
])
def test_pg_config_object_rejected_shapes_are_checked_whole(obj):
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    assert sqli(module(prelude, f"pool.query({obj});"))


@pytest.mark.parametrize("obj", [
    "{ text: 'S ?', values: [id] }",                              # pg key on mysql
    "{ sql: 'S ?', values: [id], rowMode: 'array' }",             # pg-only option
])
def test_mysql_config_object_rejected_shapes_are_checked_whole(obj):
    prelude = "import mysql from 'mysql2'; const pool = mysql.createPool({});"
    assert sqli(module(prelude, f"pool.query({obj});"))


@pytest.mark.parametrize("text", [
    "{ toString: () => 'S ' + id }",                      # object literal
    "{ toString() { return 'S ' + id; } }",               # object with a method
    "() => 'S ' + id",                                    # arrow function
    "function () { return 'S ' + id; }",                  # function expression
    "(() => 'S ' + id)",                                  # parenthesised
    "(() => 'S ' + id) as any",                           # TS wrapper
    "class { toString() { return 'S ' + id; } }",         # class expression
])
def test_non_string_text_values_fall_back_to_checking_the_whole_object(text):
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    # `values` carries the taint, so the object is reported only if the
    # shape is (correctly) not trusted.
    assert sqli(module(prelude, f"pool.query({{ text: {text}, values: [id] }});"))
    # Control: a string-like text with the same values is trusted.
    assert not sqli(module(prelude, "pool.query({ text: 'S $1', values: [id] });"))


@pytest.mark.parametrize("text", [
    "'SELECT $1'", "`SELECT $1`", "('SELECT $1')", "'SELECT ' + 'x' + ' $1'",
    "c ? 'SELECT $1' : 'SELECT $2'", "('SELECT $1' as string)", "String(1)",
])
def test_string_like_text_values_are_still_trusted(text):
    prelude = "import { Pool } from 'pg'; const pool = new Pool(); const c = 1;"
    assert not sqli(module(prelude, f"pool.query({{ text: {text}, values: [id] }});"))


@pytest.mark.parametrize("arg", [
    "({ text: 'S $1', values: [id] })",
    "(({ text: 'S $1', values: [id] }))",
    "{ text: 'S $1', values: [id] } as const",
    "({ text: 'S $1', values: [id] } satisfies object)",
    "{ text: 'S $1', values: [id] } as any",
])
def test_wrapped_inline_config_objects_are_recognised(arg):
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    assert not sqli(module(prelude, f"pool.query({arg});"))
    # Wrapping does not relax the shape: the tainted text is still reported.
    tainted = arg.replace("'S $1'", "'S ' + id")
    assert sqli(module(prelude, f"pool.query({tainted});"))


@pytest.mark.parametrize("obj", [
    "({ text: 'S $1', values: [id], ...extra })",
    "({ text: 'S $1', values: [id], [k]: 1 } as const)",
    "({ text: 'S $1', text: 'S $2', values: [id] })",
    "({ get text() { return 'S $1'; }, values: [id] })",
    "({ text: 'S $1', values: [id], unknownKey: 1 } as any)",
])
def test_wrapped_config_objects_keep_strict_shape_checks(obj):
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    assert sqli(module(prelude, f"pool.query({obj});"))


@pytest.mark.parametrize("body", [
    "pool.execute({ text: 'S $1', values: [id] });",              # pg has no execute(config)
    "db.query({ text: 'S $1', values: [id] });",                  # unrecognised receiver
    "pool.other.query({ text: 'S $1', values: [id] });",          # member of the client
    "(cond ? pool : db).query({ text: 'S $1', values: [id] });",  # not a traceable chain
])
def test_config_object_trust_is_limited_to_the_approved_call(body):
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    assert sqli(module(prelude, body))


def test_only_argument_zero_is_treated_as_a_config_object():
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    # The second argument (values) of a plain text query is not a sink
    # position, before or after phase 2B.
    assert not sqli(module(prelude, "pool.query('SELECT $1', [id]);"))
    assert not sqli(module(prelude, "pool.query({ text: 'SELECT $1' }, [id]);"))
    assert sqli(module(prelude, "pool.query({ text: 'SELECT ' + id }, []);"))


def test_config_object_through_variable_is_not_trusted_yet():
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    # Field-insensitive objects: a variable-held config is checked whole.
    assert sqli(module(prelude, "const q = { text: 'S $1', values: [id] }; pool.query(q);"))


@xfail("P1 2B-3 / phase 3: variable-held query configs need field-sensitive objects")
def test_fp_variable_held_query_config():
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    assert not sqli(module(prelude, "const q = { text: 'S $1', values: [id] }; pool.query(q);"))


@pytest.mark.parametrize("text", [
    "'S ' + encodeURIComponent(id)", "'S ' + he.encode(id)", "'S ' + DOMPurify.sanitize(id)",
    "'S ' + escape(id)", "`S ${id}`", "id", "String(id)",
])
def test_other_class_sanitizers_do_not_make_sql_text_safe(text):
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    assert sqli(module(prelude, f"pool.query({{ text: {text}, values: [] }});"))
    assert sqli(module("", f"db.query({text});"))


def test_finding_for_config_object_cites_the_text_input():
    prelude = "import { Pool } from 'pg'; const pool = new Pool();"
    fs = sqli(module(prelude, "pool.query({ text: 'S ' + req.query.col, values: [id] });"))
    assert len(fs) == 1 and "req.query.col" in fs[0].tainted_source


# --- Raw-SQL sinks ---------------------------------------------------------

@pytest.mark.parametrize("method", ["$queryRawUnsafe", "$executeRawUnsafe"])
def test_prisma_unsafe_raw_methods_are_sinks(method):
    assert sqli(module("", f"await prisma.{method}('SELECT * FROM t WHERE id = ' + id);"))
    assert sqli(module("", f"await tx.{method}(`SELECT * FROM t WHERE id = ${{id}}`);"))
    assert not sqli(module("", f"await prisma.{method}('SELECT * FROM t WHERE id = $1', id);"))


KNEX_RAW_METHODS = ["whereRaw", "orWhereRaw", "andWhereRaw", "havingRaw", "orHavingRaw",
                    "orderByRaw", "groupByRaw", "joinRaw", "fromRaw"]


@pytest.mark.parametrize("method", KNEX_RAW_METHODS)
def test_knex_raw_builder_methods_are_sinks(method):
    assert sqli(module("", f"await db('t').{method}('id = ' + id);"))
    assert not sqli(module("", f"await db('t').{method}('id = ?', [id]);"))


KNEX_PRELUDES = [
    ("const knex = require('knex')({ client: 'pg' });", "knex"),
    ("import knex from 'knex'; const db = knex({});", "db"),
    ("import { knex } from 'knex'; const db = knex({});", "db"),
    ("import Knex from 'knex'; const k0 = Knex({}); const db = k0;", "db"),
]


@pytest.mark.parametrize("prelude, name", KNEX_PRELUDES)
def test_knex_raw_on_recognised_instance_is_a_sink(prelude, name):
    assert sqli(module(prelude, f"await {name}.raw('SELECT * FROM t WHERE id = ' + id);"))
    assert not sqli(module(prelude, f"await {name}.raw('SELECT * FROM t WHERE id = ?', [id]);"))


@pytest.mark.parametrize("prelude, call", [
    ("", "db.raw('S ' + id)"),                                                    # no origin
    ("const db = { raw: (s: string) => s };", "db.raw('S ' + id)"),               # spoofed
    ("import knex from './knex'; const db = knex({});", "db.raw('S ' + id)"),     # relative module
    ("const knex = require('knex')({}); function f(knex: any) {}", "knex.raw('S ' + id)"),  # shadowed
    ("", "body.raw('S ' + id)"),
    ("import postgres from 'postgres'; const sql = postgres();", "sql.raw('S ' + id)"),     # wrong library
])
def test_generic_raw_is_not_a_sink_without_a_recognised_receiver(prelude, call):
    assert not sqli(module(prelude, f"await {call};"))


POSTGRES_PRELUDES = [
    "import postgres from 'postgres'; const sql = postgres('url');",
    "const postgres = require('postgres'); const sql = postgres();",
    "import pg_ from 'postgres'; const sql = pg_({ max: 1 });",
]


@pytest.mark.parametrize("prelude", POSTGRES_PRELUDES)
def test_postgres_unsafe_is_a_sink(prelude):
    assert sqli(module(prelude, "await sql.unsafe('SELECT * FROM t WHERE id = ' + id);"))
    assert not sqli(module(prelude, "await sql.unsafe('SELECT * FROM t WHERE id = $1', [id]);"))
    # A raw fragment nested in a tag is still a call to the sink.
    assert sqli(module(prelude, "await sql`SELECT * FROM ${sql.unsafe(id)}`;"))


@pytest.mark.parametrize("prelude", [
    "",                                                                   # no origin
    "import postgres from './postgres'; const sql = postgres();",          # relative module
    "import postgres from 'postgres'; const sql = postgres(); function f(sql: any) {}",  # shadowed
    "import { sql } from 'slonik';",                                       # deferred library
    "import postgres from 'postgres'; const sql = postgres; ",             # not called
])
def test_unsafe_is_not_a_sink_without_a_recognised_receiver(prelude):
    assert not sqli(module(prelude, "await sql.unsafe('SELECT * FROM t WHERE id = ' + id);"))


def test_name_and_provenance_sinks_report_once():
    prelude = "const knex = require('knex')({});"
    fs = sqli(module(prelude, "await knex.raw('S ' + id); await knex('t').whereRaw('x = ' + id);"))
    assert len(fs) == 2


# --- Knex bindings are not SQL text -----------------------------------------------
# Every Knex raw method is `(sql, bindings)` (knex lib/query/querybuilder.js;
# andWhereRaw is an alias of whereRaw, joinRaw forwards to client.raw(sql,
# bindings)). Only argument 0 is SQL text; bindings -- an array, a named
# object or a single value -- are escaped by Knex and must not be reported.

KNEX_PRELUDE = "const knex = require('knex')({ client: 'pg' });"
# (method call prefix, method) for all ten raw sinks
KNEX_CALLS = [(f"knex('t').{m}", m) for m in KNEX_RAW_METHODS] + [("knex.raw", "raw")]
KNEX_IDS = [m for _, m in KNEX_CALLS]

BINDING_FORMS = [
    "{call}('a = ?', [id])",                     # positional array
    "{call}('a = :id', {{ id }})",               # named bindings
    "{call}('a = ?', id)",                       # single binding value
    "{call}('a = ? AND b = ?', [1, id])",        # tainted among static bindings
    "{call}('?? = ?', ['a', id])",               # identifier + value bindings
]


def test_knex_raw_with_tainted_binding_example():
    src = (KNEX_PRELUDE + "\nexport async function h(req: any) {"
           " const userId = req.params.id;"
           " await knex.raw('SELECT * FROM users WHERE id = ?', [userId]); }")
    assert not [f for f in findings(src) if f.vuln_class.name == "SQLI"]


@pytest.mark.parametrize("form", BINDING_FORMS)
@pytest.mark.parametrize("call,method", KNEX_CALLS, ids=KNEX_IDS)
def test_knex_static_sql_with_tainted_bindings_is_not_reported(call, method, form):
    assert not sqli(module(KNEX_PRELUDE, "await " + form.format(call=call) + ";"))


@pytest.mark.parametrize("call,method", KNEX_CALLS, ids=KNEX_IDS)
def test_knex_bindings_held_in_variables_are_not_reported(call, method):
    assert not sqli(module(KNEX_PRELUDE, f"const b = [id]; await {call}('a = ?', b);"))
    assert not sqli(module(KNEX_PRELUDE, f"const q = 'a = ?'; await {call}(q, [id]);"))


@pytest.mark.parametrize("call,method", KNEX_CALLS, ids=KNEX_IDS)
def test_knex_tainted_sql_text_is_still_reported(call, method):
    assert sqli(module(KNEX_PRELUDE, f"await {call}('a = ' + id);"))
    assert sqli(module(KNEX_PRELUDE, f"await {call}(`a = ${{id}}`, []);"))
    assert sqli(module(KNEX_PRELUDE, f"const q = 'a = ' + id; await {call}(q, [1]);"))
    # Tainted SQL text is reported even when bindings are also passed.
    assert sqli(module(KNEX_PRELUDE, f"await {call}('a = ' + id + ' AND b = ?', [id]);"))


@pytest.mark.parametrize("method", KNEX_RAW_METHODS)
def test_knex_raw_object_with_tainted_sql_as_argument_is_reported(method):
    fs = sqli(module(KNEX_PRELUDE, f"await knex('t').{method}(knex.raw('a = ' + id));"))
    assert {f.sink for f in fs} == {"`knex.raw(...)`", f"`knex.{method}(...)`"}


# Formerly a strict xfail: knex.raw(sql, bindings) on a recognised instance
# now returns a fragment tainted by its SQL text only (SQL_FRAGMENT_BUILDERS).
def test_fp_knex_static_raw_with_tainted_bindings_as_sql_argument():
    assert not sqli(module(KNEX_PRELUDE, "await knex('t').whereRaw(knex.raw('a = ?', [id]));"))


# --- knex.raw() fragments: taint comes from the SQL text only ---------------------

def test_nested_knex_raw_example_is_not_reported():
    src = (KNEX_PRELUDE + "\nexport async function h(req: any) {"
           " const userId = req.params.id;"
           " await knex('users').whereRaw(knex.raw('id = ?', [userId])); }")
    assert not [f for f in findings(src) if f.vuln_class.name == "SQLI"]


@pytest.mark.parametrize("raw", [
    "knex.raw('a = ?', [id])",                   # array bindings
    "knex.raw('a = :id', { id })",               # named bindings
    "knex.raw('a = :v', { v: id })",
    "knex.raw('a = ?', id)",                     # single binding
    "knex.raw('a = ? AND b = ?', [1, id])",
    "knex.raw('a', ...[id])",                    # spread after the SQL text: bindings
])
@pytest.mark.parametrize("method", KNEX_RAW_METHODS)
def test_static_knex_raw_with_tainted_bindings_nested_in_builder(method, raw):
    assert not sqli(module(KNEX_PRELUDE, f"await knex('t').{method}({raw});"))


@pytest.mark.parametrize("raw", [
    "knex.raw('a = ' + id)",                     # concatenation
    "knex.raw(`a = ${id}`)",                     # template literal
    "knex.raw(q)",                               # through a variable
    "knex.raw(q, [1])",
    "knex.raw('a = ' + id + ' AND b = ?', [id])",  # tainted SQL and tainted bindings
])
def test_tainted_sql_in_knex_raw_is_reported(raw):
    fs = sqli(module(KNEX_PRELUDE, f"const q = 'a = ' + id; await knex('t').whereRaw({raw});"))
    assert "`knex.whereRaw(...)`" in {f.sink for f in fs}
    assert "`knex.raw(...)`" in {f.sink for f in fs}


def test_knex_raw_keeps_phase_2a_sanitization_rules():
    # The knex.raw sink itself sees Number(...) as SQLI-safe (phase 2A), but
    # the fragment, like any unknown call, does not carry that sanitization
    # to the outer builder (unchanged conservative behaviour).
    fs = sqli(module(KNEX_PRELUDE, "await knex('t').whereRaw(knex.raw(Number(id), [id]));"))
    assert {f.sink for f in fs} == {"`knex.whereRaw(...)`"}
    assert not sqli(module(KNEX_PRELUDE, "await knex.raw(Number(id), [id]);"))


def test_knex_raw_fragment_held_in_variable():
    assert not sqli(module(KNEX_PRELUDE, "const r = knex.raw('a = ?', [id]); await knex('t').whereRaw(r);"))
    assert sqli(module(KNEX_PRELUDE, "const r = knex.raw('a = ' + id); await knex('t').whereRaw(r);"))


@pytest.mark.parametrize("prelude, raw", [
    ("const o = { raw: (...a: any[]) => a };", "o.raw('a = ?', [id])"),          # unrelated object
    ("", "db.raw('a = ?', [id])"),                                                # untraced receiver
    ("const knex = require('knex')({}); function f(knex: any) {}", "knex.raw('a = ?', [id])"),  # shadowed
    ("import knex from './knex'; const db = knex({});", "db.raw('a = ?', [id])"),  # relative module
    ("import postgres from 'postgres'; const sql = postgres();", "sql.raw('a = ?', [id])"),  # other library
    (KNEX_PRELUDE, "knex.other('a = ?', [id])"),                                  # other method
    (KNEX_PRELUDE, "knex.raw(...[`a = ${id}`])"),                                  # spread hides the SQL text
    (KNEX_PRELUDE, "knex.raw`a = ${id}`"),                                         # tagged: no positions
    (KNEX_PRELUDE, "knex.raw`a = ${1} AND b = ${id}`"),                            # ... not even the first one
    (KNEX_PRELUDE + " const pre: any[] = [];", "knex.raw(...pre, 'a = ' + id)"),   # SQL text after a spread
])
def test_other_raw_calls_keep_conservative_propagation(prelude, raw):
    # The bindings still taint the result, so the builder reports it.
    fs = sqli(module(prelude, f"await knex('t').whereRaw({raw});"))
    assert any(f.sink.endswith(".whereRaw(...)`") for f in fs)


def test_unrelated_raw_result_keeps_taint_in_other_sinks():
    # Ordinary propagation through an unknown `.raw()` reaches any sink.
    assert sqli(module("const o = { raw: (s: any, b: any) => s + b };", "await db.query(o.raw('S ', [id]));"))
    assert "CODE_INJECTION" in classes(module("", "eval(lib.raw('x', [id]));"))
    assert "CODE_INJECTION" in classes(module(KNEX_PRELUDE, "eval(knex.raw('x = ' + id, []));"))


def test_other_sql_sinks_keep_their_argument_handling():
    # Only argument 0 of query/execute/Prisma/postgres raw sinks is SQL text.
    assert sqli(module("", "await db.query('SELECT ' + id);"))
    assert not sqli(module("", "await db.query('SELECT $1', [id]);"))
    assert sqli(module("", "await db.execute('SELECT ' + id, []);"))
    assert not sqli(module("", "await db.execute('SELECT ?', [id]);"))
    assert not sqli(module("", "await prisma.$queryRawUnsafe('SELECT $1', id);"))
    pg_sql = "import postgres from 'postgres'; const sql = postgres();"
    assert not sqli(module(pg_sql, "await sql.unsafe('SELECT $1', [id]);"))
    assert sqli(module(pg_sql, "await sql.unsafe('SELECT ' + id, []);"))
    # Sinks with arg_indices=() still check every argument.
    assert "CODE_INJECTION" in classes(module("", "new Function('a', id);"))


@pytest.mark.parametrize("call", ["o.whereRaw", "foo.bar.havingRaw", "whereRaw", "qb.orderByRaw"])
def test_knex_builder_names_match_any_receiver(call):
    # Current, documented behaviour: the *Raw builder names are matched by
    # name on any receiver (Objection, Bookshelf and AdonisJS Lucid expose the
    # same (sql, bindings) methods). Bindings are never checked here either.
    assert sqli(module("", f"{call}('a = ' + id);"))
    assert not sqli(module("", f"{call}('a = ?', [id]);"))


# --- Tagged calls on sinks (bug fix) ----------------------------------------------

@pytest.mark.parametrize("body, cls", [
    ("db.query`SELECT * FROM t WHERE a = ${1} AND b = ${id}`;", "SQLI"),
    ("db.query`SELECT ${'x'} ${'y'} ${id}`;", "SQLI"),
    ("exec`ls ${'-l'} ${id}`;", "COMMAND_INJECTION"),
    ("eval`${1}${id}`;", "CODE_INJECTION"),
])
def test_tagged_sink_checks_every_substitution(body, cls):
    assert cls in classes(module("", body))


@pytest.mark.parametrize("body", [
    "db.query`SELECT * FROM t WHERE a = ${1}`;",
    "db.query`SELECT 1`;",
])
def test_tagged_sink_with_constant_substitutions_is_clean(body):
    assert not sqli(module("", body))


@pytest.mark.parametrize("body", [
    "db.query(myTag`SELECT ${id}`);",
    "db.query(String.raw`SELECT ${id}`);",
    "db.query(sql`SELECT ${id}`);",
    "db.query(sql<User>`SELECT ${id}`);",
])
def test_unknown_tags_are_not_trusted(body):
    assert sqli(module("", body))


@pytest.mark.parametrize("prelude", [
    "function sql(s: any, ...v: any[]) { return s.join('') + v.join(''); }",   # local look-alike
    "import sql from './sql';",
    "import { sql } from 'sql-tag-lookalike';",
    "import SQL from 'sql-template-strings'; function f(SQL: any) {}",
])
def test_shadowed_or_unknown_sql_tags_are_not_trusted(prelude):
    tag = "SQL" if "SQL" in prelude else "sql"
    assert sqli(module(prelude, f"db.query({tag}`SELECT ${{id}}`);"))


# --- Phase 2B-2 targets -------------------------------------------------------------

def test_sql_template_strings_fragment_is_trusted():
    # P1 2B-2b-1 (formerly a strict xfail); see tests/test_sql_template_strings.py.
    assert not sqli(module("import SQL from 'sql-template-strings';", "db.query(SQL`SELECT ${id}`);"))


def test_prisma_sql_fragment_is_trusted():
    # P1 2B-2b-2 (formerly a strict xfail); see tests/test_prisma_tagged_sql.py.
    prelude = "import { Prisma } from '@prisma/client';"
    assert not sqli(module(prelude, "db.query(Prisma.sql`SELECT ${id}`);"))


def test_prisma_raw_spliced_into_query_raw_is_reported():
    # P1 2B-2b-2 (formerly a strict xfail); see tests/test_prisma_tagged_sql.py.
    prelude = "import { PrismaClient, Prisma } from '@prisma/client'; const prisma = new PrismaClient();"
    assert sqli(module(prelude, "await prisma.$queryRaw`SELECT * FROM ${Prisma.raw(id)}`;"))


# --- Performance: operation counts, no timing ---------------------------------

def _origin_work(src: str) -> int:
    return origins_of(src, "javascript").work


def test_origin_pass_is_linear_in_alias_chain_length():
    def chain(n: int) -> str:
        lines = ["const { Pool } = require('pg');", "const a0 = new Pool();"]
        lines += [f"const a{i} = a{i - 1};" for i in range(1, n)]
        return "\n".join(lines)
    w1, w2 = _origin_work(chain(2500)), _origin_work(chain(5000))
    assert w2 <= 2.5 * w1 + 10, (w1, w2)
    assert w2 <= 5 * 5000
    # Whole-source scans stay bounded however long the chain is (after a few
    # regex rounds the pass switches to a single indexing walk).
    assert origins_of(chain(5000), "javascript").source_scans <= 10
    # Deep derivation chains resolve without recursion.
    assert origins_of(chain(5000), "javascript").trusted_names.get("a4999") == ("entity", "pg.client")


def test_long_module_member_path_is_bounded():
    # `pg.m0.m1. ... .mN` can never match an origin rule, so the resolver
    # must stop extending the path (previously: an ever-growing tuple copied
    # per segment, quadratic and invisible to the work counter).
    def src(n: int) -> str:
        return "const pg = require('pg'); const x = pg." + ".".join(f"m{i}" for i in range(n)) + ";"
    w1, w2 = _origin_work(src(2000)), _origin_work(src(4000))
    assert w2 <= 2.5 * w1 + 10, (w1, w2)
    assert w2 <= 3 * 4000
    o = origins_of(src(4000), "javascript")
    assert o.trusted_names.get("x") is None
    assert o.trusted_names.get("pg") == ("module", "pg", ())
    # Short paths that a rule can match still resolve (incl. a `default` hop).
    assert origins_of("const pg = require('pg'); const pool = new pg.default.Pool();",
                      "javascript").trusted_names.get("pool") == ("entity", "pg.client")


def test_many_recognised_imports_use_the_index_fallback():
    from sast.taint.origins import _MAX_REGEX_NAMES, _MAX_SCAN_ROUNDS

    def src(n: int) -> str:
        imports = "\n".join(f"import {{ Pool as P{i} }} from 'pg';" for i in range(n))
        uses = "\n".join(f"const c{i} = new P{i}();" for i in range(n))
        return imports + "\n" + uses
    o = origins_of(src(4000), "javascript")
    # Each regex scan is tried with at most _MAX_REGEX_NAMES alternatives;
    # 4000 names in one batch go to the single indexing walk instead.
    assert o.regex_width <= _MAX_REGEX_NAMES * _MAX_SCAN_ROUNDS, o.regex_width
    assert o.source_scans <= _MAX_SCAN_ROUNDS + 2
    w1, w2 = _origin_work(src(2000)), _origin_work(src(4000))
    assert w2 <= 2.5 * w1 + 10, (w1, w2)
    assert o.trusted_names.get("c3999") == ("entity", "pg.client")
    assert o.trusted_names.get("c0") == ("entity", "pg.client")


def test_small_batches_still_use_regex_scans():
    o = origins_of("import { Pool } from 'pg'; const pool = new Pool(); const c = await pool.connect();",
                   "javascript")
    assert o.trusted_names.get("c") == ("entity", "pg.client")
    assert 0 < o.regex_width <= 4 and o.source_scans <= 4


def test_origin_pass_skips_files_without_known_packages():
    src = "\n".join(f"const pool{i} = new Pool(); pool{i}.query('x');" for i in range(5000))
    o = origins_of(src, "javascript")
    assert o.work == 0 and o.trusted_names == {}


def test_deeply_nested_wrappers_do_not_recurse():
    depth = 5000
    src = "const { Pool } = require('pg');\nconst pool = " + "(" * depth + "new Pool()" + ")" * depth + ";"
    assert origins_of(src, "javascript").trusted_names.get("pool") == ("entity", "pg.client")


def test_tracker_work_unchanged_by_config_objects():
    # Config-object checks evaluate at most the text value: work stays
    # proportional to the program size.
    n = 2000
    prelude = "const { Pool } = require('pg'); const pool = new Pool();\n"
    body = "".join(f"pool.query({{ text: 'S $1', values: [req.query.v{i}] }});\n" for i in range(n))
    src = prelude + "function h(req) {\n" + body + "}"
    pf = parse_source(src, "javascript")
    shadowed = find_shadowed_builtins(pf)
    origins = resolve_origins(pf, _is_binding_or_assignment_target)
    total = 0
    found = []
    for scope in collect_scope_roots(pf.root):
        a = FunctionTaintAnalyzer(pf, "t.js", {}, shadowed_builtins=shadowed, origins=origins)
        found += a.analyze(scope)
        total += a.eval_node_visits
    assert not [f for f in found if f.vuln_class.name == "SQLI"]
    assert total <= 6 * n, total
