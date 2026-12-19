"""P1 phase 2B-2b-2 -- Prisma tagged SQL.

Verified against @prisma/client 7.10.1 (runtime/client.js),
@prisma/client-runtime-utils 7.10.1 (bundled sql-template-tag 5.2.1) and
@prisma/client-generator-js 7.10.1:

  * `new Sql(strings, values)` merges every value that is `instanceof Sql`
    (its strings spliced, its values copied) and stores every other value as
    a bound parameter. `Prisma.sql` is that tag; `` $queryRaw`...` `` /
    `` $executeRaw`...` `` build the same `Sql` from their template.
  * `Prisma.raw(v)` is `new Sql([v], [])`: `v` is SQL text.
  * `Prisma.join(values, sep, prefix, suffix)`: sep / prefix / suffix are SQL
    text; each value is merged (a Sql) or bound (anything else).
  * `Prisma.empty` is one shared `raw("")` object.
  * `$queryRaw(q)` / `$executeRaw(q)` accept any `q` with `raw` or `sql`
    (duck typing) and use it as is.

Decisions: D14 (verified Prisma fragments merged, PLAIN values and verified
foreign fragments bound, UNKNOWN values SQL text), D15 (tagged sinks by
name on any receiver), D16 (call form trusts only verified Prisma
fragments), D17 (only '@prisma/client' origins), D18 (dynamic fragment
arrays deferred: strict xfails), D19 (Prisma.empty is one alias group).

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

PRISMA = "import { PrismaClient, Prisma } from '@prisma/client'; const prisma = new PrismaClient();"
xfail = lambda reason: pytest.mark.xfail(reason=reason, strict=True)


def findings(src: str, language: str = "typescript"):
    pf = parse_source(src, language, virtual_path="t.ts")
    assert not pf.root.has_error, "test source must parse cleanly"
    return analyze_file(pf, "t.ts")


def module(prelude: str, body: str) -> str:
    return (f"{prelude}\nexport async function h(req: any, res: any, db: any, tx: any, x: any, f: any, c: any) "
            f"{{ const id = req.query.id; {body} }}")


def classes(body: str, prelude: str = PRISMA) -> set[str]:
    return {f.vuln_class.name for f in findings(module(prelude, body))}


def sqli(body: str, prelude: str = PRISMA) -> bool:
    return "SQLI" in classes(body, prelude)


# --- Tagged $queryRaw / $executeRaw (D15) -------------------------------------------

@pytest.mark.parametrize("method", ["$queryRaw", "$executeRaw"])
@pytest.mark.parametrize("value", [
    "id",
    "req.body.name",
    "Number(id)",
    "String(id)",
    "id.trim()",
    "[id, 1]",                  # an array is one bound value
    "{ a: id }",
    "1",
    "c ? id : req.body.x",
])
def test_plain_substitutions_are_bound(method, value):
    assert not sqli(f"await prisma.{method}`SELECT * FROM t WHERE a = ${{{value}}}`;")


@pytest.mark.parametrize("method", ["$queryRaw", "$executeRaw"])
@pytest.mark.parametrize("value", [
    "Prisma.raw(id)",
    "Prisma.raw(`x ${id}`)",
    "Prisma.sql`a = ${Prisma.raw(id)}`",
    "Prisma.join([id], id)",
    "await f(id)",              # UNKNOWN: may be a Prisma fragment (D14)
    "f(id)",
    "x.raw(id)",                # raw-SQL object by name (U1)
    "{ toSqlString: () => id }",
])
def test_spliced_substitutions_are_reported(method, value):
    assert sqli(f"await prisma.{method}`SELECT * FROM t WHERE ${{{value}}}`;")


@pytest.mark.parametrize("receiver", [
    "prisma",
    "tx",                       # transaction client: `$transaction(async (tx) => ...)`
    "db",                       # unverified receiver (client imported from a local module)
    "this.prisma",
    "(prisma as any)",
])
def test_receivers(receiver):
    assert not sqli(f"await {receiver}.$queryRaw`SELECT ${{id}}`;")
    assert sqli(f"await {receiver}.$queryRaw`SELECT ${{Prisma.raw(id)}}`;")


def test_typed_tagged_call():
    assert not sqli("await prisma.$queryRaw<{ id: number }[]>`SELECT ${id}`;")
    assert sqli("await prisma.$queryRaw<{ id: number }[]>`SELECT ${Prisma.raw(id)}`;")


def test_transaction_callback():
    body = "await prisma.$transaction(async (t: any) => {{ await t.$executeRaw`UPDATE a SET b = ${{{}}}`; }});"
    assert not sqli(body.format("req.query.id"))
    assert sqli(body.format("Prisma.raw(req.query.id)"))


def test_tagged_sink_without_prisma_import():
    # D15: `$queryRaw` is Prisma-specific by name; kinds are tracked in any
    # file that mentions it, so the substitutions can be classified.
    assert not sqli("const v = req.body.v; await db.$queryRaw`SELECT ${v}`;", prelude="")
    assert not sqli("await db.$queryRaw`SELECT ${id}`;", prelude="")
    assert sqli("await db.$queryRaw`SELECT ${f(id)}`;", prelude="")
    # an unverified Prisma namespace (D17) is not a Prisma fragment
    assert sqli("await db.$queryRaw`SELECT ${Prisma.raw(id)}`;", prelude="")
    assert sqli("await db.$queryRaw`SELECT ${Prisma.sql`a = ${id}`}`;", prelude="")


def test_unsafe_methods_are_unchanged():
    assert sqli("await prisma.$queryRawUnsafe('SELECT ' + id);")
    assert not sqli("await prisma.$queryRawUnsafe('SELECT $1', id);")
    assert sqli("await prisma.$executeRawUnsafe(`DELETE FROM t WHERE a = ${id}`);")


def test_other_dollar_methods_are_not_sinks():
    assert not sqli("await prisma.$queryRawTyped(getUsers(id));")
    assert not sqli("await prisma.$transaction([prisma.$queryRaw`SELECT ${id}`]);")


# --- Prisma.sql nesting (D14) ---------------------------------------------------------

def test_nested_fragment_values_stay_bound():
    assert not sqli("await prisma.$queryRaw`SELECT * FROM t ${Prisma.sql`WHERE a = ${id}`}`;")
    assert not sqli("await prisma.$queryRaw`S ${Prisma.sql`a ${Prisma.sql`b ${id}`}`}`;")
    assert not sqli("const w = Prisma.sql`a = ${id}`; const v = w; await prisma.$queryRaw`S ${v}`;")
    assert not sqli("const w = c ? Prisma.sql`a = ${id}` : Prisma.empty; await prisma.$queryRaw`S ${w}`;")


def test_nested_raw_text_is_reported_at_any_depth():
    assert sqli("await prisma.$queryRaw`S ${Prisma.sql`a ${Prisma.raw(id)}`}`;")
    assert sqli("await prisma.$queryRaw`S ${Prisma.sql`a ${Prisma.sql`b ${Prisma.raw(id)}`}`}`;")
    assert sqli("const w = Prisma.sql`a ${Prisma.raw(id)}`; await prisma.$queryRaw`S ${w}`;")
    assert sqli("const r = Prisma.raw(id); const v = r; await prisma.$queryRaw`S ${v}`;")


def test_unknown_nested_value_is_sql_text():
    assert sqli("const w = f(id); await prisma.$queryRaw`S ${w}`;")
    assert sqli("await prisma.$queryRaw`S ${Prisma.sql`a ${await f(id)}`}`;")


@pytest.mark.parametrize("value", [
    "SQL`x ${id}`",                         # sql-template-strings statement
    "SQL`x`.append(id)",                    # even with raw text: Prisma binds it
    "knex.raw('?', [id])",                  # verified Knex Raw
])
def test_verified_foreign_fragments_are_bound(value):
    # D14 correction: Prisma merges only its own Sql instances.
    prelude = PRISMA + " import SQL from 'sql-template-strings'; import Knex from 'knex'; const knex = Knex({});"
    assert not sqli(f"await prisma.$queryRaw`S ${{{value}}}`;", prelude)
    # minimal pair: the same values, unverified, may be Prisma fragments
    unverified = value.replace("SQL`", "S2`").replace("knex.", "k2.")
    assert sqli(f"await prisma.$queryRaw`S ${{{unverified}}}`;", prelude)


def test_foreign_fragment_with_tainted_text_is_reported_by_its_own_sink():
    # Bound by Prisma, but Knex's own raw-SQL sink still reports its text.
    prelude = PRISMA + " import Knex from 'knex'; const knex = Knex({});"
    out = findings(module(prelude, "await prisma.$queryRaw`S ${knex.raw('x ' + id)}`;"))
    assert [f.sink for f in out if f.vuln_class.name == "SQLI"] == ["`knex.raw(...)`"]


def test_foreign_fragment_with_raw_object_binding_is_sql_text():
    prelude = PRISMA + " import Knex from 'knex'; import mysql from 'mysql'; const knex = Knex({});"
    assert sqli("await prisma.$queryRaw`S ${knex.raw('?', [mysql.raw(id)])}`;", prelude)


# --- Prisma.raw -------------------------------------------------------------------------

@pytest.mark.parametrize("arg", ["'t'", "`t`", "'a' + 'b'"])
def test_raw_with_literal_text_is_clean(arg):
    assert not sqli(f"await prisma.$queryRaw`SELECT * FROM ${{Prisma.raw({arg})}} WHERE a = ${{id}}`;")
    assert not sqli(f"db.query(Prisma.raw({arg}));")


@pytest.mark.parametrize("arg", ["id", "Number(id)", "String(id)", "`t_${id}`", "'t' + id", "id.trim()"])
def test_raw_with_tainted_text_is_reported(arg):
    # Fragment text restores phase 2A sanitization (D7).
    assert sqli(f"await prisma.$queryRaw`SELECT * FROM ${{Prisma.raw({arg})}}`;")
    assert sqli(f"db.query(Prisma.raw({arg}));")


def test_raw_through_aliases():
    assert sqli("const { raw } = Prisma; await prisma.$queryRaw`S ${raw(id)}`;")
    assert sqli("const r = Prisma.raw; await prisma.$queryRaw`S ${r(id)}`;")
    assert not sqli("const { raw } = Prisma; await prisma.$queryRaw`S ${raw('t')} ${id}`;")


# --- Prisma.join ------------------------------------------------------------------------

@pytest.mark.parametrize("call", [
    "Prisma.join([id, 2])",
    "Prisma.join(req.body.ids)",
    "Prisma.join([id], ' OR ', '(', ')')",
    "Prisma.join([Prisma.sql`a = ${id}`, Prisma.sql`b = ${req.body.b}`], ' AND ')",
    "Prisma.join([id, ...req.body.ids])",
    "Prisma.join([Prisma.raw('a'), Prisma.empty])",
])
def test_join_safe_forms(call):
    assert not sqli(f"await prisma.$queryRaw`SELECT * FROM t WHERE a IN (${{{call}}})`;")


def test_join_of_a_plain_variable_is_bound():
    assert not sqli("const ids = req.body.ids; await prisma.$queryRaw`S ${Prisma.join(ids)}`;")


@pytest.mark.parametrize("call", [
    "Prisma.join([id], id)",                          # separator
    "Prisma.join([id], ',', id)",                     # prefix
    "Prisma.join([id], ',', '(', id)",                # suffix
    "Prisma.join([Prisma.raw(id)])",                  # a raw element
    "Prisma.join([Prisma.sql`a ${Prisma.raw(id)}`])",
    "Prisma.join([f(id)])",                           # UNKNOWN element
    "Prisma.join(f(id))",                             # UNKNOWN values
    "Prisma.join([1], `${id}`)",
])
def test_join_unsafe_forms(call):
    assert sqli(f"await prisma.$queryRaw`SELECT * FROM t WHERE ${{{call}}}`;")


def test_join_with_spread_arguments_is_not_trusted():
    assert sqli("await prisma.$queryRaw`S ${Prisma.join(...req.body.args)}`;")


@xfail("D18: a fragment array held in a variable is UNKNOWN (no element kinds)")
def test_fp_join_of_a_fragment_array_variable():
    assert not sqli("const conds = [Prisma.sql`a = ${id}`, Prisma.sql`b = ${req.body.b}`]; "
                    "await prisma.$queryRaw`SELECT * FROM t WHERE ${Prisma.join(conds, ' AND ')}`;")


@xfail("D18: dynamic fragment arrays (map) are not tracked: the array is UNKNOWN")
def test_fp_join_of_mapped_fragments():
    assert not sqli("const rows = req.body.rows; "
                    "await prisma.$executeRaw`INSERT INTO t VALUES ${Prisma.join(rows.map((r: any) => Prisma.sql`(${r.a})`))}`;")


def test_dynamic_fragment_arrays_with_raw_text_stay_reported():
    # The minimal pairs of the D18 xfails (conservative today and after).
    assert sqli("const conds = [Prisma.raw(id)]; "
                "await prisma.$queryRaw`SELECT * FROM t WHERE ${Prisma.join(conds, ' AND ')}`;")
    assert sqli("const rows = req.body.rows; "
                "await prisma.$executeRaw`INSERT INTO t VALUES ${Prisma.join(rows.map((r: any) => Prisma.raw(r)))}`;")


def test_pushed_fragments_are_not_reported():
    # Not reported -- but only because `xs.push(v)` does not taint `xs` at
    # all (pre-existing, see the xfail below), not because element kinds
    # are tracked (D18).
    assert not sqli("const conds: any[] = []; conds.push(Prisma.sql`a = ${id}`); "
                    "await prisma.$queryRaw`SELECT * FROM t WHERE ${Prisma.join(conds, ' AND ')}`;")


@xfail("pre-existing: Array.prototype.push does not propagate taint into the container")
def test_fn_join_of_pushed_raw_fragment():
    assert sqli("const conds: any[] = []; conds.push(Prisma.raw(id)); "
                "await prisma.$queryRaw`SELECT * FROM t WHERE ${Prisma.join(conds, ' AND ')}`;")


# --- Prisma.empty (D19) ----------------------------------------------------------------

def test_empty_is_a_clean_fragment():
    assert not sqli("await prisma.$queryRaw`SELECT * FROM t ${Prisma.empty} WHERE a = ${id}`;")
    assert not sqli("const e = Prisma.empty; await prisma.$queryRaw`S ${e}`;")
    assert not sqli("const w = c ? Prisma.sql`WHERE a = ${id}` : Prisma.empty; await prisma.$queryRaw`S ${w}`;")


@pytest.mark.parametrize("mutation", [
    "const e = Prisma.empty; e.strings[0] = id;",
    "const e = Prisma.empty; e.strings.push(id);",
    "Prisma.empty.strings[0] = id;",
    "Prisma.empty.strings.push(id);",
    "const e = Prisma.empty; const e2 = e; e2.strings[0] = id;",
])
@pytest.mark.parametrize("use", ["Prisma.empty", "e3"])
def test_empty_mutation_is_shared_by_every_alias(mutation, use):
    body = f"const e3 = Prisma.empty; {mutation} await prisma.$queryRaw`S ${{{use}}}`;"
    assert sqli(body)
    # minimal pair: a clean mutation keeps everything clean
    assert not sqli(body.replace("= id;", "= 'x';").replace("push(id)", "push('x')"))


# --- Normal call form (D16) --------------------------------------------------------------

@pytest.mark.parametrize("method", ["$queryRaw", "$executeRaw"])
def test_call_form_trusts_verified_prisma_fragments(method):
    assert not sqli(f"await prisma.{method}(Prisma.sql`SELECT ${{id}}`);")
    assert not sqli(f"const q = Prisma.sql`SELECT ${{id}}`; await prisma.{method}(q);")
    assert not sqli(f"await prisma.{method}(Prisma.join([id]));")
    assert not sqli(f"await prisma.{method}(Prisma.sql`SELECT 1`, id);")   # extra args dropped


@pytest.mark.parametrize("method", ["$queryRaw", "$executeRaw"])
@pytest.mark.parametrize("arg", [
    "Prisma.sql`SELECT ${Prisma.raw(id)}`",
    "Prisma.raw(id)",
    "'SELECT ' + id",                    # a string is never a safe fragment
    "`SELECT ${id}`",
    "req.body",                          # duck typed: `{ sql, values }` executes
    "{ sql: id, values: [] }",
    "await f(id)",
    "Prisma.sql`SELECT ${id}`.text",     # the text getter is a string, not a fragment
])
def test_call_form_checks_everything_else(method, arg):
    assert sqli(f"await prisma.{method}({arg});")


def test_call_form_does_not_trust_foreign_fragments():
    prelude = PRISMA + " import SQL from 'sql-template-strings';"
    assert sqli("await prisma.$queryRaw(SQL`SELECT ${id}`);", prelude)
    assert not sqli("await prisma.$queryRaw(SQL`SELECT 1`);", prelude)


def test_call_form_with_mutated_fragment():
    assert sqli("const q = Prisma.sql`SELECT 1`; q.strings.push(id); await prisma.$queryRaw(q);")
    assert not sqli("const q = Prisma.sql`SELECT 1`; q.strings.push('x'); await prisma.$queryRaw(q);")
    assert not sqli("const q = Prisma.sql`SELECT ${id}`; await prisma.$queryRaw(q);")
    # A mutated fragment is no longer known to be a Prisma fragment (its kind
    # is void), so even a clean mutation makes its bound values count as SQL
    # (conservative, as for every other fragment kind).
    assert sqli("const q = Prisma.sql`SELECT ${id}`; q.strings.push('x'); await prisma.$queryRaw(q);")


def test_harmless_call_form_arguments_are_not_reported():
    assert not sqli("await prisma.$queryRaw('SELECT 1');")
    assert not sqli("await prisma.$queryRaw(f());")


# --- Fragment consumers, getters and conversions ---------------------------------------

def test_fragment_with_other_sql_consumers():
    assert not sqli("db.query(Prisma.sql`SELECT ${id}`);")
    assert not sqli("const q = Prisma.sql`SELECT ${id}`; db.query(q);")
    assert sqli("db.query(Prisma.sql`SELECT ${Prisma.raw(id)}`);")


@pytest.mark.parametrize("getter", ["text", "sql", "statement"])
def test_text_getters_keep_trust(getter):
    assert not sqli(f"const q = Prisma.sql`SELECT ${{id}}`; db.query(q.{getter}, q.values);")
    assert not sqli(f"await prisma.$queryRawUnsafe(Prisma.sql`SELECT ${{id}}`.{getter}, ...[]);")
    assert sqli(f"const q = Prisma.sql`SELECT ${{Prisma.raw(id)}}`; db.query(q.{getter});")


@pytest.mark.parametrize("body", [
    "db.query(`${Prisma.sql`SELECT ${id}`}`);",
    "db.query(String(Prisma.sql`SELECT ${id}`));",
    "db.query(Prisma.sql`SELECT ${id}` + '');",
    "db.query(f(Prisma.sql`SELECT ${id}`));",
    "db.query(await Prisma.sql`SELECT ${id}`);",
    "db.query(Prisma.sql`SELECT ${id}`.values);",
    "db.query(Prisma.sql`SELECT ${id}`.inspect());",
])
def test_fragment_loses_trust_when_converted(body):
    assert sqli(body)


def test_getters_only_on_verified_fragments():
    assert sqli("const q = f(id); db.query(q.text);")
    assert sqli("db.query(Prisma.sql`SELECT ${id}`.strings);")


@pytest.mark.parametrize("mutation", [
    "q.strings.push(id);",
    "q.strings[0] = id;",
    "q.values = [Prisma.raw(id)];",
    "q.other(id);",
    "const a = q; a.strings.push(id);",
])
def test_fragment_mutations(mutation):
    assert sqli(f"const q = Prisma.sql`SELECT ${{id}}`; {mutation} await prisma.$queryRaw`S ${{q}}`;")


def test_inspect_without_arguments_does_not_mutate():
    assert not sqli("const q = Prisma.sql`SELECT ${id}`; q.inspect(); await prisma.$queryRaw`S ${q}`;")


def test_nested_fragment_is_copied_not_aliased():
    # The outer statement copies the inner one's strings: a later change of
    # the inner fragment does not reach the outer.
    assert not sqli("const a = Prisma.sql`a ${id}`; const b = Prisma.sql`b ${a}`; a.strings.push(id); db.query(b);")
    assert sqli("const a = Prisma.sql`a ${id}`; const b = Prisma.sql`b ${a}`; a.strings.push(id); db.query(a);")


def test_join_copies_its_fragments():
    # Prisma.join builds a new Sql: its elements' strings are copied too.
    assert not sqli("const a = Prisma.sql`a ${id}`; const j = Prisma.join([a, a]); a.strings.push(id); db.query(j);")
    assert sqli("const a = Prisma.sql`a ${id}`; const j = Prisma.join([a, a]); j.strings.push(id); db.query(j);")
    assert sqli("const a = Prisma.sql`a ${id}`; const j = Prisma.join([a, a]); a.strings.push(id); db.query(a);")


# --- Imports and aliases (D17) ----------------------------------------------------------

@pytest.mark.parametrize("prelude, tag", [
    ("import { Prisma } from '@prisma/client';", "Prisma.sql"),
    ("import { Prisma as P } from '@prisma/client';", "P.sql"),
    ("import * as pc from '@prisma/client';", "pc.Prisma.sql"),
    ("import pc from '@prisma/client';", "pc.Prisma.sql"),
    ("const { Prisma } = require('@prisma/client');", "Prisma.sql"),
    ("const pc = require('@prisma/client');", "pc.Prisma.sql"),
    ("", "require('@prisma/client').Prisma.sql"),
    ("import { Prisma } from '@prisma/client'; const { sql } = Prisma;", "sql"),
    ("import { Prisma } from '@prisma/client'; const s = Prisma.sql;", "s"),
    ("import { Prisma } from '@prisma/client';", "(Prisma as any).sql"),
])
def test_verified_tags(prelude, tag):
    assert not sqli(f"db.query({tag}`SELECT ${{id}}`);", prelude)
    # minimal pair: a raw fragment merged into the same tag
    raw = tag.replace("sql", "raw") if tag not in ("sql", "s") else "Prisma.raw"
    if tag in ("sql", "s"):
        return
    assert sqli(f"db.query({tag}`SELECT ${{{raw}(id)}}`);", prelude)


@pytest.mark.parametrize("prelude, tag", [
    ("", "Prisma.sql"),                                                          # no import
    ("import { Prisma } from './generated/prisma/client';", "Prisma.sql"),       # generated client (D17)
    ("import { Prisma } from '../prisma/client';", "Prisma.sql"),
    ("import { Prisma } from '@prisma/client-x';", "Prisma.sql"),               # look-alike
    ("import { Prisma } from '@prisma/client/sql';", "Prisma.sql"),             # TypedSQL
    ("import { sql } from '@prisma/client/sql';", "sql"),
    ("import { sqltag } from '@prisma/client/runtime/client';", "sqltag"),      # deep path
    ("import { sql } from '@prisma/client-runtime-utils';", "sql"),             # other package
    ("import Prisma from '@prisma/client';", "Prisma.sql"),                     # default import
    ("import { sql } from '@prisma/client';", "sql"),                           # not a top-level export
    ("import type { Prisma } from '@prisma/client';", "Prisma.sql"),            # type-only
    ("import { type Prisma } from '@prisma/client';", "Prisma.sql"),
    ("import { Prisma } from '@prisma/client'; function g(Prisma: any) {}", "Prisma.sql"),  # shadowed
    ("import { Prisma as P0 } from '@prisma/client'; let Prisma = P0; Prisma = f;", "Prisma.sql"),
    ("import { Prisma } from '@prisma/client';", "Prisma.Sql"),
    ("import { Prisma } from '@prisma/client';", "f(Prisma).sql"),
    ("import { sql as Prisma } from 'sql-template-tag';", "Prisma"),             # D6 deferred
])
def test_unverified_tags_are_not_trusted(prelude, tag):
    assert sqli(f"db.query({tag}`SELECT ${{id}}`);", prelude)


@pytest.mark.parametrize("prelude, call", [
    ("import { Prisma } from './generated/prisma/client';", "Prisma.join([id])"),
    ("import { Prisma } from './generated/prisma/client';", "Prisma.empty"),
    ("import { raw } from '@prisma/client/runtime/client';", "raw('t')"),
])
def test_unverified_builders_are_unknown_values(prelude, call):
    # Not Prisma fragments: in $queryRaw they may be merged -- so their
    # tainted arguments count as SQL text.
    assert sqli(f"await prisma.$queryRaw`S ${{{call}}} ${{f(id)}}`;", prelude)


@pytest.mark.parametrize("body", [
    "db.query(Prisma.sql('SELECT ' + id));",          # called without a template
    "db.query(Prisma.sql(['SELECT '], id));",         # forged strings array
    "db.query(new Prisma.Sql(['SELECT ' + id], []));",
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
    "Prisma.sql`x ${id}`",
    "Prisma.sql`x ${Prisma.sql`y ${id}`}`",
    "Prisma.join([id])",
    "Prisma.sql`x ${id}`.text",
    "await prisma.$queryRaw`SELECT ${id}`",
    "await prisma.$queryRaw(Prisma.sql`SELECT ${id}`)",
])
def test_other_classes_stay_live(sink, cls, value):
    body = "const el: any = x; " + sink.format(value) + ";"
    assert cls in classes(body)


def test_fragment_of_constants_is_clean_everywhere():
    assert classes("const el: any = x; eval(Prisma.sql`SELECT ${1}`); res.send(Prisma.join([1, 2]));"
                   "el.innerHTML = Prisma.empty;") == set()


# --- sql-template-strings is unchanged in Prisma files ------------------------------------

def test_sql_template_strings_behaviour_is_unchanged():
    prelude = PRISMA + " import SQL from 'sql-template-strings';"
    assert not sqli("db.query(SQL`SELECT ${id}`);", prelude)
    assert not sqli("db.query(SQL`SELECT ${f(id)}`);", prelude)            # D12: UNKNOWN still bound
    assert sqli("db.query(SQL`SELECT ${x.raw(id)}`);", prelude)            # U1
    assert sqli("db.query(SQL`SELECT 1`.append(id));", prelude)
    # A Prisma fragment in a sql-template-strings statement is a bound value
    # (no toSqlString); a raw object inside its arguments stays raw.
    assert not sqli("db.query(SQL`SELECT ${Prisma.raw(id)}`);", prelude)
    assert sqli("import mysql from 'mysql'; db.query(SQL`SELECT ${Prisma.raw(mysql.raw(id))}`);", prelude)


# --- Performance: operation counts only ------------------------------------------------

def _work(src: str):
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


PRELUDE_JS = "const { Prisma } = require('@prisma/client');"


def _sqli(out) -> bool:
    return any(f.vuln_class.name == "SQLI" for f in out)


@pytest.mark.parametrize("make, sqli_expected, d", [
    # nested fragments: inner values stay bound
    (lambda d: "Prisma.sql`a ${" * d + "req.query.id" + "}`" * d, False, 1000),
    (lambda d: "Prisma.sql`a ${" * d + "Prisma.raw(req.query.id)" + "}`" * d, True, 1000),
    # nested joins
    (lambda d: "Prisma.join([" * d + "req.query.id" + "])" * d, False, 1000),
    (lambda d: "Prisma.join([" * d + "Prisma.raw(req.query.id)" + "])" * d, True, 1000),
    # many substitutions / join elements
    (lambda d: "Prisma.sql`a" + " ${req.query.id}" * d + "`", False, 1500),
    (lambda d: "Prisma.join([" + "req.query.id, " * d + "Prisma.raw(req.query.id)])", True, 1500),
    # deep value positions of a substitution
    (lambda d: "Prisma.sql`a ${" + "c ? x.y(1) : " * d + "req.query.id}`", True, 1500),
    (lambda d: "Prisma.sql`a ${" + "c ? 1 : " * d + "req.query.id}`", False, 1500),
])
def test_prisma_expressions_are_linear(make, sqli_expected, d):
    def src(n):
        return PRELUDE_JS + (f"\nasync function h(req, prisma, c, x) {{ const q0 = Prisma.sql`x`; "
                             f"await prisma.$queryRaw`S ${{{make(n)}}}`; }}")
    e1, k1, _ = _work(src(d))
    e2, k2, out = _work(src(2 * d))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert _sqli(out) == sqli_expected


def test_many_fragments_aliases_and_mutations_are_linear():
    def src(n):
        body = "".join(f"const q{i} = Prisma.sql`a = ${{req.query.v{i}}}`; const a{i} = q{i}; "
                       f"a{i}.strings.push(req.query.p{i}); await prisma.$queryRaw`S ${{q{i}}}`;\n"
                       for i in range(n))
        return PRELUDE_JS + "\nasync function h(req, prisma) {\n" + body + "}"
    e1, k1, _ = _work(src(500))
    e2, k2, f2 = _work(src(1000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert len([f for f in f2 if f.vuln_class.name == "SQLI"]) == 1000


def test_tagged_sinks_without_import_are_linear():
    def src(n):
        body = "".join(f"await db.$queryRaw`S ${{req.query.v{i}}} ${{f(req.query.w{i})}}`;\n" for i in range(n))
        return "async function h(req, db, f) {\n" + body + "}"
    e1, k1, _ = _work(src(500))
    e2, k2, f2 = _work(src(1000))
    assert e2 <= 2.5 * e1 + 10 and k2 <= 2.5 * k1 + 10, (e1, e2, k1, k2)
    assert len([f for f in f2 if f.vuln_class.name == "SQLI"]) == 1000


def test_files_without_prisma_do_no_kind_work():
    n = 1000
    body = "".join(f"db.query(sql`a ${{req.query.v{n}}}`.text);\n" for _ in range(n))
    _, kinds, out = _work("function h(req, db) {\n" + body + "}")
    assert kinds == 0
    assert len([f for f in out if f.vuln_class.name == "SQLI"]) == n
