# SQL injection support

This page describes how the scanner handles SQL APIs and libraries: which
calls are sinks, which forms are treated as safe parameterisation, and the
known gaps. The supported behaviour is covered by the test suite
(`tests/test_sql_*.py`, `tests/test_prisma_tagged_sql.py`). Unsupported
cases and some of the gaps listed here are not covered by tests.

The library checks were written against the source of specific versions:
`@prisma/client` 7.10.1 (its `Sql` class is a bundled copy of
sql-template-tag 5.2.1) and sql-template-strings 2.2.2. Other versions may
behave differently.

## Summary

| Library / API | Status | Notes |
|---|---|---|
| Any `.query()` / `.execute()` | Sink, matched by name | Only the first argument is SQL text. Not schema-aware. |
| `pg`, `mysql`, `mysql2` query-config objects | Supported | `{ text, values }` / `{ sql, values }` only on a traced client. |
| Knex `whereRaw`, `orderByRaw`, … | Sink, matched by name | Any receiver. |
| Knex `knex.raw(sql, bindings)` | Supported | Traced Knex instance only. Bindings are bound parameters for SQL. |
| sql-template-strings `` SQL`…` `` | Supported | Traced import only. |
| Prisma `$queryRaw` / `$executeRaw`, `Prisma.sql` / `raw` / `join` / `empty` | Supported | Only the `Prisma` namespace of `@prisma/client` is trusted. |
| Prisma `$queryRawUnsafe` / `$executeRawUnsafe` | Sink, matched by name | |
| postgres.js `sql.unsafe()` | Sink | Traced client only. |
| postgres.js `` sql`…` `` tagged templates, `sql(x)` helper | **Not supported** | See [postgres.js](#postgresjs). |
| sql-template-tag, Slonik, Drizzle | **Not supported** | Their tags are not trusted. |

"Traced" means the client or tag is followed back to an `import` /
`require` of the real package **in the same file**. See
[Library origins](#library-origins).

## Generic sinks: `.query()` and `.execute()`

Sinks are matched by name. Any `.query()` / `.execute()`
call whose first argument (the SQL text) is tainted is reported, whatever
the receiver. The rule is not schema-aware. The usual parameterised form
(`db.query("... = ?", [id])`) has a static first argument and is not
reported. Later arguments (such as a parameter array) are not checked as
SQL text. This is not a claim that they are safe in general: their taint
is still tracked for other classes.

A tagged call on a sink (`` db.query`…${x}` ``) checks every substitution.

## Query-config objects (pg, mysql, mysql2)

`pool.query({ text: 'SELECT … $1', values: [id] })` for pg, and
`{ sql, values }` for mysql/mysql2, are checked only through their SQL
text, under two conditions:

- the client is traced, in the same file, to a `pg`/`mysql`/`mysql2`
  import (`new Pool()`, `createPool()`, `pool.connect()`, ...);
- the object literal is written in the call and uses only the documented
  keys.

Anything else is checked as a whole: an unrecognised receiver, a config
held in a variable, spreads, computed keys, getters or unknown keys.
Configs held in a variable need field-sensitive objects. That is a known
false positive, pinned as a strict xfail.

## Raw-SQL APIs that are always sinks

- Prisma `$queryRawUnsafe` / `$executeRawUnsafe`, matched by name.
- Prisma `$queryRaw` / `$executeRaw`. See [Prisma](#prisma).
- Knex `whereRaw`, `orWhereRaw`, `andWhereRaw`, `havingRaw`, `orHavingRaw`,
  `orderByRaw`, `groupByRaw`, `joinRaw`, `fromRaw`, matched by name on any
  receiver.
- `knex.raw` and postgres.js `sql.unsafe`, only on a client traced to that
  package. The names `raw` and `unsafe` are too generic to match alone.

## Knex

**Knex bindings are bound parameters, for SQL only.** In
`knex.raw(sql, bindings)` on a traced Knex instance, some bindings are
provably plain values: a literal, request data, `String(x)`, `x.trim()`,
or an array/object of such values. A plain binding cannot inject SQL, but
it keeps its taint for every other class:
`eval(knex.raw('x', [req.query.a]))` is reported, and so is
`res.send(await knex.raw('select ?', [id]))`. Earlier sanitization
(`Number(x)`) does not survive the fragment.

A binding that may itself be a SQL fragment may be spliced into the SQL by
Knex, so it is checked as SQL text. This covers another `knex.raw(...)`
and anything the analyser cannot classify, such as the result of an
unknown call. It is conservative: `knex.raw('?', [await parse(req.query.a)])`
is reported.

The fragment object stays SQL-safe only while it is passed around as is.
Its bindings count as SQL again when you read its properties (`r.sql`),
convert it to a string, await it, or pass it to an unknown function.

**Fragments are mutable** (`r.wrap(before, after)`, `r.sql = ...`). A
mutation through *any* name that may refer to the fragment taints every
such name: an alias, a container element, a `wrap()` chain. There is one
alias group per `knex.raw` call site. Groups that may mix are merged,
which can add findings but never drops one. Not seen: mutations inside a
nested function or a callee, and fragments stored through a `Map`/`Set`.

**Raw methods with known semantics** (checked against the Knex source)
keep the fragment:

- `wrap()` whose arguments are all literal SQL text (`.wrap('(', ')')`);
- settings that return the Raw and never become SQL: `timeout`, `options`,
  `connection`, `debug`, `transacting`, `queryContext(ctx)`, `on`. Their
  arguments add no taint at all, because a setting is not SQL text, a
  binding or result data;
- `then` / `catch` / `finally` / `asCallback`, which run the query without
  changing it. Their result is a Promise, not a fragment.

Any other method call with arguments is a mutation as described above, and
its arguments count as SQL text. This includes `set()` and a `wrap()` with
a non-literal argument, even a clean one.

Known follow-up limitations:

- Running a mutated fragment directly is not a sink: `await r`, `.then()`,
  or passing it to a builder method such as `.where(r)` / `.select(r)`.
  So `r.wrap(req.query.x, ''); await r` is not reported. Only a splice into
  `knex.raw` or a raw-SQL sink (`whereRaw(r)`) is.
- Kinds are not branch- or loop-aware. A plain value assigned in one branch
  (`if (c) r = 'x'`) hides the fragment from later mutations. A mutation
  later in a loop body is not seen by an earlier use.
- Mutations through built-ins or computed names are missed:
  `Object.assign(r, ...)`, `Reflect.set(r, ...)`, `r['wrap'](...)`, and
  stores into a container through another name for it
  (`const p = o; p.f = r`).
- Mutating an outer fragment that contains `r` is treated as mutating `r`
  (groups are merged, not directional). This is a conservative false
  positive.

## sql-template-strings

Checked against version 2.2.2. The `SQL` tag is trusted only when it is
traced, in the same file, to the package. Trusted forms:
`import SQL from 'sql-template-strings'`, `{ SQL }`, `default`,
`require(...)`, `require(...).SQL` / `.default`, or a plain alias of those.

Not trusted: relative or look-alike module paths, deep paths,
`import type`, a name bound more than once in the file, the `SQLStatement`
class, and `SQL(...)` called without a template.

- **Every `${…}` of a trusted tag is a bound parameter.** The library
  stores each value and never splices it into the SQL, so even an unknown
  value or a nested statement is bound. The value cannot inject SQL, but
  it keeps its taint for every other class:
  `` eval(SQL`x ${req.query.a}`) `` and `res.send(await db.query(q))` are
  still reported. Earlier sanitization (`Number(x)`) does not survive the
  statement.
- **Raw-SQL objects are the exception.** mysql and mysql2 `query()` format
  values on the client with sqlstring, which inserts an object's
  `toSqlString()` unescaped. Arrays and object values get the same
  treatment, element by element. A substitution is SQL text, not a bound
  value, when it may be:
  - a `.raw(...)` call on a receiver that is not a verified Knex instance
    (matched by name, conservatively),
  - a call to `raw` traced to `mysql`, `mysql2` or `sqlstring`,
  - an object literal with a `toSqlString` member, whose function body
    then counts as the object's value,
  - a name assigned one of these.

  These count only in value positions: parentheses, `await`, ternary
  branches, `||`/`&&`/`??`, array elements and object values. A raw object
  hidden behind a function call, a container in a variable, or a computed
  member (`x['raw'](…)`) is not seen, so it stays bound.
- **Knex Raw is a bound value.** Knex's `Raw` defines neither
  `toSqlString` nor `toPostgres`. sqlstring and mysql2's escaper turn it
  into an escaped `` `key` = value `` list, and pg JSON-encodes it. Either
  way the query is broken, but nothing is injected. So
  `` SQL`${knex.raw('?', [id])}` `` is not reported, inline or through a
  variable. This holds only when `knex` is traced to the real package and
  called in the plain `knex.raw(…)` form; any other receiver keeps the name
  rule above. The Raw's bindings are escaped one by one, so an inline
  `knex.raw('?', [mysql.raw(id)])` is still SQL text and is reported. The
  same goes for a binding with any other raw object, nested Knex calls
  included. A Knex Raw *stored in a variable* is not inspected for raw
  bindings at the tag. Such a binding is still reported at the
  `knex.raw(…)` call itself, because Knex treats a binding that comes from
  a call as possibly spliced.
- **`statement.append(x)`** changes the statement in place, through every
  alias, and returns it. Appending another trusted statement keeps its
  values bound. Appending anything else is raw SQL text and is reported:
  a string, an unknown value, `Number(x)`, a Knex fragment. `setName()` and
  `useBind()` are settings, so their arguments add no taint. Any other
  method called with arguments, or a store into the statement's
  properties, is a mutation of unknown effect.
- **`.text`, `.sql` and `.query`** of a trusted statement are its SQL text
  with placeholders, so `pool.query(q.text, q.values)` is not reported.
  This applies only to a statement known to be one at that point. These
  are still checked: destructuring (`const { text } = q`), computed reads
  (`q['text']`), string operations on the text, and the same names on other
  objects.
- A statement passed as a Knex binding (`knex.raw('?', [SQL`…`])`) is
  treated as possibly spliced and reported. How Knex handles a foreign
  fragment object is not modelled.
- The statement's trust applies at any SQL sink (`query`, `execute`, …),
  whichever library the client belongs to. As with Knex fragments,
  mutations inside a nested function or a callee are not seen.

## Prisma

Checked against `@prisma/client` 7.10.1, whose `Sql` class is a bundled
copy of sql-template-tag 5.2.1. A Prisma `Sql` object keeps two lists. Its
SQL text is the template's literal parts. Its values are sent as bound
parameters.

- `` prisma.$queryRaw`…${v}` `` and `` prisma.$executeRaw`…${v}` `` are
  checked on any receiver, such as a transaction client (`tx.$queryRaw`)
  or a client imported from your own module. Each `${…}` is handled like
  this:
  - a plain value is bound, so it cannot inject SQL. Plain values are
    literals, request data, `Number(x)`, and array or object literals;
  - a verified Prisma fragment is merged into the SQL, so its own SQL text
    counts. Verified fragments are `Prisma.sql`…``, `Prisma.raw(…)`,
    `Prisma.join(…)`, `Prisma.empty`, or a name holding one.
    `` ${Prisma.raw(id)} `` is reported, while the values of a nested
    `` Prisma.sql`a = ${id}` `` stay bound;
  - a verified fragment of *another* library (a sql-template-strings
    statement, a Knex `Raw`) is bound, because Prisma merges only its own
    `Sql` objects. Knex's own `knex.raw` sink still checks the Raw's SQL
    text;
  - anything else might be a Prisma fragment, so it counts as SQL text:
    the result of an unknown call, a parameter, a fragment built in a
    helper. This is conservative: `` $queryRaw`…${await f(id)}` `` is
    reported;
  - raw-SQL objects (see sql-template-strings above) count as SQL text,
    conservatively.
- `Prisma.sql`…`` behaves like the template forms above. The fragment
  keeps its safety while passed around as is, at any SQL sink, as for
  sql-template-strings: `db.query(Prisma.sql`…${id}`)` is not reported.
  Its `.sql`, `.text` and `.statement` getters keep that safety;
  `.values`, `.strings`, `inspect()`, string conversion and `await` do not.
- The text argument of `Prisma.raw(x)` is SQL text. So are the separator,
  prefix and suffix of `Prisma.join(values, sep, prefix, suffix)`. Earlier
  sanitization (`Number(x)`) does not survive, as with every fragment's SQL
  text. Each element of an array literal passed as `values` is handled
  like a `${…}` above. Any other `values` argument is classified as a
  whole: request data is bound, an unknown value counts as SQL text.
- `Prisma.empty` is one shared object, so changing it through any name
  (`e.strings.push(x)`) affects every read of `Prisma.empty` in the file.
  Changing any Prisma fragment (`q.strings.push(x)`, `q.values = …`, an
  unknown method with arguments) affects all of its aliases, as for Knex
  fragments.
- The call form `$queryRaw(x)` / `$executeRaw(x)` trusts only a verified
  Prisma fragment. Prisma accepts any object with a `sql` or `raw`
  property (duck typing). So these are checked as SQL text: a string,
  `req.body`, an unknown value, or another library's statement. A fragment
  that was changed in place is no longer known to be a Prisma fragment, so
  it is checked as SQL text too (conservative).
- Only the `Prisma` namespace of `'@prisma/client'` is trusted:
  `import { Prisma }`, `import * as pc` / `pc.Prisma`, `require(…)`, and
  aliases such as `const { sql, raw } = Prisma`. Not trusted:
  - the output of the newer `prisma-client` generator, which is imported
    from a relative path (`./generated/prisma/client`). Code that uses the
    new generator therefore gets conservative findings for nested
    fragments;
  - the default import used as the namespace
    (`import Prisma from '@prisma/client'; Prisma.sql`);
  - `@prisma/client/sql` (TypedSQL) and `@prisma/client/runtime/*`;
  - look-alike packages;
  - `new Prisma.Sql(…)`, and `Prisma.sql(…)` called without a template.

Known limitations:

- A list of fragments built at runtime and passed to `Prisma.join` is
  reported, because array elements have no tracked kind. This covers
  `const conds = [Prisma.sql`…`]` and
  `rows.map(r => Prisma.sql`(${r.a})`)`. Both are strict xfails. With
  `conds.push(Prisma.sql`…`)` nothing is reported, but only because
  `xs.push(v)` never taints `xs`. A pushed `Prisma.raw(id)` is missed for
  the same reason.
- A sink reached through a computed or aliased name is not seen:
  `prisma['$queryRaw']`, `const q = prisma.$queryRaw.bind(prisma)`.

## postgres.js

Only **`sql.unsafe(text)`** is modelled. It is a SQL sink when `sql` is
traced, in the same file, to `postgres(...)` from the `postgres` package.
The second argument (parameters) is not SQL text. `sql.raw(...)` and
`sql.unsafe` on other receivers are not sinks.

postgres.js tagged templates are **neither checked nor trusted** yet:

- A tagged query run directly is not analysed, so it is never reported
  (`` await sql`SELECT … ${id}` ``). For plain values that matches the
  library, which binds them. But the identifier helper `` sql`… ${sql(id)}` ``
  with tainted input is a **missed finding** (a false negative).
- A raw fragment nested in a tag is still reported, because it is a call
  to the `sql.unsafe` sink: `` sql`SELECT * FROM ${sql.unsafe(id)}` ``.
- A postgres.js fragment passed to another SQL sink (`db.query(frag)`) is
  treated as ordinary tainted data and reported. This is a possible false
  positive.

Support for postgres.js fragments and the `sql(x)` helper is planned. See
the roadmap in the [README](../README.md#roadmap).

## Library origins

Library origins are file-wide for now. A client or import name that is
bound more than once anywhere in the file is not recognised. That includes
a parameter, a `catch` variable or a reassignment of the same name. This
can only cause false positives. Clients imported from your own modules
(`import { pool } from './db'`) are not traced. Prisma's
`$queryRaw` / `$executeRaw` are the exception, because they are matched on
any receiver.
