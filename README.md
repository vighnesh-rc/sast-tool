# sast-tool

A lightweight **Static Application Security Testing (SAST)** scanner for
JavaScript / TypeScript, built from scratch in Python. It parses source
files into a real AST (via [tree-sitter](https://tree-sitter.github.io/tree-sitter/))
and runs an intraprocedural **taint-tracking** engine on top of it to find
data flows from attacker-controlled input (`req.query`, `req.body`, URL
params, etc.) into dangerous sinks (`eval`, `exec`, SQL query strings,
`innerHTML`, filesystem calls, outbound HTTP requests...).

It also runs a small set of pattern-based rules for things that aren't
about data flow at all (hardcoded secrets, `Math.random()` used for
security-sensitive values).

## Why this exists

Built as a portfolio project to go alongside a cybersecurity master's
(applied AppSec / vulnerability research angle), and to reinforce the
fundamentals of how real SAST tools like Semgrep, CodeQL, or Snyk Code
actually work under the hood.

## Vulnerability classes detected

| Class | Example sink | Detection method |
|---|---|---|
| SQL Injection | `db.query(sql)` | taint tracking |
| OS Command Injection | `child_process.exec(cmd)` | taint tracking |
| Cross-Site Scripting (XSS) | `el.innerHTML = x`, `document.write(x)` | taint tracking |
| Path Traversal | `fs.readFile(path)` | taint tracking |
| Server-Side Request Forgery | `axios.get(url)`, `fetch(url)` | taint tracking |
| Code Injection | `eval(x)`, `new Function(x)` | taint tracking |
| Hardcoded Secrets | API keys, AWS keys, private key blocks | regex pattern |
| Insecure Randomness | `Math.random()` | regex pattern |
| Prototype Pollution | `__proto__` manipulation | regex pattern (heuristic) |

## Installation

```bash
git clone https://github.com/vighnesh-rc/sast-tool.git sast-tool
cd sast-tool
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

> **Note:** this was scaffolded in a sandboxed environment with no
> internet access, so the `tree-sitter` / `tree-sitter-languages`
> dependency could not be installed or exercised end-to-end there. The
> code was written carefully against the documented tree-sitter Python
> API and is covered by the test suite below — run `pytest` after
> installing to confirm everything works on your machine, and open an
> issue/tell me what broke if anything doesn't line up (grammar node
> names occasionally shift between tree-sitter-javascript versions).

## Usage

```bash
# Scan a single file
python -m sast.cli examples/vulnerable_app.js

# Scan a whole project directory
python -m sast.cli ./my-project

# JSON output (for CI / tooling integration)
python -m sast.cli ./my-project -f json -o report.json

# HTML report
python -m sast.cli ./my-project -f html -o report.html

# Fail the build if anything HIGH or above is found
python -m sast.cli ./my-project --fail-on HIGH

# Raise the per-file size limit for directory scans (KiB; 0 = no limit)
python -m sast.cli ./my-project --max-file-size 8192
```

Exit codes: `0` = no findings at/above `--fail-on`, `1` = findings at/above
`--fail-on`, `2` = usage error, unwritable output path, or internal scanner
failure.

During directory scans, files larger than `--max-file-size` (default 2048
KiB) and `*.min.js` files are skipped. So is any single file that fails to
parse or analyze, while the rest of the scan continues. Skipped files and the
reason are listed under `files_skipped` in the JSON report. A file passed
directly as the target is always scanned.

If you installed with `pip install -e .`, a `sast` command is also
available directly:

```bash
sast ./my-project --fail-on HIGH
```

Try it against the intentionally-vulnerable sample app first:

```bash
python -m sast.cli examples/vulnerable_app.js
```

You should see findings for SQL injection, command injection, XSS, path
traversal, SSRF, `eval` code injection, a hardcoded API key, and insecure
randomness — plus two "safe" routes at the bottom of the file that should
**not** be flagged (they demonstrate a parameterized query fed by a
`Number()`-coerced value, and static, non-tainted strings).

## Running tests

```bash
pip install -r requirements-dev.txt
pytest -v
```

## Architecture

```
sast/
  parser.py          # tree-sitter wrapper: file -> AST
  models.py           # Finding / Severity / VulnClass / ScanResult
  scanner.py          # walks a dir, dispatches to the rule engines
  report.py           # console / JSON / HTML output
  cli.py               # argparse entry point
  taint/
    tracker.py         # the taint-tracking engine (see below)
  rules/
    sinks_sources.py   # registry of taint sources & dangerous sinks
    pattern_rules.py   # regex-based rules (secrets, weak randomness)
```

### How the taint tracker works

1. `scanner.py` finds every `.js`/`.jsx`/`.ts`/`.tsx` file and parses each
   one into a tree-sitter AST (`parser.py`).
2. `tracker.py` finds every **scope root** in the file — the module/top
   level plus every function, arrow function, and method — and analyzes
   each one **independently**.
3. Inside a scope, it walks the AST in document order, keeping a set of
   variable names currently considered "tainted":
   - A variable becomes tainted when it's assigned an expression that
     touches a known **source** (`req.query`, `req.body`, `location.hash`,
     `process.env`, ...) or another already-tainted variable.
   - Taint is tracked **per vulnerability class**. It propagates through
     string concatenation (`+`), template literals (`` `${x}` ``), and
     function-call arguments. Built-in coercions are class-specific
     sanitizers: `Number()`, `parseInt()`, `parseFloat()`, `BigInt()`
     neutralize SQL injection, command injection, XSS, code injection and
     path traversal — but **not SSRF**, because a number can still be a
     host (`'http://' + Number('2130706433')` is `127.0.0.1`) or a port.
     `Boolean()` neutralizes all classes.
   - Re-assigning a tainted variable to something untainted clears it.
4. Every call to a known **sink** (`eval`, `exec`, `*.query`, `innerHTML =`,
   `fs.readFile`, `axios.get`, ...) has its relevant arguments checked
   against the tainted-variable set. A match produces a `Finding` with the
   source, the sink, the line, and a code snippet.

### What "basic" taint tracking means here (known limitations)

This is intentionally a **teaching-grade, intraprocedural** analysis, not
a production-grade one. Concretely:

- **No interprocedural analysis.** If a tainted value is passed into a
  helper function and returned, the tracker won't follow it across the
  function boundary. Each function is analyzed in isolation.
- **No real control-flow graph.** Branches, loops, and early returns are
  walked in source order rather than modeled precisely, so it's possible
  to get occasional false positives/negatives around complex conditional
  logic.
- **Sanitizer-awareness is minimal and conservative.** Only the built-in
  coercions above are sanitizers so far; library sanitizers such as
  `escapeHtml()`/DOMPurify are *not* recognized yet (a properly-sanitized
  value may still be flagged — a false positive you'd triage away).
  - Coercions are trusted only as the real built-ins, by exact name
    (`Number(x)`, `window.parseInt(x)`) — never `myLib.Number(x)`.
  - Sanitization survives data movement (assignment, destructuring,
    loops, stores, `+`) and a short, explicit list of methods whose result
    is built only from the receiver's characters (`toFixed`, `trim`,
    `slice`, `padStart`, `join`, `toString()` / `toString(2..10)`, ...).
    `toString(16)`/`toString(36)` are excluded: letters let an attacker
    spell words (`whoami`). **Any other call — including your own helper
    functions — loses the sanitization** (`fmt(Number(x))` is reported).
    Arguments of the listed methods are always treated as fresh input, so
    `s.slice(Number(req.query.i))` is reported (a conservative false
    positive).
  - **Built-in shadowing is detected file-wide (temporary).** If a file
    declares, imports, takes as a parameter or reassigns `Number`,
    `parseInt`, `String`, `window`, ... *anywhere* — even inside an
    unrelated function — that built-in is not trusted *anywhere* in the
    file. This can cause false positives in files that legitimately use
    such names, never missed findings. Scope-aware resolution is planned.
    Reflective rewrites (`window['parseInt'] = f`,
    `Object.defineProperty(...)`) are not detected.
- **The SQL injection rule is a heuristic** (any `.query()`/`.execute()`
  call with a tainted first argument), not schema-aware — it doesn't know
  the difference between a parameterized call and one where the
  placeholder itself happens to be a plain string, though in practice the
  parameterized form (`db.query("... = ?", [id])`) has a static first
  argument and won't trigger.
  - **Query-config objects** (`pool.query({ text: 'SELECT … $1', values:
    [id] })` for pg, `{ sql, values }` for mysql/mysql2) are checked only
    through their SQL text — but only when the client is traced, in the same
    file, to a `pg`/`mysql`/`mysql2` import (`new Pool()`, `createPool()`,
    `pool.connect()`, ...) and the object literal is written in the call
    with only the documented keys. Anything else (an unrecognised receiver,
    a config held in a variable, spreads, computed keys, getters, unknown
    keys) is checked as a whole, as before.
  - **Raw-SQL APIs are sinks:** Prisma `$queryRawUnsafe` / `$executeRawUnsafe`
    and `$queryRaw` / `$executeRaw` (see Prisma below), Knex `whereRaw` / `orderByRaw` / ... (by name), and `knex.raw` /
    postgres.js `sql.unsafe` (only on a client traced to that package).
  - **Knex bindings are bound parameters, for SQL only.** In
    `knex.raw(sql, bindings)` on a traced Knex instance, a binding that is
    provably a plain value (a literal, request data, `String(x)`, `x.trim()`,
    an array/object of such values, ...) cannot inject SQL, but it keeps its
    taint for every other class: `eval(knex.raw('x', [req.query.a]))` is
    reported, and so is `res.send(await knex.raw('select ?', [id]))`. Earlier
    sanitization (`Number(x)`) does not survive the fragment. A binding that
    may itself be a SQL fragment — another `knex.raw(...)`, or anything the
    analyser cannot classify, such as the result of an unknown call — may be
    spliced into the SQL by Knex, so it is checked as SQL text (conservative:
    `knex.raw('?', [await parse(req.query.a)])` is reported). The fragment
    object stays SQL-safe only while passed around as is; reading its
    properties (`r.sql`), converting it to a string, awaiting it or passing
    it to an unknown function makes its bindings count as SQL again. A
    fragment is mutable (`r.wrap(before, after)`, `r.sql = ...`): a mutation
    through *any* name that may refer to it — an alias, a container element,
    a `wrap()` chain — taints every such name (one alias group per
    `knex.raw` call site; groups that may mix are merged, which can add
    findings but never drops one). Not seen: mutations inside a nested
    function or a callee, and fragments stored through a `Map`/`Set`.
    Raw methods with known semantics (checked against the Knex source) keep
    the fragment: `wrap()` whose arguments are all literal SQL text
    (`.wrap('(', ')')`); settings that return the Raw and never become SQL
    (`timeout`, `options`, `connection`, `debug`, `transacting`,
    `queryContext(ctx)`, `on`), whose arguments add no taint at all — a
    setting is not SQL text, a binding or result data; and `then`/`catch`/`finally`/`asCallback`, which run
    the query without changing it (their result is a Promise, not a
    fragment). Any other method call with arguments — `set()`, or a `wrap()`
    with a non-literal argument, even a clean one — is a mutation as above:
    its arguments count as SQL text. Known follow-up limitations:
    - running a mutated fragment directly (`await r`, `.then()`, or passing
      it to a builder method such as `.where(r)`/`.select(r)`) is not a
      sink, so `r.wrap(req.query.x, ''); await r` is not reported; only a
      splice into `knex.raw` or a raw-SQL sink (`whereRaw(r)`) is;
    - kinds are not branch- or loop-aware: a plain value assigned in one
      branch (`if (c) r = 'x'`) hides the fragment from later mutations,
      and a mutation later in a loop body is not seen by an earlier use;
    - mutations through built-ins or computed names are missed:
      `Object.assign(r, ...)`, `Reflect.set(r, ...)`, `r['wrap'](...)`,
      and stores into a container through another name for it
      (`const p = o; p.f = r`).
  - A tagged call on a sink (`` db.query`…${x}` ``) checks every
    substitution. Tagged SQL templates other than sql-template-strings and
    Prisma (`` sql`…` `` from postgres.js, sql-template-tag, Slonik,
    Drizzle) are not trusted yet.
  - **sql-template-strings** (checked against version 2.2.2). The `SQL` tag
    is trusted only when it is traced, in the same file, to the package:
    `import SQL from 'sql-template-strings'`, `{ SQL }`, `default`,
    `require(...)`, `require(...).SQL` / `.default`, or a plain alias of
    those. Not trusted: relative or look-alike module paths, deep paths,
    `import type`, a name bound more than once in the file, the
    `SQLStatement` class, and `SQL(...)` called without a template.
    - Every `${…}` of a trusted tag is a bound parameter. The library
      stores it and never splices it into the SQL, so even an unknown value
      or a nested statement is bound. The value cannot inject SQL, but it
      keeps its taint for every other class:
      `` eval(SQL`x ${req.query.a}`) `` and `res.send(await db.query(q))` are
      still reported. Earlier sanitization (`Number(x)`) does not survive
      the statement.
    - **Raw-SQL objects are the exception.** mysql and mysql2 `query()`
      format values on the client with sqlstring, which inserts an object's
      `toSqlString()` unescaped. Arrays and object values get the same
      treatment, element by element. A substitution is SQL text, not a
      bound value, when it may be:
      - a `.raw(...)` call on a receiver that is not a verified Knex
        instance (matched by name, conservatively),
      - a call to `raw` traced to `mysql`, `mysql2` or `sqlstring`,
      - an object literal with a `toSqlString` member, whose function body
        then counts as the object's value,
      - a name assigned one of these.
      They count in value positions only: parentheses, `await`, ternary
      branches, `||`/`&&`/`??`, array elements and object values. A raw
      object hidden behind a function call, a container in a variable, or a
      computed member (`x['raw'](…)`) is not seen, so it stays bound.
    - **Knex Raw is a bound value.** Knex's `Raw` defines neither
      `toSqlString` nor `toPostgres`. sqlstring and mysql2's escaper turn it
      into an escaped `` `key` = value `` list, and pg JSON-encodes it. Either
      way the query is broken, but nothing is injected. So
      `` SQL`${knex.raw('?', [id])}` `` is not reported, inline or through a
      variable. This holds only when `knex` is traced to the real package
      and called in the plain `knex.raw(…)` form; any other receiver keeps
      the name rule above. The Raw's bindings are escaped one by one, so an
      inline `knex.raw('?', [mysql.raw(id)])` (or a binding with any other
      raw object, nested Knex calls included) is still SQL text and
      reported. A Knex Raw *stored in a variable* is not inspected for raw
      bindings at the tag. Such a binding is still reported at the
      `knex.raw(…)` call itself, because Knex treats a binding that comes
      from a call as possibly spliced.
    - `statement.append(x)` changes the statement in place, through every
      alias, and returns it. Appending another trusted statement keeps its
      values bound. Appending anything else (a string, an unknown value,
      `Number(x)`, a Knex fragment) is raw SQL text and is reported.
      `setName()` and `useBind()` are settings: their arguments add no
      taint. Any other method called with arguments, or a store into the
      statement's properties, is a mutation of unknown effect.
    - `.text`, `.sql` and `.query` of a trusted statement are its SQL text
      with placeholders, so `pool.query(q.text, q.values)` is not reported.
      This applies only to a statement known to be one at that point.
      Destructuring (`const { text } = q`), computed reads (`q['text']`),
      string operations on the text, and the same names on other objects are
      still checked.
    - A statement passed as a Knex binding (`knex.raw('?', [SQL`…`])`) is
      treated as possibly spliced and reported. How Knex handles a foreign
      fragment object is not modelled.
    - The statement's trust applies at any SQL sink (`query`, `execute`,
      …), whichever library the client belongs to. In the same way as for
      Knex fragments, mutations inside a nested function or a callee are
      not seen.
  - **Prisma** (checked against `@prisma/client` 7.10.1, whose `Sql` class
    is a bundled copy of sql-template-tag 5.2.1). A Prisma `Sql` object
    keeps two lists. Its SQL text is the template's literal parts. Its
    values are sent as bound parameters.
    - `` prisma.$queryRaw`…${v}` `` and `` prisma.$executeRaw`…${v}` `` are
      checked on any receiver: a transaction client (`tx.$queryRaw`), or a
      client imported from your own module. Each `${…}` is handled like
      this:
      - a plain value (a literal, request data, `Number(x)`, an array or
        object literal) is bound, so it cannot inject SQL;
      - a verified Prisma fragment (`Prisma.sql`…``, `Prisma.raw(…)`,
        `Prisma.join(…)`, `Prisma.empty`, or a name holding one) is merged
        into the SQL, so its own SQL text counts. `` ${Prisma.raw(id)} ``
        is reported, while the values of a nested `` Prisma.sql`a = ${id}` ``
        stay bound;
      - a verified fragment of *another* library (a sql-template-strings
        statement, a Knex `Raw`) is bound, because Prisma merges only its
        own `Sql` objects. Knex's own `knex.raw` sink still checks the
        Raw's SQL text;
      - anything else (the result of an unknown call, a parameter, a
        fragment built in a helper) might be a Prisma fragment, so it
        counts as SQL text. This is conservative:
        `` $queryRaw`…${await f(id)}` `` is reported;
      - raw-SQL objects (see sql-template-strings above) count as SQL text,
        conservatively.
    - `Prisma.sql`…`` behaves like the template forms above. The fragment
      keeps its safety while passed around as is, at any SQL sink, as for
      sql-template-strings: `db.query(Prisma.sql`…${id}`)` is not reported.
      Its `.sql`, `.text` and `.statement` getters keep that safety;
      `.values`, `.strings`, `inspect()`, string conversion and `await` do
      not.
    - The text argument of `Prisma.raw(x)` is SQL text. So are the
      separator, prefix and suffix of `Prisma.join(values, sep, prefix,
      suffix)`. Earlier sanitization (`Number(x)`) does not survive, as
      with every fragment's SQL text. Each element of an array literal
      passed as `values` is handled like a `${…}` above. Any other `values`
      argument is classified as a whole: request data is bound, an unknown
      value counts as SQL text.
    - `Prisma.empty` is one shared object, so changing it through any
      name (`e.strings.push(x)`) affects every read of `Prisma.empty` in
      the file. Changing any Prisma fragment (`q.strings.push(x)`,
      `q.values = …`, an unknown method with arguments) affects all of its
      aliases, as for Knex fragments.
    - The call form `$queryRaw(x)` / `$executeRaw(x)` trusts only a
      verified Prisma fragment. Prisma accepts any object with a `sql` or
      `raw` property (duck typing), so a string, `req.body`, an unknown
      value or another library's statement is checked as SQL text. A
      fragment that was changed in place is no longer known to be a Prisma
      fragment, so it is checked as SQL text too (conservative).
    - Only the `Prisma` namespace of `'@prisma/client'` is trusted:
      `import { Prisma }`, `import * as pc` / `pc.Prisma`, `require(…)`,
      and aliases such as `const { sql, raw } = Prisma`. Not trusted: the
      output of the newer `prisma-client` generator, which is imported from
      a relative path (`./generated/prisma/client`); the default import
      used as the namespace (`import Prisma from '@prisma/client'; Prisma.sql`); `@prisma/client/sql` (TypedSQL); `@prisma/client/runtime/*`;
      look-alike packages; `new Prisma.Sql(…)`; and `Prisma.sql(…)` called
      without a template. Code that uses the new generator therefore gets
      conservative findings for nested fragments.
    - Known limitations:
      - a list of fragments built at runtime and passed to `Prisma.join`
        is reported, because array elements have no tracked kind. This
        covers `const conds = [Prisma.sql`…`]` and
        `rows.map(r => Prisma.sql`(${r.a})`)`. With `conds.push(Prisma.sql`…`)`
        nothing is reported, but only because `xs.push(v)` never taints
        `xs`; a pushed `Prisma.raw(id)` is missed for the same reason;
      - a sink reached through a computed or aliased name (`prisma['$queryRaw']`,
        `const q = prisma.$queryRaw.bind(prisma)`) is not seen.
  - **Library origins are file-wide (temporary):** a client or import name
    that is bound more than once anywhere in the file (a parameter, `catch`
    variable or reassignment of the same name) is not recognised. This can
    only cause false positives. Clients imported from your own modules
    (`import { pool } from './db'`) are not traced.
- **Destructuring, shorthand properties and loop bindings are tracked**
  (`const { id } = req.query`, `const { query } = req`, `[a, ...rest]`,
  defaults, `{ url }`, `for (const x of …)` / `for (const k in …)`), but
  **object tracking is field-insensitive**: storing tainted data into any
  field (`o.x = req.query.a`) taints the whole object, so a later read of an
  unrelated field (`o.y`) is also reported, and a later safe store
  (`o.x = "safe"`) does not clear it. This is a deliberate
  false-positive-leaning trade-off; per-field access-path tracking is
  planned. Stores through `this` (`this.x = …`) are not tracked.
  - This is most visible on framework objects: `req.session.user = req.body.user`
    taints all of `req` (so `req.user.id` is then reported), and
    `res.locals.x = …` taints all of `res`. Tracking parameter objects one
    level deep is planned.
  - Stores into a sink property (`el.innerHTML = …`, `el.outerHTML = …`)
    are reported at the sink but do **not** taint the receiver `el`.
  - Destructuring builds a source path only from keys that are valid
    identifiers: `{ query } = req` reads `req.query`, but
    `{ 'query.x': v } = req` reads one property literally named `query.x`.
    TypeScript `as`, `!` and `satisfies` are looked through.
- **Callback parameters are not tainted.** `req.query.list.forEach((k) => eval(k))`
  is missed: each function is analyzed separately, and the callback's
  parameter `k` is not linked to the array it iterates (the same holds for
  `map`, `filter`, etc.). Use `for (const k of …)`, which is tracked.
- **Function parameters with default values and `catch` parameters are
  not bound** (`function h(req, x = req.query.a)`, `catch ({ message })`).
- **Scope shadowing** across nested blocks isn't fully modeled — a
  same-named variable in an inner block will be treated as the same
  variable as an outer one within a single scope-root analysis pass.

These are exactly the kind of trade-offs real SAST tools make explicit in
their docs (Semgrep, for instance, is also intraprocedural by default) —
worth speaking to directly if this comes up when you talk about the
project.

## Possible next steps

- Interprocedural analysis (at least one level: follow taint through
  direct function calls within the same file).
- A `// sast-ignore` inline suppression comment, like real linters have.
- SARIF output for GitHub code-scanning integration.
- A config file (`.sastrc`) to enable/disable specific rules per project.
- Recognize common sanitizer libraries (DOMPurify, validator.js) as taint
  boundaries for the relevant sink classes.
