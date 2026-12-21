# Known limitations

This is a **teaching-grade, intraprocedural** analysis, not a
production-grade one. It has not been benchmarked against a labelled
corpus, so no detection-accuracy figures are claimed.

Each item is labelled:

- **FP**: may report code that is not vulnerable (false positive).
- **FN**: may miss a real vulnerability (false negative).

Many items are pinned as **strict xfail** tests (marked *xfail* below).
They are expected to fail today, and pytest reports an error as soon as
one starts passing, so a fix can't go unnoticed. The main collection is
`tests/test_known_limitations.py`; others sit next to the related feature
tests.

SQL-library-specific gaps are listed in [sql-support.md](sql-support.md).

## Analysis scope

- **No interprocedural analysis (FN).** A tainted value passed into a
  helper function and returned is not followed across the function
  boundary. Each function is analysed in isolation.
- **Closures and module-level taint are not seen (FN).** Nested functions
  do not see the enclosing scope's taint, and module-level taint is not
  visible inside functions. *xfail*
- **Callback parameters are not tainted (FN).** In
  `req.query.list.forEach((k) => eval(k))`, the callback's `k` is not
  linked to the array it iterates. The same applies to `map`, `filter`,
  and so on. `for (const k of …)` is tracked. *xfail*
- **No control-flow graph (FP and FN).** Branches, loops and early returns
  are walked in source order, not modelled. In an `if/else`, the last
  branch in document order wins. *xfail*
- **Block scoping and shadowing are not modelled (FP and FN).** A
  same-named variable in an inner block is treated as the same variable as
  the outer one within a scope-root pass. A `for (const k of …)` loop
  variable overwrites, rather than shadows, an outer `k`. *xfail*
- **Parameter defaults and `catch` parameters are not bound (FN).**
  `function h(req, x = req.query.a)`, `function h(req, { a } = req.body)`,
  `catch ({ message })`. *xfail*

## Objects and fields

- **Field-insensitive objects (FP).** Storing tainted data into any field
  (`o.x = req.query.a`) taints the whole object. A later read of an
  unrelated field (`o.y`) is reported, and a later safe store
  (`o.x = "safe"`) does not clear the taint. This trade-off is deliberate.
  Per-field access paths are planned. *xfail*
  - This is most visible on framework objects:
    `req.session.user = req.body.user` taints all of `req` (so
    `req.user.id` is then reported), and `res.locals.x = …` taints all of
    `res`. *xfail*
- **Stores through `this` are not tracked (FN).** `this.x = req.query.a;
  eval(this.x)` is missed. *xfail*
- **`Array.prototype.push` does not taint the array (FN).** *xfail*
- Stores into a sink property (`el.innerHTML = …`, `el.outerHTML = …`) are
  reported at the sink but do **not** taint the receiver `el`. This is by
  design.
- Destructuring, shorthand properties and loop bindings *are* tracked
  (`const { id } = req.query`, `const { query } = req`, `[a, ...rest]`,
  defaults, `{ url }`, `for … of` / `for … in`). Destructuring builds a
  source path only from keys that are valid identifiers:
  `{ query } = req` reads `req.query`, but `{ 'query.x': v } = req` reads
  one property literally named `query.x`. TypeScript `as`, `!` and
  `satisfies` are looked through.

## Sources and sinks

- **Sources are matched by name, with no binding resolution (FP).** A
  local object that happens to be called `req` is treated as a request.
  *xfail*
- **`process.env` and `process.argv` are default sources (FP).**
  Environment variables are usually set by the operator, not an attacker,
  so ``axios.get(`${process.env.API_URL}/users`)`` is reported. Making them configurable is
  planned. *xfail*
- **Sink matching is suffix-based (FP).** `RegExp#exec` looks like
  `child_process.exec`. Bare `exec()` / `execSync()` match without an
  import, for compatibility. *xfail*
- **Missing sinks (FN).** `fs.promises.*` and React
  `dangerouslySetInnerHTML` are not registered. *xfail*

## Sanitizers

- **Only built-in coercions are sanitizers (FP).** `Number()`,
  `parseInt()`, `parseFloat()` and `BigInt()` neutralise SQL injection,
  command injection, XSS, code injection and path traversal. They do
  **not** neutralise SSRF, because a number can still be a host or port
  (`'http://' + Number('2130706433')` is `127.0.0.1`). `Boolean()`
  neutralises every class. Library sanitizers such as `escapeHtml()` or
  DOMPurify are **not** recognised, so a properly sanitised value may
  still be reported. *xfail*
- Coercions are trusted only as the real built-ins, by exact name
  (`Number(x)`, `window.parseInt(x)`), never as `myLib.Number(x)`.
- Sanitization survives data movement (assignment, destructuring, loops,
  stores, `+`) and a short, explicit list of methods whose result is built
  only from the receiver's characters (`toFixed`, `trim`, `slice`,
  `padStart`, `join`, `toString()` / `toString(2..10)`, ...).
  `toString(16)` / `toString(36)` are excluded, because letters let an
  attacker spell words (`whoami`). **Any other call loses the
  sanitization, including your own helper functions** (FP):
  `fmt(Number(x))` is reported. Arguments of the listed methods are always
  treated as fresh input, so `s.slice(Number(req.query.i))` is reported
  (FP).
- **Built-in shadowing is detected file-wide, as a temporary measure
  (FP).** Suppose a file declares, imports, takes as a parameter or
  reassigns `Number`, `parseInt`, `String`, `window`, ... *anywhere*, even
  inside an unrelated function. That built-in is then not trusted anywhere
  in the file. This can cause false positives, never missed findings.
  *xfail* (file-wide shadowing)
- **Reflective rewrites of built-ins are not detected (FN).**
  `window['parseInt'] = f` and `Object.defineProperty(...)` leave the
  built-in trusted. No xfail test pins this.

## Pattern rules (secrets, randomness, prototype pollution)

These are line-based regular expressions, not data-flow analysis.

- The generic secret rule needs a word boundary before the name, so
  prefixed names are missed (`DB_PASSWORD = "…"`) (FN). *xfail*
- Quoted JSON-style keys (`"password": "…"`) are not matched (FN). *xfail*
- Block comments are not skipped, so a mention such as `/* Math.random() is bad */` is reported (FP).
  *xfail*
- The prototype-pollution rule flags any `__proto__` or
  `prototype['…']`, including defensive guards such as
  `if (key === '__proto__')` (FP). *xfail*
- `Math.random()` is reported wherever it appears, whatever the value is
  used for.

## SQL

See [sql-support.md](sql-support.md) for library-specific gaps: Knex
fragment follow-ups, Prisma dynamic fragment arrays, the postgres.js
tagged templates that are not modelled, and file-wide library origins.
