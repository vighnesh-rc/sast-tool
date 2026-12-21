# sast-tool

A teaching-grade **Static Application Security Testing (SAST)** scanner for
JavaScript and TypeScript, written from scratch in Python. It parses source
into a real syntax tree with [tree-sitter](https://tree-sitter.github.io/tree-sitter/)
and runs an intraprocedural **taint-tracking** engine to find data flows
from attacker-controlled input into dangerous sinks.

> **Status:** a learning and portfolio project, under active development.
> It is **not production-ready**, and its detection accuracy has **not been
> benchmarked**. Expect both false positives and false negatives. See
> [Known limitations](docs/limitations.md).

## Overview

- Follows taint from sources such as `req.query`, `req.body` and
  `location.hash` into sinks such as `eval`, `exec`, SQL queries,
  `innerHTML`, `fs.readFile` and `fetch`.
- Tracks taint **per vulnerability class**, so a sanitizer can neutralise
  one class without hiding another. For example, `Number(x)` is safe for
  SQL but not for SSRF.
- Understands several SQL parameterisation APIs (Knex bindings,
  sql-template-strings, Prisma tagged templates), so safe parameterised
  queries are not reported.
- Adds a few line-based pattern rules for issues that aren't about data
  flow (hardcoded secrets, `Math.random()`, `__proto__` use).
- Outputs reports to the console, JSON or HTML, with a `--fail-on`
  threshold for CI.

I built it to learn how tools like Semgrep, CodeQL and Snyk Code work under
the hood, as part of an applied application-security portfolio.

## Supported languages

JavaScript and TypeScript (including JSX/TSX), by file extension:
`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`.

Directory scans skip `node_modules`, `.git`, `dist`, `build`, `.next`,
`coverage` and minified files (`*.min.js`, `*.min.mjs`, `*.min.cjs`).

## Vulnerability classes

Detection methods differ a lot in depth, so the table lists them
separately:

- **Taint**: data-flow analysis from a source to a sink, with
  class-specific sanitizers.
- **Pattern**: a line-based regular expression with no data flow.
- **Heuristic**: a pattern that flags suspicious code and needs manual
  review. Expect false positives.

| Class | CWE | Method | Sinks / what is matched | Severity |
|---|---|---|---|---|
| SQL injection | CWE-89 | Taint | `*.query`, `*.execute`, Knex `*Raw`, `knex.raw`, Prisma `$queryRaw*` / `$executeRaw*`, postgres.js `sql.unsafe` ([details](docs/sql-support.md)) | Critical |
| OS command injection | CWE-78 | Taint | `child_process.exec` / `execSync`, bare `exec` / `execSync` | Critical |
| Code injection | CWE-95 | Taint | `eval`, `Function` / `new Function`; `setTimeout` / `setInterval` | Critical; High |
| Cross-site scripting | CWE-79 | Taint | `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`; `res.send` | High; Medium |
| Path traversal | CWE-22 | Taint | `fs.readFile(Sync)`, `fs.writeFile(Sync)`, `fs.unlink`, `fs.createReadStream` | High |
| Server-side request forgery | CWE-918 | Taint | `axios.get` / `post`, `fetch`, `http.request`, `https.request` | High |
| Hardcoded secrets | CWE-798 | Pattern | `api_key`/`password`/`token`-style assignments; AWS access key IDs; private-key headers | High; Critical |
| Insecure randomness | CWE-338 | Pattern | Any `Math.random()` call | Medium |
| Prototype pollution | CWE-1321 | Heuristic | Any `__proto__` or `prototype['…']` | Medium |

**Taint sources:** Express/Koa-style request data (`req.query`, `req.body`,
`req.params`, `req.headers`, `req.cookies`, `request.query`,
`request.body`, `ctx.query`, `ctx.request.body`), browser input
(`location.search`, `location.hash`, `window.location`,
`document.location`, `document.referrer`, `localStorage.getItem`,
`sessionStorage.getItem`), and `process.argv` / `process.env`. The last two
are sources by default, which can cause false positives for
operator-controlled configuration.

## SQL APIs at a glance

| Library / API | Status |
|---|---|
| Any `.query()` / `.execute()` | Sink by name. Only the SQL-text argument is checked. |
| `pg`, `mysql`, `mysql2` query-config objects | Supported on a client traced to its import |
| Knex `knex.raw(sql, bindings)` and `*Raw` builders | Supported. Bindings are bound parameters. |
| sql-template-strings | Supported |
| Prisma `$queryRaw` / `$executeRaw` and `Prisma.sql` / `raw` / `join` / `empty` | Supported |
| postgres.js | `sql.unsafe()` only. Tagged templates are **not yet supported**. |
| sql-template-tag, Slonik, Drizzle | Not supported |

The full rules, trusted import forms and gaps are in
[docs/sql-support.md](docs/sql-support.md).

## Installation

Requires Python 3.10+ and Git.

```bash
git clone https://github.com/vighnesh-rc/sast-tool.git
cd sast-tool
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

**Python compatibility:** the test suite and CLI have been verified on
Python 3.10.7 and 3.11.0 (Windows). Other versions are unverified. See
[Compatibility](#compatibility).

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

`--fail-on` accepts `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFO`.

**Exit codes:**

- `0`: no findings at or above `--fail-on`. Also returned whenever
  `--fail-on` is not given, even if there are findings.
- `1`: findings at or above `--fail-on`.
- `2`: usage error, unwritable output path, or internal scanner failure.

During directory scans, some files are skipped and the scan continues:
files larger than `--max-file-size` (default 2048 KiB), minified files, and
any single file that fails to parse or analyse. The JSON report lists each
skipped file and the reason under `files_skipped`. A file passed directly
as the target is always scanned.

`pyproject.toml` also defines a `sast` console command, installed by
`pip install -e .`. This install step and the `sast` command have not been
verified:

```bash
sast ./my-project --fail-on HIGH
```

## Example

From [`examples/vulnerable_app.js`](examples/vulnerable_app.js), an
intentionally vulnerable Express app:

```js
app.get("/user", (req, res) => {
  const userId = req.query.id;
  const sql = "SELECT * FROM users WHERE id = " + userId;
  db.query(sql, (err, results) => {
    res.send(results);
  });
});
```

Excerpt of the real console output:

```text
[CRITICAL] SQL Injection - vulnerable_app.js:11
    Tainted data concatenated into a SQL query string. Use parameterized queries instead.
    source: Express request query string (`req.query.id`)
    sink:   `db.query(...)`
    CWE-89
    > db.query(sql, (err, results) => {     res.send(results);   })

[HIGH] Server-Side Request Forgery - vulnerable_app.js:42
    Tainted data used as a request URL, enabling server-side request forgery.
    source: Express request query string (`req.query.url`)
    sink:   `axios.get(...)`
    CWE-918
    > axios.get(target)

...

Scanned 1 file(s), found 9 issue(s)
CRITICAL: 3  HIGH: 4  MEDIUM: 2
```

The 9 findings cover these classes:

- SQL injection, command injection and code injection;
- XSS through `innerHTML`, and a reflected XSS through `res.send`;
- path traversal and SSRF;
- the fake hardcoded key, and `Math.random()`.

The two "safe" routes at the end of the file are not reported. One uses a
parameterised query with a `Number()`-coerced value; the other assigns a
static string. `examples/vulnerable_app.ts` gives 2 findings (command
injection and XSS).

## How it works

```
sast/
  cli.py               # argparse entry point, exit codes
  scanner.py           # file discovery, skipping, dispatch to the engines
  parser.py            # tree-sitter wrapper: file -> AST
  models.py            # Finding / Severity / VulnClass / ScanResult
  report.py            # console / JSON / HTML output
  taint/
    tracker.py         # the taint-tracking engine
    labels.py          # per-class taint labels and sanitizer bookkeeping
    origins.py         # traces imports/requires to known libraries
  rules/
    sinks_sources.py   # registry of sources, sinks and SQL library models
    pattern_rules.py   # line-based regex rules
```

1. **Parse.** `scanner.py` finds supported files, and `parser.py` turns
   each one into a tree-sitter AST.
2. **Resolve origins.** `origins.py` records which local names come from
   known packages (`child_process`, `knex`, `pg`, `@prisma/client`, ...),
   so library-specific rules apply only to the real library.
3. **Split into scopes.** `tracker.py` analyses the module top level and
   every function, arrow function and method **independently**
   (intraprocedural).
4. **Propagate taint.** Inside each scope it walks the AST in source order.
   Each variable carries a taint label: which vulnerability classes are
   live, which have been sanitised, and where the taint came from. Taint
   flows through assignment, destructuring, string concatenation, template
   literals, loops and unknown function calls. A definite reassignment to
   a clean value clears it.
5. **Apply sanitizers.** Built-in coercions are class-specific:
   `Number()` / `parseInt()` / `parseFloat()` / `BigInt()` neutralise
   SQLi, command injection, XSS, code injection and path traversal, but
   not SSRF. `Boolean()` neutralises every class. Any other call removes
   the sanitization again.
6. **Check sinks.** Each sink call or assignment checks only the arguments
   that matter (e.g. the SQL text, not the bound parameters) against the
   relevant class. A live match produces a `Finding` with the source, sink,
   line, CWE and code snippet.

Pattern rules run separately, line by line, over the raw source.

## Testing

```bash
pip install -r requirements-dev.txt
pytest
```

**Latest local result:** 1,663 passed, 34 xfailed, 3 warnings, on both
Python 3.10.7 and Python 3.11.0 (Windows, 20 December 2026), in existing
local virtual environments.

The 34 xfails are **strict** expected-failure tests. Each one pins a
documented limitation, and pytest reports an error if one starts passing,
so a fix can't go unnoticed. They are not hidden failures. tree-sitter
0.21 prints a `FutureWarning` about a deprecated `Language(path, name)`
call during the run. It is harmless.

## Compatibility

The full test suite and a CLI scan (`python -m sast.cli`) were run in
existing local virtual environments on Windows. These were not freshly
created from a clean checkout. `pip install -e .` and the `sast` console
command were not verified on any version.

| Python | Result |
|---|---|
| 3.10.7 | Test suite and CLI verified |
| 3.11.0 | Test suite and CLI verified |
| 3.12, 3.13, 3.14 | Unverified (not tested) |

The project pins `tree-sitter==0.21.3` and `tree-sitter-languages==1.10.2`.
`tree-sitter-languages` is no longer maintained, so newer Python versions
may lack prebuilt wheels for it. This has not been tested.

## Known limitations (summary)

- **Intraprocedural only:** taint is not followed into helper functions,
  closures, callbacks (`forEach((k) => …)`) or module-level variables used
  inside functions.
- **No control-flow graph:** branches and loops are walked in source order.
- **Field-insensitive objects:** a tainted store into one field taints the
  whole object, so `req.session.x = …` taints `req`.
- **Few sanitizers:** only built-in coercions. DOMPurify, `escapeHtml` and
  similar are not recognised.
- **Name-based matching:** sources and many sinks are matched by name. A
  local object called `req` counts as a request, and `RegExp#exec` looks
  like `child_process.exec`.
- **File-wide shadowing and origins:** binding a built-in or library name
  twice anywhere in a file disables trust in it for the whole file.
- **Pattern rules are plain regular expressions,** with known misses and
  false positives.
- **SQL gaps:** postgres.js tagged templates are not modelled; dynamic
  Prisma fragment arrays are reported conservatively.

See [docs/limitations.md](docs/limitations.md) for the full list, each
labelled as a false-positive or false-negative risk.

## Test fixtures and fake credentials

The repository contains **fake, non-functional credentials**. They exist so
the hardcoded-secret rule has something to detect:

- `examples/vulnerable_app.js`: one fake payment-provider-style API key,
  marked by the comment above it;
- `tests/test_pattern_rules.py`: a fake payment-provider-style API key and
  a fake AWS-style access key ID, used as test inputs.

None of them grants access to anything. If GitHub secret scanning or
another tool flags them, they can be dismissed as test fixtures. The
example app is deliberately insecure: don't deploy it.

## Development status

Implemented and covered by tests:

- AST-based, intraprocedural taint tracking with destructuring and loop
  bindings;
- per-class taint labels with built-in coercion sanitizers;
- import-aware recognition of SQL clients;
- parameterised SQL support for pg/mysql/mysql2 query-config objects, Knex
  bindings, sql-template-strings and Prisma.

Next in the SQL work: postgres.js tagged templates.

## Roadmap

These are planned directions, not commitments:

- postgres.js tagged templates and the `sql(x)` identifier helper;
- scope-aware binding resolution (replacing file-wide shadowing);
- per-field access paths for objects, starting with one-level tracking of
  parameter objects (so `req.session.x = …` no longer taints all of `req`);
- interprocedural analysis, at least one level within a file;
- configurable sources (e.g. turning `process.env` off) and per-rule
  configuration;
- library sanitizers (DOMPurify, validator.js) and context-aware XSS;
- inline suppression comments and SARIF output for GitHub code scanning.

## Contributing, security and licence

- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Security:** to report a vulnerability, see [SECURITY.md](SECURITY.md).
  Please don't report vulnerabilities in public issues.
- **Licence:** MIT. See [LICENSE](LICENSE).
