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
git clone <your-repo-url> sast-tool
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
**not** be flagged (they demonstrate taint-clearing via `Number()`
coercion and static, non-tainted strings).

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
   - Taint propagates through string concatenation (`+`), template
     literals (`` `${x}` ``), and most function-call arguments — except a
     small allow-list of coercions (`Number()`, `parseInt()`, ...) which
     are treated as a taint boundary.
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
- **Sanitizer-awareness is minimal.** Only a tiny allow-list of type
  coercions clear taint; things like a real `escapeHtml()`/DOMPurify call
  are *not* recognized as sanitizers (so a properly-sanitized value may
  still be flagged — a false positive you'd triage away, which mirrors
  how early-stage real SAST tools behave too).
- **The SQL injection rule is a heuristic** (any `.query()`/`.execute()`
  call with a tainted first argument), not schema-aware — it doesn't know
  the difference between a parameterized call and one where the
  placeholder itself happens to be a plain string, though in practice the
  parameterized form (`db.query("... = ?", [id])`) has a static first
  argument and won't trigger.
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
