# Contributing to sast-tool

Thanks for your interest in contributing. sast-tool is a **teaching-grade**
SAST scanner for JavaScript and TypeScript, built as a learning and
portfolio project. Bug reports, documentation fixes, new tests and
improvements to the analysis are all welcome.

## Ground rules

- **Be honest about what the scanner does.** It is not production-ready,
  and its detection accuracy has not been benchmarked. Don't add wording
  to code, documentation or pull requests that claims production readiness,
  detection rates or accuracy figures unless you have reproducible evidence
  for them.
- **Document new limitations.** If a change has known gaps, false positives
  or false negatives, add them to [docs/limitations.md](docs/limitations.md)
  (or [docs/sql-support.md](docs/sql-support.md) for SQL libraries), with an
  FP/FN label.
- **Don't report security vulnerabilities in public issues or pull
  requests.** Follow [SECURITY.md](SECURITY.md) instead.

## Getting started

Requires Python 3.10+ and Git. See the README's
[Compatibility](README.md#compatibility) section for the versions that
have been checked.

1. Fork the repository on GitHub.
2. Clone your fork and add the original repository as `upstream`:

   ```bash
   git clone https://github.com/<your-username>/sast-tool.git
   cd sast-tool
   git remote add upstream https://github.com/vighnesh-rc/sast-tool.git
   ```

3. Create a virtual environment and install the development dependencies:

   ```bash
   python -m venv .venv
   source .venv/bin/activate        # Windows: .venv\Scripts\activate
   pip install -r requirements-dev.txt
   ```

   `requirements-dev.txt` installs the pinned runtime dependencies from
   `requirements.txt` plus `pytest`.

4. Run the test suite to check that your setup works:

   ```bash
   pytest
   ```

   Expect a number of **xfailed** tests. They are strict expected
   failures that pin documented limitations (see the README's
   [Testing](README.md#testing) section).

## Making a change

1. Update your local `main` and create a feature branch from it:

   ```bash
   git checkout main
   git pull upstream main
   git checkout -b feature/short-description
   ```

   Use a `fix/` prefix for bug fixes.

2. Make your change, keeping it focused on one thing.
3. Add or update tests (see below).
4. Run the full test suite with `pytest` and make sure it passes.
5. Check the scanner end to end on the example app:

   ```bash
   python -m sast.cli examples/vulnerable_app.js
   ```

6. Update the README or the files in `docs/` if behaviour changes.

## Tests

Tests live in `tests/` and run with `pytest`.

- **Bug fixes need a regression test** that fails without the fix and
  passes with it.
- **New detection rules, sources, sinks or sanitizers need tests in both
  directions:** cases that must be reported and similar safe cases that
  must not be.
- **Fixing a documented limitation:** if a strict `xfail` test starts
  passing, pytest reports it as a failure. Remove the `xfail` marker, keep
  the test, and update the limitation in the docs.
- **Known gaps you are not fixing** can be pinned with a strict `xfail`
  test (`pytest.mark.xfail(strict=True, reason=...)`) and listed in
  `docs/limitations.md`.
- Don't weaken or delete existing tests to make a change pass. If an
  expectation really needs to change, explain why in the pull request.

## Pull requests

1. Push your branch to your fork and open a pull request against `main`.
2. In the description, explain:
   - what the change does and why;
   - how you tested it;
   - any new or changed limitations, false positives or false negatives.
3. Keep pull requests small and focused. Large or design-changing work is
   easier to agree on if you open an issue to discuss it first.
4. Every pull request is reviewed before it is merged. You may be asked
   for changes or more tests.

## Licence

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE) that covers this project.
