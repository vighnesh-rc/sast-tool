# Security policy

sast-tool is a small, teaching-grade educational and portfolio project. It
is not production-ready. There is no bug bounty, paid support or
guaranteed response time.

## What counts as a vulnerability

Please report genuine security flaws in the scanner itself, in its
dependencies as used by the scanner, or in its report generation, for
example:

- code execution, file writes or path traversal triggered by scanning a
  crafted file or directory;
- unsafe handling of report output paths;
- script injection in the generated HTML report;
- a crafted input that makes the scanner hang or exhaust memory;
- a vulnerability in a pinned dependency that can be triggered through
  the scanner.

**False positives and false negatives are scanner accuracy issues.** A
missed finding or a wrong report is not, on its own, a security
vulnerability in the scanner. Many such gaps are expected and documented
in [docs/limitations.md](docs/limitations.md). Please report them through
a normal issue or pull request. If an accuracy problem also exposes a real
security flaw in the scanner (for example, a crafted file that causes
code execution), report it privately as described below.

The following are also **not** vulnerabilities in this project:

- **The intentionally vulnerable example app** in `examples/`. It is
  deliberately insecure and must not be deployed.
- **The fake credentials** in `examples/vulnerable_app.js` and
  `tests/test_pattern_rules.py`. They are non-functional test fixtures
  for the hardcoded-secret rule (see the README).

## How to report

**Please do not report vulnerabilities in public issues, pull requests or
discussions.**

Use GitHub's private vulnerability reporting: go to the repository's
**Security** tab and choose **Report a vulnerability**. If that option is
not shown, private reporting may not be enabled for this repository. In
that case, open a public issue that asks for a private contact channel
and **leave out all vulnerability details**.

## What to include

- A description of the issue and its impact.
- The affected version (the commit hash you tested).
- Your Python version and operating system.
- Steps to reproduce: ideally a minimal input file or directory and the
  exact command you ran.
- What you expected and what actually happened.
- A suggested fix, if you have one (optional).

Please use only harmless proof-of-concept payloads, and don't include real
secrets or personal data in your report.

## Disclosure

Please give the maintainer a reasonable chance to investigate and fix the
issue before you disclose it publicly, and coordinate the disclosure date
with them.
