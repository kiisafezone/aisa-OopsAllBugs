# Contributing to AISA

Thank you for helping improve AISA. Contributions should strengthen its evidence-based auditing workflow without weakening its safety guarantees.

## Project guarantees

Every contribution must preserve these rules:

1. **AUDIT is read-only.** Auditing must not modify the project being audited.
2. **Evidence before confirmation.** Scanner output is a lead, not a verdict. Do not mark a finding `Confirmed` without supporting verification.
3. **No fabricated evidence.** Never invent file paths, line numbers, source snippets, execution results, or coverage.
4. **Approval-gated remediation.** Remediation requires explicit approval and runs in an isolated work copy, not the user's original checkout.
5. **Secret hygiene.** Do not commit credentials, access tokens, private keys, real secrets, or proprietary user data.
6. **Honest limitations.** Document unavailable tools, assumptions, and limitations rather than implying that checks ran successfully.

## Before opening a pull request

- Check existing issues and pull requests to avoid duplicating work.
- Keep changes focused and explain the user-visible or audit-integrity impact.
- Add or update tests when changing scripts, evidence rules, report generation, or other behavior.
- Update relevant documentation when behavior, supported tooling, or limitations change.
- Do not add runtime dependencies without a separately discussed design decision. Core scripts currently use the Python standard library only.

## Development environment

- Python **3.11 or later**
- Git
- A shell and a checkout of this repository

From the repository root, run the same checks used by the current GitHub Actions workflow:

```bash
python -m compileall -q scripts tests
python scripts/check_docs.py
python -m unittest discover -s tests -v
```

These commands reflect the repository's current `unittest`-based test suite. A migration to pytest has not been decided; do not assume pytest is required or introduce pytest-only conventions as part of an unrelated change.

The core scripts do not require `pip install`. Optional external scanners are not required to run the standard test suite.

## Pull request process

1. Fork the repository and create a focused branch from `main`.
2. Make the smallest coherent change that addresses the issue.
3. Run the checks listed above and report exactly which commands passed or failed.
4. Review your diff for unrelated changes, generated artifacts, and accidentally included secrets.
5. Open a pull request against `main`.

A pull request should include:

- The problem and why the change is needed.
- A concise description of the implementation.
- Tests and checks actually run, including any that were not run and why.
- Relevant issue or finding IDs, when applicable.
- Documentation or compatibility impacts.
- Any remaining risks or known limitations.

Do not claim that a test, scanner, platform, or workflow passed unless it was actually run and its result is available.

## Reporting audit false positives and false negatives

Use the dedicated **False positive** or **False negative** issue template. Include the AISA version or commit, audit domain, finding ID (or state that no finding ID was generated), exact file and line, expected versus actual behavior, and a minimal reproducer. Remove secrets and private data before submitting.

## Review expectations

Maintainers aim to acknowledge new pull requests within **3 business days**. Acknowledgement is not a promise that a full review or merge will be completed within that period. Review and merge timing depends on scope, evidence, test results, and maintainer availability.

Please keep discussion respectful and focused on the technical merits of the contribution. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Security reports

Do not report a security vulnerability in a public issue or pull request. Follow [SECURITY.md](SECURITY.md), including its private vulnerability reporting instructions.
