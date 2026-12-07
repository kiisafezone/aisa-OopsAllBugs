# AISA — Master Revised & Improvement Engineering Plan

*Prepared 7 Dec 2026 · Repo: github.com/kiisafezone/aisa-OopsAllBugs · Target: Claude for Open Source (discretionary route)*

## 1. Executive Summary & Architectural Positioning

**Objective.** Turn AISA from a well-engineered solo prototype into a credible, benchmark-backed open-source tool whose claims a stranger can verify in ten minutes. The audit verdict is clear: engineering readiness is good; ecosystem traction and proof of effectiveness are early. AISA has 6 PRs (all by the owner), no issues and no external contributors, so it qualifies only for the discretionary route. That route is won on evidence: a published benchmark, a self-audit, a sample report, and real external users.

**Positioning.** AISA is a read-only-by-default, approval-gated source-code audit skill (16 domains, 3 modes, MD/HTML/JSON reports) whose differentiator is *mechanically enforced honesty*: fabricated lines are rejected, verdicts that contradict findings are refused, secrets are masked. The gap to close is the step beyond that: `findings.py` proves a snippet exists at the cited line, not that the finding is *correct*. The benchmark in P2 measures correctness.

**Honest caveats.**

- This plan is built only from the audit text. File paths below are proposals; map them to the real tree before editing.
- Stars, forks, releases and live test results were not observed in the audit. Do not cite them anywhere until verified.
- Acceptance via the discretionary route is not guaranteed. The plan maximizes the evidence, not the outcome.

**Timeline.**

| Phase | Window | Outcome |
| --- | --- | --- |
| P0 | Days 1–2 | Factual defects fixed, duplicate PRs resolved, `SECURITY.md` live, regression guard in CI |
| P1 | Weeks 1–2 | Contributor docs, templates, changelog, tagged v0.1.0, CI matrix + coverage + ruff, split tests |
| P2 | Weeks 2–6 | Labeled corpus, automated evals, per-domain precision/recall/FPR, sample report, self-audit, live-scanner CI |
| P3 | After P2 | Non-Python analysis, good first issues, real users and external contributors |

Every task below uses the same shape: **Target Files**, **Implementation**, **Definition of Done (DoD)**.

---

## 2. Phase-by-Phase Technical Execution Plan

### P0 — Credibility fixes (1–2 days)

Order matters. Do P0.5 first so the README fixes do not conflict with the open PRs.

#### P0.5 Resolve duplicate open PRs #4 and #6 (do first)

**Target files:** none (GitHub state).

**Implementation:**

1. Compare: `gh pr view 4 --json files,commits,statusCheckRollup` and the same for 6; `gh pr diff 4 > /tmp/4.diff`, `gh pr diff 6 > /tmp/6.diff`.
2. Pick the superset, or the one with green CI. If each has unique parts, cherry-pick them into the winner.
3. Squash-merge the winner with a descriptive message. Close the other with a comment: "Superseded by #N (reason)." Delete both branches.

**DoD:** `gh pr list --state open` shows neither #4 nor #6; the closed PR carries a link comment; `main` CI is green after the merge.

#### P0.1 License conflict (LICENSE says MIT, README says Apache 2.0)

**Target files:** `LICENSE`, `NOTICE` (new), `README.md` (badge + License section), `SKILL.md` (if it has a license field), `CITATION.cff` (if present), source headers (optional SPDX line).

**Implementation:**

1. Decision: **Apache-2.0**. It is the license the README, and your own stated choice, already use. It also adds an explicit patent grant, which suits a security tool.
2. Replace `LICENSE` with the canonical, unmodified Apache-2.0 text from apache.org. Do not hand-edit it. Add a short `NOTICE` file (project name, copyright year, owner).
3. Relicensing from MIT is straightforward only if you are the sole copyright holder. All 6 PRs were by the owner, so there is no third-party contribution to consent. Double-check `git shortlog -sne` before doing it. This is not legal advice.
4. Optionally add `# SPDX-License-Identifier: Apache-2.0` at the top of each Python file.
5. Record the change in the CHANGELOG (P1.2) as a license clarification.

**DoD:** `grep -rniE '\bMIT\b' --include='*.md' --include='LICENSE*' .` returns nothing relevant; the GitHub sidebar shows "Apache-2.0"; the P0.7 doc-consistency test passes.

#### P0.2 Wrong clone URLs

**Target files:** `README.md` and any translated READMEs, `SKILL.md`, `docs/**`, badge URLs, `CITATION.cff`.

**Implementation:** Search for the repository's former GitHub username and replace obsolete repository references with `kiisafezone/aisa-OopsAllBugs`. Check `git remote -v`. Update the CI badge and every shields.io URL.

**DoD:** no obsolete GitHub owner references remain in repository files (a historical note in the CHANGELOG is allowed); a fresh `git clone <README URL>` exits 0; all badge URLs return 200.

#### P0.3 Wrong report filenames

**Target files:** `README.md`, `SKILL.md`, `docs/**`, `evals/**`, the report-writer module.

**Implementation:**

1. Find the find-and-replace artifact: `grep -rn "report" . | grep -i oopsallbugs`. Note that the repository name legitimately appears in clone URLs; only the `-report.*` filenames are wrong.
2. Make the code the single source of truth: define `REPORT_BASENAME = "aisa-report"` in one module, and have docs and tests refer to it.
3. Replace the filenames in all docs with `aisa-report.md`, `aisa-report.html`, `aisa-report.json`.

**DoD:** no `aisa-OopsAllBugs-report` string anywhere; the doc-consistency test asserts that every `*-report.<ext>` mention is one of the three real outputs.

#### P0.4 Stale test count (README says 34, file has about 90)

**Target files:** `README.md`, badges.

**Implementation:** get the real count with `pytest --collect-only -q | tail -1`. Do not hard-code a number. Replace it with "90+ tests — run `pytest -q`" or drop the figure and link to CI.

**DoD:** the doc-consistency test fails if the README states a test count higher than the collected count, or contains a bare `34 tests`.

#### P0.6 `SECURITY.md`

**Target files:** `SECURITY.md` (full text in §3.1), GitHub repo settings.

**Implementation:** add the file at the repo root. Enable *Settings → Code security → Private vulnerability reporting*. Put a real contact address in the file.

**DoD:** the Security tab shows the policy and a "Report a vulnerability" button; the policy renders on the repo page; the README links to it.

#### P0.7 Regression guard for documentation facts

**Target files:** `scripts/check_docs.py` (new), `tests/docs/test_docs_consistency.py` (new), CI step.

**Implementation:** a stdlib script that checks: (a) README license badge/section matches the SPDX family detected in `LICENSE`; (b) no obsolete GitHub owner reference; (c) report filenames match `REPORT_BASENAME`; (d) test count claim is not stale; (e) all relative links in `*.md` resolve to existing files. Exit non-zero with a precise message.

**DoD:** introducing any of the four original defects on a branch makes CI fail; `python scripts/check_docs.py` exits 0 on `main`.

**P0 exit criteria:** all of P0.1–P0.7 done; branch protection on `main` requires CI to pass.

---

### P1 — Trust and hygiene (1–2 weeks)

#### P1.1 Contributor docs and templates

**Target files:** `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/false_positive.yml`, `.github/ISSUE_TEMPLATE/false_negative.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`, `.github/ISSUE_TEMPLATE/config.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/CODEOWNERS`, `.github/dependabot.yml`.

**Implementation:**

- `CONTRIBUTING.md` must cover: dev setup; how to run the tests (`pytest -q`, `ruff check .`); the new test layout (§3.3); how to add a domain check; how to add a planted-defect fixture or a benchmark label; the **non-negotiable evidence rules** (no fabricated lines, secrets masked, audit mode read-only); commit style; the PR checklist; a stated review turnaround (e.g. 3 business days).
- `CODE_OF_CONDUCT.md`: adopt Contributor Covenant 2.1. Copy the canonical text from contributor-covenant.org (it is CC BY 4.0, keep the attribution) and set the enforcement contact.
- The **false-positive** and **false-negative** issue forms are the most valuable: they feed the benchmark. Required fields: AISA version, domain, the finding ID, file and line, expected vs actual, and a minimal reproducer. A required checkbox: "I confirmed no secrets are in this report."
- `config.yml`: `blank_issues_enabled: false`, plus a contact link to the Security advisory page so vulnerabilities do not get filed publicly.
- PR template: summary, linked issue, type, tests added, `ruff` clean, CHANGELOG entry, and a checkbox "does not weaken a safety or evidence rule".
- `dependabot.yml`: `github-actions` ecosystem, weekly (the project is stdlib-only, so no pip ecosystem needed beyond dev requirements).

**DoD:** GitHub *Insights → Community Standards* shows every item complete; opening a new issue shows the template chooser.

#### P1.2 Changelog and tagged release

**Target files:** `CHANGELOG.md`, `VERSION` (or the existing version constant), `.github/workflows/release.yml`.

**Implementation:**

1. `CHANGELOG.md` in Keep a Changelog format with an `[Unreleased]` section and `[0.1.0]` summarizing the existing feature set plus the P0 fixes. Versioning: SemVer, 0.x until the benchmark is published.
2. Make the version a single source of truth, written into the report metadata. A test asserts the report version equals `VERSION`.
3. `release.yml` triggers on `push: tags: ['v*']`, verifies the tag matches `VERSION`, builds a source archive, and creates a GitHub Release using the matching changelog section as notes.
4. Tag `v0.1.0` only after P0 and the CI matrix in P1.3 are green.

**DoD:** the Releases page shows v0.1.0 with an attached archive; CHANGELOG has a dated `[0.1.0]` section; pushing a mismatched tag fails the workflow.

#### P1.3 CI: Python × OS matrix, coverage, ruff

**Target files:** `.github/workflows/ci.yml` (full file in §3.2), `pyproject.toml` (`[tool.ruff]`, `[tool.coverage]`), `requirements-dev.txt`.

**Implementation:**

- Matrix: `ubuntu-latest`, `macos-latest`, `windows-latest` × the Python versions the project claims to support (the minimum declared version through the newest stable). Windows and macOS exercise path-handling and zip-slip logic, which is where cross-platform bugs hide.
- `ruff check` and `ruff format --check` as a separate fast job. Start with rule sets `E,F,I,B,UP`; ratchet in `S` (bandit rules) and `SIM` later.
- Coverage via `pytest-cov`. Measure the baseline first, then set `--cov-fail-under` to the baseline minus 2 points, and ratchet upward each release. Publish the summary to the job summary; Codecov is optional.
- Dedicated **isolation job** so the `unshare` network test cannot silently skip (see §3.2).
- **Live-scanner job** with pinned scanner versions (also P2.6).
- `concurrency` group to cancel superseded runs; `permissions: contents: read`; Actions pinned by version tag (dependabot keeps them current).

**DoD:** all jobs pass on a PR; branch protection requires `lint`, `test (all matrix cells)`, `isolation`; the coverage figure appears in the run summary; the README badge is generated from the real workflow.

#### P1.4 Split the 61 KB test file

**Target files:** `tests/**` (layout and migration in §3.3), `tests/conftest.py`.

**Implementation:** migrate by topic with a mechanical, count-preserving procedure (see §3.3).

**DoD:** `pytest --collect-only -q` reports the **same number of tests** before and after; no file exceeds roughly 15 KB; the old monolith is deleted; CI green on all matrix cells.

#### P1.5 Housekeeping

**Target files:** `.editorconfig`, `requirements-dev.txt` (exact pins), `.gitignore`, optional `.pre-commit-config.yaml`.

**DoD:** a fresh clone plus `pip install -r requirements-dev.txt && pytest -q` works in under two minutes with no manual steps.

**P1 exit criteria:** v0.1.0 is released; Community Standards is fully green; CI matrix is required on `main`.

---

### P2 — Proof that it works (weeks 2–6)

This is the phase that turns the application from "well-engineered" into "demonstrably effective". The methodology is in §4; this section lists the deliverables.

#### P2.1 Labeled corpus of known-vulnerable apps

**Target files:** `benchmarks/corpus/manifest.json`, `benchmarks/corpus/<app-id>/labels.json`, `benchmarks/corpus/<app-id>/decoys.json`, `benchmarks/README.md`, `benchmarks/LABELING.md`.

**Implementation:** Python-first (AST analysis is Python-only today). Use pinned-commit manifests of public intentionally-vulnerable apps plus your own synthetic fixtures with **decoys** (safe code that looks dangerous). Ground truth is human-labeled with a second reviewer where possible. Full design in §4.1.

**DoD:** at least 4 apps, at least 150 labeled vulnerable sites and at least 100 decoy sites in total; every label has a CWE, a file/line range and a source; `python benchmarks/validate_corpus.py` passes; each of the 16 domains is either covered with at least 15 labels or explicitly marked "insufficient data".

#### P2.2 Metrics: precision, recall, false-positive rate per domain

**Target files:** `benchmarks/score.py`, `benchmarks/run_benchmark.py`, `benchmarks/results/<date>_<version>.json`, `benchmarks/RESULTS.md`, `tests/benchmarks/test_score.py`.

**Implementation:** see §4.2–4.4. The scorer is deterministic and unit-tested on hand-built mini-cases (a perfect run, an empty run, a run with only false positives).

**DoD:** `RESULTS.md` is generated by the script (never hand-edited) and shows per-domain TP/FP/FN, precision, recall, FPR and 95% Wilson intervals, with the AISA version and scanner versions. The README links to it and quotes only numbers that exist in it.

#### P2.3 Automate the evals and record results

**Target files:** `evals/cases/*.json`, `evals/run_evals.py`, `evals/judge_prompt.md`, `evals/results/<date>_<version>.json`, `evals/RESULTS.md`, `.github/workflows/evals.yml`.

**Implementation:**

1. Convert each of the three prose-rubric evals into a case file with two layers: (a) **deterministic assertions**: report JSON validates against the schema; no tracked file changed in AUDIT mode (hash the tree before and after); every cited snippet verifies via `findings.py`; the verdict agrees with the severities; no unmasked secret strings in any output. (b) **Residual rubric items** that need judgment go to an LLM judge.
2. The judge uses a pinned model, temperature 0, and the prompt stored in `evals/judge_prompt.md`. Each case runs N=3 times; report pass rate and the judge's reasoning.
3. Two execution modes. **Replay** runs the deterministic layer on recorded transcripts, free and on every PR. **Live** drives Claude headlessly (for example `claude -p` with the skill installed) and needs `ANTHROPIC_API_KEY`; run it only via `workflow_dispatch` and a weekly schedule, never on fork PRs.
4. Every live run writes a dated results file plus a regenerated `evals/RESULTS.md`.

**DoD:** `python evals/run_evals.py --mode replay` exits 0 in CI; at least one recorded live run is committed; breaking the read-only rule on a branch (a deliberate write in AUDIT mode) makes the replay run fail.

#### P2.4 Published sample report

**Target files:** `examples/sample-report/aisa-report.md`, `.html`, `.json`, `scripts/make_sample.sh`, README section "Sample output".

**Implementation:** audit the planted-defect fixture and one corpus app; commit all three formats; confirm secrets are masked; ship the generator script so the sample can be refreshed per release.

**DoD:** the sample JSON validates against the report schema and passes the `findings.py` evidence check in CI; the three formats agree on finding counts and verdict; the README links to the HTML rendered through GitHub Pages or a release asset.

#### P2.5 Audit of AISA by AISA (self-audit)

**Target files:** `docs/self-audit/<date>/aisa-report.*`, `docs/self-audit/TRIAGE.md`.

**Implementation:** run AISA in AUDIT mode against its own repository and commit the three reports unedited. In `TRIAGE.md` list each finding with a disposition (fixed with commit link, accepted risk with reason, or false positive). Every false positive becomes a decoy in the corpus. Run `bandit` and `semgrep` on AISA directly too, so the evidence does not rest on the tool grading itself. State plainly that a self-audit is biased.

**DoD:** zero un-triaged findings; every Critical/High is fixed or has a written justification; the report is linked from the README.

#### P2.6 CI tests against pinned live scanners

**Target files:** `requirements-scanners.txt`, `tests/integration/test_scanners_live.py`, `tests/integration/semgrep-rules.yml`, CI job `live-scanners` (§3.2).

**Implementation:** the current bridge tests use documented output shapes and a fake `gitleaks`. Add `@pytest.mark.live_scanner` tests that run the real `bandit`, `semgrep`, `ruff` and `gitleaks` against the planted fixture, assert the output parses into AISA's finding schema and that known planted defects are detected, and record scanner versions in the report metadata. Use a local semgrep rules file so tests do not depend on the registry. Keep the fake `gitleaks` for fast unit tests. Add a weekly non-blocking **drift** job against unpinned latest versions to catch output-format changes early.

**DoD:** the `live-scanners` job is green and required; the logs show real versions; changing a pinned version intentionally produces a visible diff in `scanner-versions.txt`.

**P2 exit criteria:** `RESULTS.md` published with per-domain numbers; sample report and self-audit linked from the README; evals automated with a recorded run; v0.2.0 tagged.

---

### P3 — Breadth and community (after P2)

#### P3.1 Non-Python analysis

**Target files:** `scripts/analysis/base.py` (new `LanguageAdapter` interface), `scripts/analysis/python_ast.py` (existing logic moved behind the interface), `scripts/analysis/javascript.py`, later `php.py`, `java.py`, `go.py`, `tests/analysis/<lang>/`, `docs/LANGUAGE_SUPPORT.md`.

**Implementation:** define an adapter with `extensions`, `parse(path)`, `functions()`, `imports()`, `call_sites()` and `verify_snippet(line, text)`. Because AISA is stdlib-only, a new-language adapter is **lexical** (comment/string stripping plus brace matching), not a true AST. Label it that way and cap such findings at `Potential` unless a scanner corroborates them. Tree-sitter may be offered as an opt-in extra, never a requirement. Order: JavaScript/TypeScript, PHP, Java, Go, driven by which corpus apps exist (Juice Shop, DVWA, WebGoat).

**DoD:** a language is listed as "supported" in the README matrix only after it has an adapter, a fixture, labeled corpus entries and a published benchmark row.

#### P3.2 Good first issues

Create and label about ten well-scoped issues, each with context, files to touch and acceptance criteria:

- Add three labeled decoys to an existing corpus app.
- Add a Markdown link-checker rule to the Documentation domain.
- Improve the HTML report's keyboard accessibility.
- Add a Windows path-handling test for zip extraction.
- Add a `--format sarif` exporter for findings.
- Translate the README section on modes.
- Add a `ruff` rule category and fix the resulting warnings.
- Add a hostile-repo fixture containing prompt-injection strings in comments and verify AISA treats them as data.
- Document how to run AISA in a disposable container.
- Add a new planted defect to the fixture with a matching test.

**DoD:** at least 8 issues labeled `good first issue`, each completable in under half a day; a `CONTRIBUTING.md` section points to them.

#### P3.3 Real users and external contributors

**Target files:** `docs/ADOPTERS.md`, `docs/FEEDBACK.md`, GitHub Discussions.

**Implementation:** recruit 5 to 10 beta users by posting the sample report and the benchmark in relevant communities; offer to audit a volunteer's repository in exchange for permission to cite the (masked) outcome; enable Discussions; respond to every issue within the stated turnaround. Record only verifiable traction (issues filed by others, merged external PRs, repos using the skill). Never inflate.

**DoD:** at least 3 external users documented with consent; at least one merged external PR or an externally filed issue.

---

## 3. Ready-to-Use Templates & Boilerplates

### 3.1 `SECURITY.md`

Replace the bracketed placeholders. This text assumes AISA reads untrusted code, may invoke third-party scanners on it, and is driven by an LLM.

```markdown
# Security Policy

AISA (Advanced Intelligent Source-code Auditor) analyzes source code you may not
trust. Security reports are taken seriously and handled privately.

## Supported Versions

| Version | Supported |
|---------|-----------|
| latest 0.x release | Yes |
| older releases | No (upgrade first) |

## Reporting a Vulnerability

Please do NOT open a public issue.

1. Preferred: use GitHub private reporting:
   https://github.com/kiisafezone/aisa-OopsAllBugs/security/advisories/new
2. Alternative: email [SECURITY-CONTACT-EMAIL].

Include: AISA version or commit, mode (AUDIT / REMEDIATION / VALIDATION), OS and
Python version, steps to reproduce, and impact. Do not include real secrets or
proprietary code; use a minimal reproducer.

### Response targets

| Stage | Target |
|-------|--------|
| Acknowledgement | 3 business days |
| Triage and severity | 7 days |
| Fix for Critical/High | 14 days |
| Fix for Medium/Low | 30-90 days |
| Coordinated disclosure | up to 90 days from report, sooner once fixed |

Reporters are credited in the advisory and CHANGELOG unless they prefer otherwise.

## Threat Model

AISA treats the audited repository, archive or uploaded file as UNTRUSTED INPUT.

### Guarantees (covered by tests)

- AUDIT mode is read-only: it must not modify the audited project.
- REMEDIATION changes only after explicit user approval.
- Archive extraction rejects zip-slip (path traversal, absolute paths, symlink escapes).
- Dangerous shell commands are refused.
- Secrets are masked in all outputs (MD, HTML, JSON).
- Evidence rules: fabricated lines or snippets are rejected, and reports whose
  verdict contradicts the findings are refused.

### Non-guarantees

- AISA is not a sandbox. It does not isolate third-party scanners (bandit, semgrep,
  ruff, gitleaks) it may invoke; those tools parse hostile files.
- Content inside an audited repo (comments, docs, filenames) may try to instruct
  the LLM driving AISA (prompt injection). AISA treats repo content as data, but
  this cannot be guaranteed. Review output and any proposed action.
- Findings are aids to review, not proof. A clean report is not a security
  certification.

## In Scope

- Bypasses of read-only AUDIT mode or the REMEDIATION approval gate
- Path traversal or arbitrary file write/read through archive or path handling
- Command or argument injection in scanner bridges or subprocess calls
- Secret leakage in reports, logs, checkpoints or intermediate JSON
- Evidence-rule bypasses that allow fabricated findings into a report
- Network-isolation bypasses where isolation is advertised

## Out of Scope

- Vulnerabilities in third-party scanners (report upstream)
- Findings or false positives in audited projects (use the issue templates)
- Social engineering, physical attacks, denial of service by huge inputs
  (resource-limit suggestions are welcome as normal issues)

## Safe Usage Guidance

- Audit untrusted code in a disposable container or VM, with no credentials in the
  environment and, where possible, network disabled
  (Linux: `unshare -rn`; Docker: `--network none`).
- Never grant REMEDIATION approval without reading the proposed diff.
- Do not publish reports without checking that masking worked for your data.
- Install from a tagged release and verify the tag.

## Safe Harbor

Good-faith research that follows this policy, avoids privacy violations and data
destruction, and gives us reasonable time to fix is welcome. We will not pursue
legal action against it.
```

### 3.2 `.github/workflows/ci.yml`

Assumptions to adjust: the minimum Python version, the package path `scripts`, and the real scanner pins. The gitleaks version below is an example; confirm it and keep the checksum check.

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: '17 5 * * 1'
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true

env:
  PYTHONUTF8: '1'
  GITLEAKS_VERSION: '8.21.2'

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
          cache: pip
          cache-dependency-path: requirements-dev.txt
      - run: pip install -r requirements-dev.txt
      - run: ruff check .
      - run: ruff format --check .
      - run: python scripts/check_docs.py

  test:
    needs: lint
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest, windows-latest]
        python-version: ['3.10', '3.11', '3.12', '3.13']
    env:
      COV_ARGS: ${{ (matrix.os == 'ubuntu-latest' && matrix.python-version == '3.12') && '--cov=scripts --cov-branch --cov-report=term-missing --cov-report=xml' || '' }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
          cache: pip
          cache-dependency-path: requirements-dev.txt
      - run: pip install -r requirements-dev.txt
      - name: Tests (live scanners and isolation run in their own jobs)
        run: python -m pytest -q -rs -m 'not live_scanner and not requires_unshare' ${{ env.COV_ARGS }}
      - name: Coverage summary
        if: matrix.os == 'ubuntu-latest' && matrix.python-version == '3.12'
        shell: bash
        run: python -m coverage report --format=markdown >> "$GITHUB_STEP_SUMMARY"

  isolation:
    needs: lint
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: pip install -r requirements-dev.txt
      - name: Allow unprivileged user namespaces (Ubuntu 24.04 AppArmor restriction)
        run: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 || true
      - name: Preflight, unshare must work and must block the network
        run: |
          set -e
          unshare -rn true
          if unshare -rn python -c "import socket; socket.create_connection(('1.1.1.1', 53), timeout=3)"; then
            echo 'network was NOT isolated'; exit 1
          fi
      - name: Isolation test (skip is a failure here)
        env:
          AISA_REQUIRE_UNSHARE: '1'
        run: python -m pytest tests/safety/test_network_isolation.py -q -rs --junitxml=isolation.xml
      - name: Fail if the isolation test was skipped
        run: |
          python - <<'PY'
          import sys, xml.etree.ElementTree as ET
          root = ET.parse('isolation.xml').getroot()
          skipped = len(root.findall('.//skipped'))
          ran = len(root.findall('.//testcase')) - skipped
          print('ran', ran, 'skipped', skipped)
          sys.exit(0 if ran > 0 and skipped == 0 else 1)
          PY

  live-scanners:
    needs: lint
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: pip install -r requirements-dev.txt -r requirements-scanners.txt
      - name: Install gitleaks (pinned, checksum verified)
        run: |
          set -e
          base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
          tgz="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
          curl -sSfL -o "$tgz" "$base/$tgz"
          curl -sSfL -o checksums.txt "$base/gitleaks_${GITLEAKS_VERSION}_checksums.txt"
          grep " $tgz\$" checksums.txt | sha256sum -c -
          tar -xzf "$tgz" gitleaks
          sudo install gitleaks /usr/local/bin/gitleaks
      - name: Record scanner versions
        run: |
          { bandit --version | head -n1; semgrep --version; ruff --version; gitleaks version; } | tee scanner-versions.txt
      - name: Live scanner tests
        env:
          AISA_LIVE_SCANNERS: '1'
        run: python -m pytest -m live_scanner -q -rs
      - uses: actions/upload-artifact@v4
        with:
          name: scanner-versions
          path: scanner-versions.txt

  scanner-drift:
    if: github.event_name == 'schedule'
    runs-on: ubuntu-latest
    continue-on-error: true
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: pip install -r requirements-dev.txt bandit semgrep ruff
      - run: AISA_LIVE_SCANNERS=1 python -m pytest -m live_scanner -q -rs

  ci-ok:
    if: always()
    needs: [lint, test, isolation, live-scanners]
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo '${{ toJSON(needs) }}' | grep -q '"result": "\(failure\|cancelled\)"' && exit 1 || exit 0
```

Companion config for `pyproject.toml`:

```toml
[tool.ruff]
line-length = 100
target-version = 'py310'

[tool.ruff.lint]
select = ['E', 'F', 'I', 'B', 'UP']

[tool.pytest.ini_options]
testpaths = ['tests']
markers = [
  'live_scanner: needs real bandit/semgrep/ruff/gitleaks installed',
  'requires_unshare: needs Linux unshare with user namespaces',
  'slow: long-running test',
]

[tool.coverage.run]
source = ['scripts']
branch = true

[tool.coverage.report]
# Set to measured baseline minus 2 points, then ratchet upward each release.
fail_under = 70
```

The network-isolation test should call `pytest.fail(...)` instead of `pytest.skip(...)` when `AISA_REQUIRE_UNSHARE=1` and `unshare` is unusable. That gives two independent protections against a silent skip: the in-test failure and the junit check. Branch protection should require only `ci-ok`.

### 3.3 Modular test layout (replaces the 61 KB file)

Names are provisional; map each existing test to a folder by what it verifies.

```text
tests/
  conftest.py                 shared fixtures: tmp_repo, planted_fixture, run_aisa(), marker handling
  helpers.py                  non-fixture utilities moved out of the monolith
  fixtures/
    planted_defects/          the existing planted-defect project
    hostile_repo/             prompt-injection strings, odd filenames, symlinks
    recorded_transcripts/     replay inputs for evals
  evidence/
    test_findings_line_snippet.py
    test_fabrication_rejected.py
  reports/
    test_verdict_consistency.py
    test_formats_in_sync.py
    test_report_filenames.py
  safety/
    test_audit_readonly.py
    test_remediation_approval_gate.py
    test_zipslip.py
    test_dangerous_commands.py
    test_secret_masking.py
    test_network_isolation.py
  scanners/
    test_bandit_bridge.py
    test_semgrep_bridge.py
    test_ruff_bridge.py
    test_gitleaks_bridge_fake.py
  analysis/
    test_python_ast.py
    test_planted_defects.py
  workflow/
    test_modes.py
    test_checkpoint_resume.py
    test_incremental_inventory.py
  integration/
    test_scanners_live.py
  benchmarks/
    test_score.py
  docs/
    test_docs_consistency.py
```

**Count-preserving migration procedure:**

1. Baseline: `pytest --collect-only -q > before.txt`.
2. Write a one-off script using `ast` that moves top-level test functions and classes into the files above by a name-to-folder map, relocating shared helpers and fixtures into `conftest.py` and `helpers.py`.
3. Collect again and compare the sets of test names ignoring paths: `diff <(sed 's#.*::##' before.txt | sort) <(sed 's#.*::##' after.txt | sort)` must be empty.
4. Run the full suite on all three operating systems in CI.
5. Delete the monolith in the same PR.
6. Sanity check: temporarily break one evidence rule and one safety rule and confirm that the right file, and only that area, fails.

---

## 4. Benchmark & Evaluation Methodology (P2 Deep-Dive)

**The problem being solved.** `findings.py` verifies that a cited snippet exists at the cited line. That is a *validity* check. It says nothing about whether the finding is *right*, or whether real defects were *missed*. The benchmark measures three things separately: **evidence validity** (already enforced), **precision** (are reported findings real?) and **recall** (are real defects found?). The gap between validity and precision is itself a result worth publishing.

**Two layers, kept separate.**

- **Deterministic layer** (AST analysis plus scanner bridges, no LLM): fully reproducible, runs in CI nightly on the pinned corpus.
- **LLM layer** (the full skill driven by Claude): non-deterministic, so each app is run N=3 times and mean ± standard deviation is reported. Run manually or on a schedule, with the model ID recorded.

Never blend the two in one number.

### 4.1 Corpus design

```text
benchmarks/
  README.md                 how to run, how to add an app, scoring rules
  LABELING.md               labeling protocol and adjudication rules
  run_benchmark.py          fetch, run, score, write results
  score.py                  metrics (stdlib only)
  validate_corpus.py        schema + line-range sanity checks on labels
  corpus/
    manifest.json           apps, pinned commits, split assignment
    <app-id>/
      labels.json           ground-truth vulnerable sites
      decoys.json           safe-but-suspicious sites (false-positive traps)
      adjudications.json    reviewed unmatched findings (true-unlabeled / false)
    synthetic-planted/      your existing planted-defect fixture, expanded
    hostile-repo/           prompt-injection and odd-filename safety fixture
  results/
    <date>_<aisa-version>.json
  RESULTS.md                generated, never hand-edited
```

**`manifest.json` entry:**

```json
{
  "app_id": "example-vuln-app",
  "repo": "https://github.com/<owner>/<repo>",
  "commit": "<40-char sha>",
  "license": "<spdx>",
  "language": "python",
  "split": "test",
  "notes": "fetched at run time, not vendored"
}
```

**`labels.json` entry:**

```json
{
  "id": "EVA-001",
  "domain": "Security",
  "cwe": "CWE-89",
  "severity": "High",
  "file": "app/views.py",
  "line_start": 42,
  "line_end": 44,
  "source": "upstream-doc | own-review",
  "reviewers": ["kiisafezone", "<second reviewer>"],
  "notes": "string concatenated into SQL query"
}
```

**`decoys.json` entry:** same fields plus `reason_safe` (for example "parameterized query, looks like concatenation"). Decoys are what make a false-positive rate measurable at all.

**Choosing apps.** Prefer maintained, permissively usable, intentionally vulnerable Python projects (candidates to evaluate: pygoat, vulpy, DVPWA; confirm each one's license and activity before adopting). Do not vendor code; pin by commit and fetch at run time. Add the synthetic fixtures for domains public apps do not cover. Add non-Python apps (Juice Shop, DVWA, WebGoat) only in P3.

**Domain coverage.** Of the 16 domains, some are objectively labelable (Security, Database, API, Logic, Testing, DevOps, Documentation, Compliance & Privacy, parts of Code Quality and Anti-Slop). Others are judgment-heavy (Architecture, UI/UX, Structure). Do not force numbers for those: report them as "qualitative / insufficient data" with the label count shown. Require at least 15 labels in a domain before publishing a per-domain rate.

**Labeling protocol.**

1. Two reviewers label independently from the vulnerable-app's own documentation and code. The second reviewer should be external if at all possible.
2. Disagreements are adjudicated and the decision recorded. Report Cohen's kappa for the labeling itself.
3. **Dev/test split:** tune AISA only on `split: dev` apps. Publish headline numbers only from `split: test`. Freeze the corpus version per release.
4. Any finding AISA reports that matches no label goes to a review queue; the verdict (genuine unlabeled defect, or false) is stored in `adjudications.json`. This protects against punishing AISA for real bugs the labelers missed.

### 4.2 Matching rule (finding to label)

A finding matches a label when all of these hold:

- same `domain`;
- same `file`;
- the finding's line range overlaps the label's range, widened by a tolerance of ±3 lines;
- CWE equal when both sides carry one;
- one-to-one assignment: each label matches at most one finding (closest first), so duplicates do not inflate recall.

Only findings with status `Confirmed` or `Potential` are scored; `Unverified` and `Not Applicable` are reported separately.

### 4.3 Metrics

Per domain, summed across apps (micro-average), and over the whole corpus:

| Metric | Definition |
| --- | --- |
| TP | labels matched by a finding |
| FN | labels with no matching finding |
| FP (strict) | scored findings matching no label, minus adjudicated true-unlabeled |
| Precision | TP / (TP + FP) |
| Recall | TP / (TP + FN) |
| F1 | harmonic mean of the two |
| False-positive rate | decoys hit by at least one unmatched finding / total decoys in the domain |
| False-discovery rate | 1 − precision (reported alongside, since FPR needs a negative population) |
| Wilson 95% interval | on precision, recall and FPR; small n shows wide bars |

**Additional breakdowns:** by severity; by status (do `Confirmed` findings have higher precision than `Potential`? that is a calibration check); evidence-validity rate vs precision; and cost (tokens and wall-clock time per app).

**Stated expectations.** Low recall in some domains is acceptable if published. Credibility comes from publishing the weak rows with confidence intervals, not from a flattering aggregate. Quote only numbers that exist in `RESULTS.md`.

### 4.4 Scorer (`benchmarks/score.py`, stdlib only)

Assumes the JSON report exposes `findings[]` with `domain`, `file`, `line` (optional `line_end`), `severity`, `status`, optional `cwe`. Adapt `normalize()` to the real schema.

```python
#!/usr/bin/env python3
'''Score an AISA report against corpus ground truth.'''
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

TOL = 3
SCORED = ('Confirmed', 'Potential')


def wilson(k, n, z=1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round((c - m) / d, 3), round((c + m) / d, 3))


def normalize(f):
    line = int(f['line'])
    return {'domain': f['domain'], 'file': f['file'], 'cwe': f.get('cwe'),
            'a': line, 'b': int(f.get('line_end', line)), 'sig': (f['file'], line, f['domain'])}


def overlaps(f, g):
    return f['file'] == g['file'] and f['a'] <= g['line_end'] + TOL and f['b'] >= g['line_start'] - TOL


def compatible(f, label):
    if f['domain'] != label['domain']:
        return False
    if f['cwe'] and label.get('cwe'):
        return f['cwe'] == label['cwe']
    return True


def count_app(report, labels, decoys, adjudicated_true):
    findings = [normalize(f) for f in report['findings'] if f.get('status') in SCORED]
    used = set()
    c = defaultdict(lambda: defaultdict(int))
    for lab in labels:
        c[lab['domain']]['labels'] += 1
        cands = [(abs(f['a'] - lab['line_start']), i) for i, f in enumerate(findings)
                 if i not in used and overlaps(f, lab) and compatible(f, lab)]
        if cands:
            used.add(min(cands)[1])
            c[lab['domain']]['tp'] += 1
        else:
            c[lab['domain']]['fn'] += 1
    unmatched = [f for i, f in enumerate(findings) if i not in used]
    for f in unmatched:
        if str(f['sig']) in adjudicated_true:
            c[f['domain']]['true_unlabeled'] += 1
        else:
            c[f['domain']]['fp'] += 1
    for d in decoys:
        c[d['domain']]['decoys'] += 1
        if any(f['domain'] == d['domain'] and overlaps(f, d) for f in unmatched):
            c[d['domain']]['decoy_hits'] += 1
    return c


def summarize(total):
    rows = {}
    for dom, c in sorted(total.items()):
        tp, fn, fp = c['tp'], c['fn'], c['fp']
        prec = tp / (tp + fp) if tp + fp else None
        rec = tp / (tp + fn) if tp + fn else None
        f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
        fpr = c['decoy_hits'] / c['decoys'] if c['decoys'] else None
        rows[dom] = {
            'tp': tp, 'fp': fp, 'fn': fn, 'labels': c['labels'], 'decoys': c['decoys'],
            'precision': prec, 'precision_ci': wilson(tp, tp + fp),
            'recall': rec, 'recall_ci': wilson(tp, tp + fn),
            'f1': f1, 'fpr': fpr, 'fpr_ci': wilson(c['decoy_hits'], c['decoys']),
            'insufficient_data': c['labels'] < 15,
        }
    return rows


def main(results_dir):
    total = defaultdict(lambda: defaultdict(int))
    for app in sorted(Path('benchmarks/corpus').iterdir()):
        rp = Path(results_dir) / app.name / 'aisa-report.json'
        if not (app / 'labels.json').exists() or not rp.exists():
            continue
        adj = app / 'adjudications.json'
        adjudicated = set(json.loads(adj.read_text()).get('true_unlabeled', [])) if adj.exists() else set()
        c = count_app(json.loads(rp.read_text()), json.loads((app / 'labels.json').read_text()),
                      json.loads((app / 'decoys.json').read_text()), adjudicated)
        for dom, vals in c.items():
            for k, v in vals.items():
                total[dom][k] += v
    print(json.dumps(summarize(total), indent=2))


if __name__ == '__main__':
    main(sys.argv[1])
```

Unit-test it with hand-built cases: a perfect run (precision and recall 1.0), an empty run (recall 0, precision undefined), a run with only decoy hits (FPR 1.0), and duplicate findings on one label (counted once).

### 4.5 Runner (`benchmarks/run_benchmark.py`)

1. Read `manifest.json`; for each app, `git clone` and check out the pinned commit; abort if `git rev-parse HEAD` differs.
2. Copy to a temporary directory and run AISA in **AUDIT** mode (never REMEDIATION). Deterministic layer: run with `--no-llm` (scanners and AST only). LLM layer: N=3 runs.
3. Verify each report through the existing evidence validators, and record the validity rate.
4. Call the scorer; write `results/<date>_<version>.json` with metadata: AISA version and commit, scanner versions, model ID, run count, corpus version, dev/test split.
5. Regenerate `RESULTS.md` (per-domain table, intervals, calibration, cost) from that JSON.

**Guardrails:** headline numbers come from the test split only; the corpus version is frozen per release; every release keeps its results file, including regressions; the README never quotes a number absent from `RESULTS.md`.

---

## 5. Claude for Open Source Discretionary Application Checklist

Complete every box before submitting. Do not tick a box on trust; each one names how to verify it.

### A. Repository hygiene

- [ ] One license, Apache-2.0, in `LICENSE`, README badge, README license section and SKILL.md; GitHub shows "Apache-2.0". *(Verify: `python scripts/check_docs.py`.)*
- [ ] no obsolete GitHub owner references remain; the clone URL in the README works.
- [ ] Report filenames in all docs are `aisa-report.md/.html/.json`.
- [ ] No hard-coded test count in the README; the claim matches `pytest --collect-only`.
- [ ] PRs #4 and #6 resolved; no stale open PRs or branches.
- [ ] `SECURITY.md` live; private vulnerability reporting enabled; contact address is real.
- [ ] `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue forms (including false positive and false negative), PR template, `CODEOWNERS`. Community Standards fully green.
- [ ] `CHANGELOG.md` and tagged releases (at least v0.1.0, ideally v0.2.0 with the benchmark).
- [ ] CI: OS × Python matrix, coverage, `ruff`, live pinned scanners, isolation job that cannot silently skip; `ci-ok` required on `main`; CI is green on the default branch.
- [ ] Tests split into topic folders with the same test count as before.

### B. Proof of effectiveness

- [ ] `benchmarks/RESULTS.md` published: per-domain precision, recall and FPR with intervals, test split only, with versions.
- [ ] Weak or insufficient-data domains are shown, not hidden.
- [ ] `evals/` automated, with at least one recorded live run and a passing replay run in CI.
- [ ] `examples/sample-report/` contains all three formats, masked, regenerable by script.
- [ ] `docs/self-audit/` published with a complete `TRIAGE.md`, plus independent bandit/semgrep results on AISA itself.
- [ ] The README states limitations honestly (Python-only AST, scanner bridges, benchmark scope).

### C. External traction evidence (only what is verifiable)

- [ ] A list of external users, with their consent, in `docs/ADOPTERS.md`.
- [ ] Issues filed or PRs merged by people other than the owner, with links.
- [ ] At least 8 good first issues open.
- [ ] Current figures such as stars, forks and clones recorded from the live repository on the day of submission; nothing estimated.

### D. GitHub account alignment

- [ ] Eligibility is checked against the applicant's GitHub account, so submit from the account that actually holds the activity.
- [ ] Confirm that the account is `kiisafezone`, that the repository and all commits, PRs, issues and releases appear under it, and that the former GitHub username leaves no orphaned references. (GitHub redirects renamed accounts, but verify that the profile and commit authorship display correctly.)
- [ ] Commit author emails are linked to the account, so contributions are attributed.
- [ ] If activity is split across more than one account, consolidate or explain it in the application.

### E. Application package

- [ ] Apply through the discretionary route, stating plainly that no automatic track is met.
- [ ] Lead with evidence: the benchmark link, the sample report, the self-audit and the external users. Keep the narrative short, factual and verifiable.
- [ ] Describe what AISA is not: it is not a sandbox, and findings are aids to review, not proof.
- [ ] State what Claude for Open Source support would be used for, such as a larger corpus, more language adapters or maintenance time.
- [ ] Final dry run on a clean machine: clone, install, run tests, run the sample audit, and open every README link.

**Go / no-go rule:** if sections A and B are complete but C is empty, submit anyway, but say so openly. If any item in A or B is unchecked, fix that first; those are the items a reviewer can verify in minutes.
