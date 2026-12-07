# Security Policy

AISA (Advanced Intelligent Source-code Auditor) analyzes source code that may be
untrusted. Security reports are taken seriously and should be handled privately.

## Supported Versions

| Version | Supported |
| --- | --- |
| Latest 0.x release | Yes |
| Older releases | No; please upgrade first. |

## Reporting a Vulnerability

**Please do not open a public issue for a vulnerability.**

Use GitHub's private vulnerability reporting:
https://github.com/kiisafezone/aisa-OopsAllBugs/security/advisories/new

The repository owner must enable private vulnerability reporting in the repository
settings for this channel to accept reports. If the private reporting page is not
available, contact the maintainer through the GitHub profile:
https://github.com/kiisafezone

Include the AISA version or commit, operating system and Python version, the mode
(AUDIT / REMEDIATION / VALIDATION), steps to reproduce, and the security impact.
Use a minimal reproducer. Do not include real secrets or proprietary source code.

### Response targets

| Stage | Target |
| --- | --- |
| Acknowledgement | 3 business days |
| Triage and severity | 7 days |
| Fix for Critical / High | 14 days |
| Fix for Medium / Low | 30–90 days |
| Coordinated disclosure | Up to 90 days from report, sooner once fixed |

Reporters will be credited in the security advisory and CHANGELOG unless they
prefer otherwise.

## Threat Model

AISA treats the audited repository, archive, or uploaded file as **untrusted input**.

### Guarantees covered by tests

- AUDIT mode is read-only and must not modify the audited project.
- REMEDIATION changes require explicit user approval.
- Archive extraction rejects zip-slip path traversal and unsafe paths.
- Dangerous shell commands are refused.
- Secrets are masked in reports and generated outputs.
- Fabricated source locations and snippets are rejected.
- Reports whose verdict contradicts the findings are refused.

### Non-guarantees

- AISA is not a sandbox. It does not fully isolate third-party scanners such as
  bandit, semgrep, ruff, or gitleaks, which may parse hostile files.
- Content inside an audited repository may contain prompt-injection instructions.
  AISA treats repository content as data, but this cannot be guaranteed against
  every model failure. Review outputs and proposed actions.
- Findings are aids to review, not proof. A clean report is not a security
  certification.

## In Scope

- Bypasses of read-only AUDIT mode or the REMEDIATION approval gate
- Path traversal or arbitrary file access through archive or path handling
- Command or argument injection in scanner bridges or subprocess calls
- Secret leakage in reports, logs, checkpoints, or intermediate JSON
- Evidence-rule bypasses that permit fabricated findings into a report
- Network-isolation bypasses where isolation is advertised

## Out of Scope

- Vulnerabilities in third-party scanners (report these upstream)
- Findings or false positives in audited projects (use the normal issue templates)
- Social engineering, physical attacks, or denial of service by extremely large
  inputs; resource-limit suggestions are welcome as normal issues

## Safe Usage Guidance

For untrusted repositories, run AISA in a disposable container or virtual machine
without credentials or sensitive host directories mounted. Review the report and
any proposed remediation before approving changes.
