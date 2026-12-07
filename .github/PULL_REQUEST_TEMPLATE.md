## Summary

Describe the change and the problem it solves.

## Change type

- [ ] Bug fix
- [ ] Feature
- [ ] Documentation
- [ ] Refactor / maintenance
- [ ] Security

## Evidence and validation

List the exact checks you ran and their results. Do not report checks as passing unless they were run.

- [ ] `python -m compileall -q scripts tests`
- [ ] `python scripts/check_docs.py`
- [ ] `python -m unittest discover -s tests -v`

Checks not run and why:

## AISA guarantees

- [ ] AUDIT remains read-only.
- [ ] Scanner output is not promoted to Confirmed without supporting evidence.
- [ ] File paths, line numbers, snippets, execution results, and coverage are not fabricated.
- [ ] REMEDIATION remains explicitly approval-gated and isolated from the original checkout.
- [ ] Secrets and private user data are not exposed.

Explain any impact on these guarantees, or write "No impact" with a brief reason:

## Documentation and compatibility

Describe documentation updates, report/schema compatibility effects, new assumptions, or known limitations.

## Related issue / finding

Closes:

Related finding IDs:

## Review checklist

- [ ] The diff contains only changes relevant to this pull request.
- [ ] Tests were added or updated where behavior changed.
- [ ] No credentials, secrets, or proprietary user data are included.
