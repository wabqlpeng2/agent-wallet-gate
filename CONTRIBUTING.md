# Contributing

Thanks for your interest. This is a small, zero-dependency project; please
keep it that way.

## Ground rules

- **Standard library only.** No new runtime dependencies.
- **Read-only forever.** No signing, broadcasting, key handling, or
  `eth_send*` calls, in code or in tests.
- **Fail closed.** Any change that can turn an unverifiable check into `GO`
  will not be merged. When in doubt, add an `INCOMPLETE`/`CAUTION` finding.
- **No fabricated claims.** Documentation must not overstate what a check
  proves. Heuristics are labelled heuristics.

## Development

```bash
python -m unittest discover -s tests -v
```

Tests must run fully offline. Inject a fake transport (see
`tests/test_gate.py`) instead of calling a live RPC.

## Pull requests

- Add or update tests for behaviour changes, especially policy-table and
  verdict changes.
- If you add a dangerous-method entry, explain in the PR why it is `BLOCK`
  vs `CAUTION` for an autonomous agent wallet.
- Keep the JSON report backward compatible within a schema version; bump
  `schema_version` for breaking changes and note it in `CHANGELOG.md`.
