# Security policy

## Scope

`agent-wallet-gate` is a read-only preflight tool. By design it has no code
path that signs, broadcasts, or handles private keys, seed phrases, or API
keys. If you find one, that is a critical bug — please report it.

Reports that are especially valuable:

- A call that receives `GO` while violating the documented policy (non-zero
  value over the cap, a blocked method, a reverted simulation, an RPC failure
  treated as success).
- Selector/Keccak or ABI-encoding errors that make the simulated calldata
  differ from what a signer would send.
- Any way the tool could be made to emit `GO` without all checks running
  (fail-open behaviour).

Known limitations (documented in the README) — heuristic bytecode scans,
single-block simulation, one RPC point of view, no off-chain claim
verification — are not vulnerabilities by themselves, but concrete bypasses
built on them are welcome reports.

## Reporting

Please open a GitHub issue with a minimal reproduction (contract address,
method signature, arguments, value, and the report output). Do not include
private keys, seed phrases, or API keys in a report — none are needed to
reproduce a preflight issue. There is no bug-bounty program; this is a small
volunteer-maintained project, and fixes are best-effort.

## Supported versions

Only the latest release is supported.
