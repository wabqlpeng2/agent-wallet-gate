# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Added

- Initial release.
- `check` command: fail-closed preflight of one BSC/EVM contract call with
  `GO` / `CAUTION` / `INCOMPLETE` / `BLOCK` verdicts, human and JSON reports,
  and scriptable exit codes.
- Value gate (default `--max-value-wei 0`), dangerous-method policy tables,
  address validation, `eth_getCode` presence check, PUSH-aware bytecode
  opcode scan (`DELEGATECALL` / `SELFDESTRUCT` / `CALLCODE`), selector
  presence check, EIP-1967 proxy detection with implementation scan,
  ERC-165 / ERC-20-like / `owner()` probes, exact-call `eth_call` simulation,
  and gas estimation with a caution threshold.
- `selector` and `selectors` offline commands.
- Pure-Python Keccak-256 (original Keccak padding) and minimal ABI encoder;
  zero runtime dependencies, Python 3.10+.
- Offline `unittest` suite using an injectable fake RPC transport.
