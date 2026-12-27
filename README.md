# agent-wallet-gate

A read-only, zero-dependency Python CLI that preflights a BSC/EVM contract
call **before** an AI agent signs it.

It never signs, never sends a transaction, and never asks for a private key,
seed phrase, or API key. It answers one question: *does this exact call look
like what the agent was told it is?*

> **Status:** this is a new, small project (v0.1.0). It is a static/dynamic
> preflight, **not a contract audit and not a guarantee of safety**. A `GO`
> verdict means "every check this tool knows how to run actually ran and
> passed" — nothing more.

## Why this exists (threat model)

AI agents are increasingly given wallets and told to do things like "mint the
free NFT at this contract". The failure modes are mundane and expensive:

- A post says "free mint", but the call the agent is about to sign carries
  native currency (`value > 0`), or the free quota is per-wallet and already
  used, so the same call is now paid.
- The "mint" function is actually `approve` / `setApprovalForAll` with a
  friendly label in the UI or prompt, handing a spender control of the
  wallet's tokens or NFTs.
- The contract is an upgradeable proxy, so the logic that was checked today
  can be swapped tomorrow.
- The RPC endpoint is down or lying by omission, and a naive checker treats
  "no answer" as "no problem".
- The call would simply revert (mint closed, wrong phase, not allowlisted),
  burning gas for nothing.

A deterministic, fail-closed gate between the model and the signer catches
the mechanical subset of these before any signature exists. It complements —
does not replace — contract audits, allowlists, spending limits, and human
approval for anything valuable.

## What it checks

- **Address format** for contract and sender (checksum-agnostic; zero address
  is blocked).
- **Value gate:** by default `--max-value-wei 0`, so any call carrying native
  currency is `BLOCK`. Raise the cap explicitly for paid calls; non-zero
  value within the cap is still `CAUTION`.
- **Dangerous methods:** `approve`, `setApprovalForAll`, `transferFrom`,
  `upgradeTo`, `transferOwnership`, `initialize`, `multicall`, … are
  `BLOCK`; `withdraw`, `pause`, `blacklist`, `setFee`, paid `mint`, … are
  `CAUTION`. Name heuristics and a known-selector table back this up
  (`agent-wallet-gate selectors` prints the full policy).
- **Contract exists:** `eth_getCode` must return non-empty bytecode.
- **Bytecode scan:** linear opcode walk that skips `PUSH` immediates (so
  `0xf4`/`0xff` bytes inside push data are not false positives), flagging
  `DELEGATECALL`, `SELFDESTRUCT`, and legacy `CALLCODE`; also checks the
  method selector appears in the bytecode.
- **Proxy detection:** EIP-1967 implementation/admin/beacon storage slots;
  if a proxy is found, the implementation bytecode is scanned too.
- **Interface/owner probes:** ERC-165 `supportsInterface` for ERC-721 /
  ERC-1155 / ERC-165, ERC-20-like `totalSupply()` + `decimals()` probes, and
  an `owner()` probe.
- **Exact-call simulation:** `eth_call` with the real calldata, value, and
  `--from` sender. A revert is `BLOCK` — signing would very likely fail
  on-chain.
- **Gas estimate:** `eth_estimateGas` after a successful simulation, with a
  `--max-gas` caution threshold.

Function selectors are computed with a pure-Python Keccak-256 implementation
(original Keccak padding, not NIST SHA3) verified against known vectors such
as `transfer(address,uint256) = 0xa9059cbb`. The whole tool is Python 3.10+
standard library only.

## Verdicts (fail-closed)

| Verdict      | Exit code | Meaning                                                        |
|--------------|-----------|----------------------------------------------------------------|
| `GO`         | 0         | Every check ran and passed. Still not an audit.                |
| `CAUTION`    | 1         | Checks ran; a human/agent policy should review the findings.   |
| `INCOMPLETE` | 3         | Some check could not run (RPC down, offline, no `--from`). Treat as do-not-sign. |
| `BLOCK`      | 4         | Do not sign: paid value over cap, dangerous method, no code, or simulation reverted. |

`GO` is impossible in offline mode and impossible without `--from` (no
simulation, no blessing). RPC transport failures produce `INCOMPLETE`, never
`GO`.

## Install

```bash
git clone https://github.com/wabqlpeng2/agent-wallet-gate.git
cd agent-wallet-gate
pip install .            # provides the `agent-wallet-gate` command
# or run without installing:
python -m agent_wallet_gate --help
```

## Usage

Preflight a free mint on BSC (read-only RPC calls only):

```bash
agent-wallet-gate check \
  --rpc https://bsc-dataseed.binance.org/ \
  --contract 0xYourContractAddress \
  --method "mint(uint256)" \
  --args 1 \
  --value-wei 0 \
  --from 0xYourAgentWalletAddress
```

Machine-readable report for an agent loop:

```bash
agent-wallet-gate check --rpc <url> --contract 0x... \
  --method "claim()" --from 0x... --json
echo "exit code: $?"   # branch on this; only 0 means GO
```

Offline policy check (no RPC; verdict can be `BLOCK`/`CAUTION`/`INCOMPLETE`,
never `GO`):

```bash
$ python -m agent_wallet_gate check --offline \
    --contract 0x1111111111111111111111111111111111111111 \
    --method "mint(uint256)" --args 1 \
    --value-wei 1000000000000000 \
    --from 0x2222222222222222222222222222222222222222
Verdict : BLOCK
Contract: 0x1111111111111111111111111111111111111111
Method  : mint(uint256)  selector 0xa0712d68
Value   : 1000000000000000 wei (max allowed 0)
From    : 0x2222222222222222222222222222222222222222
Calldata: 0xa0712d680000000000000000000000000000000000000000000000000000000000000001

Findings:
  [BLOCK   ] value 1000000000000000 wei exceeds --max-value-wei 0; refusing to bless a paid call
  [CAUTION ] mint() with non-zero value is a paid mint, not a free mint
  [INCOMPLETE] offline mode: no on-chain checks were run, so this cannot be a GO

Do not sign this call.
```

Other commands:

```bash
agent-wallet-gate selector "transfer(address,uint256)"   # 0xa9059cbb
agent-wallet-gate selectors                               # policy tables
```

Arguments: repeat `--args` or comma-separate simple values; use
`--args-json '[1, "0x..."]'` for arrays/strings. Supported ABI types:
integers, `address`, `bool`, `bytesN`, `bytes`, `string`, and arrays of
static types. Tuple types are rejected rather than encoded incorrectly.

A sample JSON report lives in [`examples/sample-report.json`](examples/sample-report.json).

## Library use

```python
from agent_wallet_gate import run_check
from agent_wallet_gate.rpc import HttpRpcTransport

report = run_check(
    contract="0x...",
    method="mint(uint256)",
    args=[1],
    value_wei=0,
    from_address="0x...",
    transport=HttpRpcTransport("https://bsc-dataseed.binance.org/"),
)
if report.verdict != "GO":
    raise SystemExit(f"refusing to sign: {report.verdict}")
```

The transport is injectable — any callable `(method, params) -> result`
raising `agent_wallet_gate.rpc.RpcError` works — which is how the test suite
runs fully offline against an in-process fake.

## Limitations

- A preflight sees one call at one block. State can change between check and
  inclusion (price, phase, allowlist, proxy upgrade).
- Selector-presence and opcode scans are heuristics: diamonds, fallback
  routers, and unreachable bytecode can mislead them in either direction.
  Findings from these scans are `CAUTION`, not proof.
- It does not decode what a contract will *do* with an approval-free call
  (e.g. a mint that records a claim against your address), does not verify
  off-chain claims ("free", "official", "audited"), and does not check
  token/NFT legitimacy or resale value.
- Simulation uses `eth_call` at `latest`; it cannot model mempool ordering,
  MEV, or contracts that behave differently for `eth_call` than for a real
  transaction.
- One RPC endpoint is one point of view. For high-value calls, cross-check
  with a second provider.

## Development

```bash
python -m unittest discover -s tests -v   # fully offline
```

## 中文简介

`agent-wallet-gate` 是一个只读、零依赖的 Python 命令行工具：在 AI 智能体
用钱包签名之前，先对 BSC/EVM 合约调用做一次预检。它永不签名、永不发交易、
永不索取私钥。默认规则是「免费调用」——只要调用携带原生币（`value > 0`）
就直接 `BLOCK`；`approve`、`setApprovalForAll`、代理升级等危险方法同样拦截；
还会检查合约是否有代码、是否为 EIP-1967 代理、字节码中是否有
`DELEGATECALL`/`SELFDESTRUCT`，并用 `eth_call` 模拟真实调用、估算 Gas。
查不了就报 `INCOMPLETE`，绝不蒙混成 `GO`（fail-closed）。这是一个新项目，
预检不等于审计，也不构成安全保证。

## License

MIT — see [LICENSE](LICENSE).
