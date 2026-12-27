"""Core preflight checks.

Design rule: **fail closed**.  A ``GO`` verdict requires every check to have
actually run and passed.  Anything that could not be verified -- RPC down,
simulation not run because no ``--from`` was given, offline mode -- yields
``INCOMPLETE`` (or worse), never ``GO``.  See README "Verdicts".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .abi import AbiError, Signature, encode_calldata, is_address, parse_signature
from .keccak import keccak256
from .rpc import RpcError, Transport

# ---------------------------------------------------------------------------
# Policy tables
# ---------------------------------------------------------------------------

#: Methods that hand over assets, approvals, or control of a contract.
#: An autonomous agent should never sign these from a "free mint" prompt.
BLOCK_METHODS: dict[str, str] = {
    "approve": "grants a spender an allowance over tokens",
    "increaseAllowance": "increases a spender allowance",
    "setApprovalForAll": "grants an operator control over all NFTs in a collection",
    "transferFrom": "moves tokens/NFTs between accounts",
    "safeTransferFrom": "moves NFTs between accounts",
    "upgradeTo": "upgrades a proxy implementation",
    "upgradeToAndCall": "upgrades a proxy implementation and calls it",
    "setImplementation": "changes a proxy implementation",
    "delegatecall": "executes foreign code in this contract's context",
    "selfdestruct": "destroys the contract",
    "setOwner": "changes contract ownership",
    "transferOwnership": "transfers contract ownership",
    "renounceOwnership": "renounces contract ownership",
    "grantRole": "grants a privileged role",
    "initialize": "initializes a (proxy) contract; a classic takeover vector",
    "execute": "generic execution entry point; payload is opaque to this gate",
    "multicall": "batches calls; inner calls are opaque to this gate",
}

#: Methods that are legitimate for an owner/operator but are red flags when
#: an agent is told a call is a harmless free mint/claim.
CAUTION_METHODS: dict[str, str] = {
    "withdraw": "withdraws funds from the contract",
    "withdrawAll": "withdraws all funds from the contract",
    "pause": "pauses the contract",
    "unpause": "unpauses the contract",
    "blacklist": "blacklists an address",
    "setBlacklist": "changes the blacklist",
    "addToBlacklist": "blacklists an address",
    "setFee": "changes a fee parameter",
    "setFees": "changes fee parameters",
    "setTax": "changes a tax parameter",
    "setPrice": "changes a price parameter",
    "setMintPrice": "changes the mint price",
    "burn": "burns tokens",
    "transfer": "transfers tokens",
    "mint": "mints new tokens; verify the price and per-wallet limit off-chain",
    "swapExactETHForTokens": "swaps native currency for tokens",
    "swapExactTokensForETH": "swaps tokens for native currency",
    "swapExactTokensForTokens": "swaps tokens for tokens",
}

# Substring heuristics for names not in the tables above, checked in order.
_NAME_HEURISTICS: tuple[tuple[str, str, str], ...] = (
    ("delegatecall", "block", "name suggests delegatecall execution"),
    ("selfdestruct", "block", "name suggests contract destruction"),
    ("upgrade", "block", "name suggests a proxy/implementation upgrade"),
    ("approvalforall", "block", "name suggests blanket NFT approval"),
    ("blacklist", "caution", "name suggests blacklist administration"),
    ("setfee", "caution", "name suggests fee administration"),
    ("settax", "caution", "name suggests tax administration"),
    ("withdraw", "caution", "name suggests withdrawing funds"),
    ("pause", "caution", "name suggests pausing/unpausing"),
    ("setowner", "block", "name suggests changing ownership"),
    ("owner", "caution", "name references contract ownership"),
)

#: Well-known dangerous selectors, checked even if the supplied signature
#: uses an unusual spelling that still collides with one of these.
KNOWN_DANGEROUS_SELECTORS: dict[str, str] = {
    "0x095ea7b3": "approve(address,uint256)",
    "0xa22cb465": "setApprovalForAll(address,bool)",
    "0x23b872dd": "transferFrom(address,address,uint256)",
    "0x42842e0e": "safeTransferFrom(address,address,uint256)",
    "0xb61d27f6": "execute(address,uint256,bytes)",
    "0x3659cfe6": "upgradeTo(address)",
    "0x4f1ef286": "upgradeToAndCall(address,bytes)",
    "0xf2fde38b": "transferOwnership(address)",
    "0x715018a6": "renounceOwnership()",
    "0x8456cb59": "pause()",
    "0x3f4ba83a": "unpause()",
    "0x2e1a7d4d": "withdraw(uint256)",
    "0x51cff8d9": "withdraw(address)",
    "0xa9059cbb": "transfer(address,uint256)",
}

ERC165_INTERFACE_ID = "01ffc9a7"
KNOWN_INTERFACES = {
    "ERC-721": "80ac58cd",
    "ERC-1155": "d9b67a26",
    "ERC-165": ERC165_INTERFACE_ID,
}


def _eip1967_slot(label: bytes) -> str:
    value = int.from_bytes(keccak256(label), "big") - 1
    return "0x" + value.to_bytes(32, "big").hex()


EIP1967_SLOTS = {
    "implementation": _eip1967_slot(b"eip1967.proxy.implementation"),
    "admin": _eip1967_slot(b"eip1967.proxy.admin"),
    "beacon": _eip1967_slot(b"eip1967.proxy.beacon"),
}

ZERO_ADDRESS = "0x" + "0" * 40
VERDICT_EXIT_CODES = {"GO": 0, "CAUTION": 1, "INCOMPLETE": 3, "BLOCK": 4}


# ---------------------------------------------------------------------------
# Report model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    level: str  # info | caution | block | incomplete
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"level": self.level, "code": self.code, "message": self.message}


@dataclass
class Report:
    contract: str
    method: str
    selector: str
    calldata: str
    value_wei: int
    max_value_wei: int
    from_address: str | None = None
    chain_id: int | None = None
    findings: list[Finding] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)

    def add(self, level: str, code: str, message: str) -> None:
        self.findings.append(Finding(level, code, message))

    @property
    def verdict(self) -> str:
        levels = {f.level for f in self.findings}
        if "block" in levels:
            return "BLOCK"
        if "incomplete" in levels:
            return "INCOMPLETE"
        if "caution" in levels:
            return "CAUTION"
        return "GO"

    @property
    def exit_code(self) -> int:
        return VERDICT_EXIT_CODES[self.verdict]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "tool": "agent-wallet-gate",
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "contract": self.contract,
            "from": self.from_address,
            "method": self.method,
            "selector": self.selector,
            "calldata": self.calldata,
            "value_wei": str(self.value_wei),
            "max_value_wei": str(self.max_value_wei),
            "chain_id": self.chain_id,
            "checks": self.checks,
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Bytecode helpers
# ---------------------------------------------------------------------------

def walk_opcodes(code: bytes) -> dict[int, int]:
    """Count opcodes with a linear walk that skips PUSH immediates.

    This avoids the classic false positive of finding ``0xf4``/``0xff`` bytes
    inside PUSH data or embedded metadata.  It is still a linear scan:
    unreachable bytes after a terminator can be miscounted, which is why
    opcode findings are CAUTION, never BLOCK, on their own.
    """
    counts: dict[int, int] = {}
    index = 0
    while index < len(code):
        opcode = code[index]
        counts[opcode] = counts.get(opcode, 0) + 1
        index += 1
        if 0x60 <= opcode <= 0x7F:  # PUSH1..PUSH32
            index += opcode - 0x5F
    return counts


def _parse_hex_bytes(result: Any) -> bytes | None:
    if not isinstance(result, str):
        return None
    text = result.strip().lower()
    if text == "0x":
        return b""
    if not text.startswith("0x") or len(text) % 2:
        return None
    try:
        return bytes.fromhex(text[2:])
    except ValueError:
        return None


def _parse_hex_int(result: Any) -> int | None:
    if isinstance(result, int):
        return result
    if isinstance(result, str):
        try:
            return int(result, 16)
        except ValueError:
            return None
    return None


def _word_address(word: bytes | None) -> str | None:
    if not word or len(word) < 20:
        return None
    address = "0x" + word[-20:].hex()
    return None if address == ZERO_ADDRESS else address


# ---------------------------------------------------------------------------
# Offline checks
# ---------------------------------------------------------------------------

def _offline_checks(report: Report, signature: Signature) -> None:
    if not is_address(report.contract):
        report.add("block", "invalid_contract_address",
                   f"contract address is not a valid EVM address: {report.contract!r}")
    elif report.contract.lower() == ZERO_ADDRESS:
        report.add("block", "zero_contract_address",
                   "contract address is the zero address")

    if report.from_address is not None:
        if not is_address(report.from_address):
            report.add("block", "invalid_from_address",
                       f"--from is not a valid EVM address: {report.from_address!r}")
        elif report.from_address.lower() == ZERO_ADDRESS:
            report.add("block", "zero_from_address",
                       "--from is the zero address; simulation would be meaningless")

    # Value gate: the single most important rule for a "free mint" agent.
    if report.value_wei < 0:
        report.add("block", "negative_value", "value-wei must not be negative")
    elif report.value_wei > report.max_value_wei:
        report.add(
            "block", "value_above_max",
            f"value {report.value_wei} wei exceeds --max-value-wei "
            f"{report.max_value_wei}; refusing to bless a paid call",
        )
    elif report.value_wei > 0:
        report.add(
            "caution", "nonzero_value",
            f"call carries {report.value_wei} wei of native currency",
        )
    else:
        report.add("info", "zero_value", "call carries no native currency")

    if signature.name == "mint" and report.value_wei > 0:
        report.add(
            "caution", "paid_mint",
            "mint() with non-zero value is a paid mint, not a free mint",
        )

    # Dangerous-method policy.
    name = signature.name
    if name in BLOCK_METHODS:
        report.add("block", "dangerous_method",
                   f"{name}() {BLOCK_METHODS[name]}")
    elif name in CAUTION_METHODS:
        # mint() at zero value is the intended use case; keep it informational
        # unless it also carries value (handled above).
        if name == "mint" and report.value_wei == 0:
            report.add("info", "mint_method", CAUTION_METHODS[name])
        elif name == "mint":
            pass  # already reported as paid_mint above
        else:
            report.add("caution", "sensitive_method",
                       f"{name}() {CAUTION_METHODS[name]}")
    else:
        lowered = name.lower()
        for needle, level, message in _NAME_HEURISTICS:
            if needle in lowered:
                report.add(level, "suspicious_method_name",
                           f"{name}(): {message}")
                break

    known = KNOWN_DANGEROUS_SELECTORS.get(signature.selector_hex)
    if known and known != signature.canonical:
        report.add("block", "dangerous_selector_collision",
                   f"selector {signature.selector_hex} is the well-known "
                   f"dangerous function {known}")


# ---------------------------------------------------------------------------
# Online checks
# ---------------------------------------------------------------------------

class _Online:
    """Stateful helper so a dead RPC fails closed exactly once."""

    def __init__(self, report: Report, transport: Transport):
        self.report = report
        self.transport = transport
        self.dead = False

    def call(self, method: str, params: list) -> Any:
        """Return the RPC result, or raise RpcError (reverts included)."""
        if self.dead:
            raise RpcError("RPC unavailable; earlier request failed",
                           transport=True)
        try:
            return self.transport(method, params)
        except RpcError as exc:
            if exc.transport:
                self.dead = True
                self.report.add(
                    "incomplete", "rpc_unreachable",
                    f"{method} failed at transport level ({exc}); "
                    "on-chain checks could not be completed",
                )
            raise

    def eth_call(self, to: str, data: bytes,
                 from_address: str | None = None,
                 value_wei: int = 0) -> bytes | None:
        tx: dict[str, str] = {"to": to, "data": "0x" + data.hex()}
        if from_address:
            tx["from"] = from_address
        if value_wei:
            tx["value"] = hex(value_wei)
        result = self.call("eth_call", [tx, "latest"])
        return _parse_hex_bytes(result)


def _scan_code(report: Report, code: bytes, signature: Signature,
               *, label: str) -> None:
    counts = walk_opcodes(code)
    report.checks[f"{label}_code_size_bytes"] = len(code)
    report.checks[f"{label}_opcodes"] = {
        "DELEGATECALL": counts.get(0xF4, 0),
        "SELFDESTRUCT": counts.get(0xFF, 0),
        "CALL": counts.get(0xF1, 0),
        "CALLCODE": counts.get(0xF2, 0),
        "CREATE2": counts.get(0xF5, 0),
    }
    if counts.get(0xF4):
        report.add("caution", "delegatecall_opcode",
                   f"{label} bytecode contains DELEGATECALL; logic may live "
                   "in another contract and can change behaviour")
    if counts.get(0xFF):
        report.add("caution", "selfdestruct_opcode",
                   f"{label} bytecode contains SELFDESTRUCT")
    if counts.get(0xF2):
        report.add("caution", "callcode_opcode",
                   f"{label} bytecode contains the legacy CALLCODE opcode")

    found = signature.selector in code
    report.checks[f"{label}_selector_present"] = found
    if found:
        report.add("info", "selector_present",
                   f"selector {signature.selector_hex} appears in {label} bytecode")
    else:
        report.add("caution", "selector_not_found",
                   f"selector {signature.selector_hex} not found in {label} "
                   "bytecode; the call may hit a fallback/proxy or revert")


def _probe_interfaces(online: _Online, contract: str) -> None:
    report = online.report
    interfaces: dict[str, bool | None] = {}
    supports_selector = parse_signature("supportsInterface(bytes4)").selector
    for label, interface_id in KNOWN_INTERFACES.items():
        data = supports_selector + bytes.fromhex(interface_id).ljust(32, b"\x00")
        try:
            result = online.eth_call(contract, data)
        except RpcError as exc:
            if exc.transport:
                interfaces[label] = None
                break
            interfaces[label] = False  # reverted: no ERC-165 support
            continue
        interfaces[label] = bool(result and int.from_bytes(result[-32:], "big"))
    report.checks["erc165_interfaces"] = interfaces
    detected = [name for name, ok in interfaces.items() if ok]
    if detected:
        report.add("info", "interfaces_detected",
                   "ERC-165 reports support for: " + ", ".join(detected))

    # ERC-20 has no ERC-165 id; probe the two cheapest view functions.
    erc20: dict[str, bool] = {}
    for probe in ("totalSupply()", "decimals()"):
        try:
            result = online.eth_call(contract, parse_signature(probe).selector)
            erc20[probe] = bool(result and len(result) >= 32)
        except RpcError as exc:
            if exc.transport:
                break
            erc20[probe] = False
    if erc20:
        report.checks["erc20_probes"] = erc20
        if all(erc20.values()) and len(erc20) == 2:
            report.add("info", "erc20_like",
                       "totalSupply() and decimals() both respond (ERC-20-like)")


def _probe_owner(online: _Online, contract: str) -> None:
    report = online.report
    try:
        result = online.eth_call(contract, parse_signature("owner()").selector)
    except RpcError as exc:
        if not exc.transport:
            report.checks["owner"] = None
            report.add("info", "no_owner_function",
                       "owner() reverted or is absent")
        return
    owner = _word_address(result)
    report.checks["owner"] = owner
    if owner:
        report.add("info", "owner_detected",
                   f"owner() returns {owner}; a single key may control this contract")


def _online_checks(report: Report, signature: Signature,
                   transport: Transport, *, max_gas: int) -> None:
    online = _Online(report, transport)
    contract = report.contract.lower()

    try:
        chain_id = _parse_hex_int(online.call("eth_chainId", []))
        report.chain_id = chain_id
        report.checks["chain_id"] = chain_id
    except RpcError as exc:
        if not exc.transport:
            report.add("incomplete", "chain_id_failed",
                       f"eth_chainId failed: {exc}")
        # Transport failure was already recorded as INCOMPLETE.

    # Contract code.
    code: bytes | None = None
    try:
        code = _parse_hex_bytes(online.call("eth_getCode", [contract, "latest"]))
    except RpcError as exc:
        if not exc.transport:
            report.add("incomplete", "getcode_failed",
                       f"eth_getCode failed: {exc}")
    if code is not None:
        report.checks["has_code"] = bool(code)
        if not code:
            report.add("block", "no_code",
                       "no contract code at this address (EOA or wrong chain?)")
            return
        _scan_code(report, code, signature, label="contract")

    if online.dead:
        return

    # EIP-1967 proxy slots.
    proxy: dict[str, str | None] = {}
    for slot_name, slot in EIP1967_SLOTS.items():
        try:
            word = _parse_hex_bytes(
                online.call("eth_getStorageAt", [contract, slot, "latest"]))
        except RpcError as exc:
            if not exc.transport:
                report.add("incomplete", "storage_read_failed",
                           f"eth_getStorageAt ({slot_name}) failed: {exc}")
            break
        proxy[slot_name] = _word_address(word)
    report.checks["eip1967"] = proxy
    implementation = proxy.get("implementation")
    if implementation or proxy.get("beacon"):
        target = implementation or proxy.get("beacon")
        report.add("caution", "proxy_detected",
                   f"EIP-1967 proxy detected (implementation/beacon: {target}); "
                   "the logic contract can be upgraded after you check it")
    if implementation and not online.dead:
        try:
            impl_code = _parse_hex_bytes(
                online.call("eth_getCode", [implementation, "latest"]))
        except RpcError as exc:
            impl_code = None
            if not exc.transport:
                report.add("incomplete", "implementation_getcode_failed",
                           f"eth_getCode for implementation failed: {exc}")
        if impl_code:
            _scan_code(report, impl_code, signature, label="implementation")
        elif impl_code is not None:
            report.add("caution", "implementation_no_code",
                       "proxy implementation address has no code")

    if online.dead:
        return

    _probe_interfaces(online, contract)
    if not online.dead:
        _probe_owner(online, contract)
    if online.dead:
        return

    # Exact-call simulation: the closest read-only proxy for "would this
    # transaction revert right now?".
    if not report.from_address:
        report.checks["simulation"] = "skipped_no_from"
        report.add("incomplete", "simulation_skipped",
                   "no --from given, so the exact call was not simulated; "
                   "a GO verdict requires simulation")
        return

    calldata = bytes.fromhex(report.calldata[2:])
    try:
        result = online.eth_call(
            contract, calldata,
            from_address=report.from_address.lower(),
            value_wei=report.value_wei,
        )
    except RpcError as exc:
        if exc.transport:
            report.checks["simulation"] = "rpc_error"
            return
        report.checks["simulation"] = "reverted"
        report.add("block", "simulation_reverted",
                   f"eth_call simulation reverted ({exc}); signing now would "
                   "very likely fail on-chain")
        return
    report.checks["simulation"] = "succeeded"
    report.checks["simulation_return_bytes"] = len(result or b"")
    report.add("info", "simulation_succeeded",
               "eth_call simulation of the exact calldata succeeded")

    # Gas estimate, only meaningful after a successful simulation.
    tx = {
        "from": report.from_address.lower(),
        "to": contract,
        "data": report.calldata,
        "value": hex(report.value_wei),
    }
    try:
        gas = _parse_hex_int(online.call("eth_estimateGas", [tx]))
    except RpcError as exc:
        if not exc.transport:
            report.add("incomplete", "gas_estimate_failed",
                       f"eth_estimateGas failed after a successful simulation: {exc}")
        return
    report.checks["estimated_gas"] = gas
    if gas is None:
        report.add("incomplete", "gas_estimate_unparseable",
                   "eth_estimateGas returned an unparseable value")
    elif gas > max_gas:
        report.add("caution", "high_gas_estimate",
                   f"estimated gas {gas} exceeds --max-gas {max_gas}")
    else:
        report.add("info", "gas_estimate", f"estimated gas: {gas}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run_check(
    *,
    contract: str,
    method: str,
    args: list | tuple = (),
    value_wei: int = 0,
    max_value_wei: int = 0,
    from_address: str | None = None,
    transport: Transport | None = None,
    max_gas: int = 1_000_000,
) -> Report:
    """Run a preflight.  ``transport=None`` means offline mode.

    Offline mode can still BLOCK (bad address, paid value, dangerous
    method) but can never return GO.
    """
    signature = parse_signature(method)  # raises AbiError on bad input
    calldata = encode_calldata(signature, list(args))
    report = Report(
        contract=contract,
        method=signature.canonical,
        selector=signature.selector_hex,
        calldata="0x" + calldata.hex(),
        value_wei=value_wei,
        max_value_wei=max_value_wei,
        from_address=from_address,
    )
    report.checks["offline"] = transport is None
    _offline_checks(report, signature)

    if transport is None:
        report.add("incomplete", "offline_mode",
                   "offline mode: no on-chain checks were run, so this "
                   "cannot be a GO")
        return report
    if not is_address(contract):
        report.add("incomplete", "online_skipped_invalid_address",
                   "on-chain checks skipped because the contract address "
                   "is invalid")
        return report
    _online_checks(report, signature, transport, max_gas=max_gas)
    return report
