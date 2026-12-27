"""Command-line interface.

Exit codes: 0 = GO, 1 = CAUTION, 3 = INCOMPLETE, 4 = BLOCK.
(2 is reserved by argparse for usage errors.)
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .abi import AbiError, parse_signature
from .gate import (
    BLOCK_METHODS,
    CAUTION_METHODS,
    KNOWN_DANGEROUS_SELECTORS,
    Report,
    run_check,
)
from .rpc import HttpRpcTransport

_LEVEL_LABEL = {
    "info": "INFO    ",
    "caution": "CAUTION ",
    "block": "BLOCK   ",
    "incomplete": "INCOMPLETE",
}


def render_text(report: Report) -> str:
    lines = [
        f"Verdict : {report.verdict}",
        f"Contract: {report.contract}",
        f"Method  : {report.method}  selector {report.selector}",
        f"Value   : {report.value_wei} wei (max allowed {report.max_value_wei})",
    ]
    if report.from_address:
        lines.append(f"From    : {report.from_address}")
    if report.chain_id is not None:
        lines.append(f"Chain ID: {report.chain_id}")
    lines.append(f"Calldata: {report.calldata}")
    lines.append("")
    lines.append("Findings:")
    for finding in report.findings:
        lines.append(f"  [{_LEVEL_LABEL[finding.level]}] {finding.message}")
    lines.append("")
    if report.verdict == "GO":
        lines.append("All checks ran and passed. This is a preflight, "
                     "not an audit or a guarantee.")
    elif report.verdict == "BLOCK":
        lines.append("Do not sign this call.")
    elif report.verdict == "INCOMPLETE":
        lines.append("Some checks could not run; treat as do-not-sign "
                     "until they can.")
    else:
        lines.append("Review the CAUTION findings before signing.")
    return "\n".join(lines)


def _parse_args_value(raw_args: list[str] | None,
                      args_json: str | None) -> list:
    if args_json is not None:
        try:
            parsed = json.loads(args_json)
        except ValueError as exc:
            raise AbiError(f"--args-json is not valid JSON: {exc}") from exc
        if not isinstance(parsed, list):
            raise AbiError("--args-json must be a JSON array")
        return parsed
    values: list[str] = []
    for chunk in raw_args or []:
        # Accept both repeated --args and comma-separated values.  Addresses
        # and numbers never contain commas; strings with commas should use
        # --args-json instead.
        values.extend(part for part in chunk.split(",") if part != "")
    return values


def _cmd_check(ns: argparse.Namespace) -> int:
    try:
        args = _parse_args_value(ns.args, ns.args_json)
        transport = None
        if not ns.offline:
            if not ns.rpc:
                print("error: --rpc is required unless --offline is given",
                      file=sys.stderr)
                return 2
            transport = HttpRpcTransport(ns.rpc, timeout=ns.timeout)
        report = run_check(
            contract=ns.contract,
            method=ns.method,
            args=args,
            value_wei=ns.value_wei,
            max_value_wei=ns.max_value_wei,
            from_address=ns.from_address,
            transport=transport,
            max_gas=ns.max_gas,
        )
    except (AbiError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if ns.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=False))
    else:
        print(render_text(report))
    return report.exit_code


def _cmd_selector(ns: argparse.Namespace) -> int:
    try:
        signature = parse_signature(ns.signature)
    except AbiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if ns.json:
        print(json.dumps({
            "method": signature.canonical,
            "selector": signature.selector_hex,
        }, indent=2))
    else:
        print(f"{signature.canonical}  {signature.selector_hex}")
    return 0


def _cmd_selectors(ns: argparse.Namespace) -> int:
    payload = {
        "block_methods": BLOCK_METHODS,
        "caution_methods": CAUTION_METHODS,
        "known_dangerous_selectors": KNOWN_DANGEROUS_SELECTORS,
    }
    if ns.json:
        print(json.dumps(payload, indent=2))
        return 0
    print("Blocked method names:")
    for name, why in sorted(BLOCK_METHODS.items()):
        print(f"  {name}: {why}")
    print("\nCaution method names:")
    for name, why in sorted(CAUTION_METHODS.items()):
        print(f"  {name}: {why}")
    print("\nKnown dangerous selectors:")
    for selector, signature in sorted(KNOWN_DANGEROUS_SELECTORS.items()):
        print(f"  {selector}  {signature}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-wallet-gate",
        description="Read-only preflight gate for AI agent wallet calls. "
                    "Never signs, never sends, never asks for keys.",
    )
    parser.add_argument("--version", action="version",
                        version=f"agent-wallet-gate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="preflight one contract call")
    check.add_argument("--rpc", help="JSON-RPC endpoint URL (read-only calls only)")
    check.add_argument("--offline", action="store_true",
                       help="skip on-chain checks (verdict can never be GO)")
    check.add_argument("--contract", required=True, help="contract address")
    check.add_argument("--method", required=True,
                       help='method signature, e.g. "mint(uint256)"')
    check.add_argument("--args", action="append", metavar="VALUE",
                       help="argument value; repeat or comma-separate")
    check.add_argument("--args-json",
                       help='arguments as a JSON array, e.g. \'[1, "0x..."]\'')
    check.add_argument("--value-wei", type=int, default=0,
                       help="native currency attached to the call (default 0)")
    check.add_argument("--max-value-wei", type=int, default=0,
                       help="block values above this (default 0: free calls only)")
    check.add_argument("--from", dest="from_address",
                       help="sender address; required for simulation and GO")
    check.add_argument("--max-gas", type=int, default=1_000_000,
                       help="caution above this gas estimate (default 1000000)")
    check.add_argument("--timeout", type=float, default=15.0,
                       help="RPC timeout in seconds (default 15)")
    check.add_argument("--json", action="store_true", help="emit JSON report")
    check.set_defaults(func=_cmd_check)

    selector = sub.add_parser("selector", help="compute a function selector offline")
    selector.add_argument("signature", help='e.g. "transfer(address,uint256)"')
    selector.add_argument("--json", action="store_true")
    selector.set_defaults(func=_cmd_selector)

    selectors = sub.add_parser("selectors",
                               help="list the dangerous-method policy tables")
    selectors.add_argument("--json", action="store_true")
    selectors.set_defaults(func=_cmd_selectors)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
