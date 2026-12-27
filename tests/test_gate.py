import unittest

from agent_wallet_gate.abi import parse_signature
from agent_wallet_gate.gate import EIP1967_SLOTS, run_check, walk_opcodes
from agent_wallet_gate.rpc import RpcError

CONTRACT = "0x" + "11" * 20
SENDER = "0x" + "22" * 20
IMPLEMENTATION = "0x" + "33" * 20
OWNER = "0x" + "44" * 20


def code_with_selector(signature="mint(uint256)", extra=b""):
    """PUSH4 <selector> EQ PUSH1 0x00 ... STOP, plus optional raw opcodes."""
    selector = parse_signature(signature).selector
    return b"\x63" + selector + b"\x14\x60\x00\x57" + extra + b"\x00"


def word(value):
    return "0x" + value.to_bytes(32, "big").hex()


def address_word(address):
    return "0x" + "0" * 24 + address[2:]


class FakeRpc:
    """In-process JSON-RPC fake; records every call it receives."""

    def __init__(self, *, code=None, implementation_code=None, storage=None,
                 interfaces=(), owner=None, erc20=False,
                 simulation_reverts=False, gas=200_000, transport_down=False):
        self.code = code_with_selector() if code is None else code
        self.implementation_code = implementation_code
        self.storage = storage or {}
        self.interfaces = set(interfaces)
        self.owner = owner
        self.erc20 = erc20
        self.simulation_reverts = simulation_reverts
        self.gas = gas
        self.transport_down = transport_down
        self.calls = []

    def __call__(self, method, params):
        self.calls.append((method, params))
        if self.transport_down:
            raise RpcError("connection refused", transport=True)
        if method == "eth_chainId":
            return "0x38"  # 56
        if method == "eth_getCode":
            address = params[0].lower()
            if address == IMPLEMENTATION:
                code = self.implementation_code or b""
            else:
                code = self.code
            return "0x" + code.hex()
        if method == "eth_getStorageAt":
            return self.storage.get(params[1], word(0))
        if method == "eth_estimateGas":
            return hex(self.gas)
        if method == "eth_call":
            return self._eth_call(params[0])
        raise AssertionError(f"unexpected RPC method {method}")

    def _eth_call(self, tx):
        data = bytes.fromhex(tx["data"][2:])
        selector = data[:4].hex()
        if selector == "01ffc9a7":  # supportsInterface(bytes4)
            interface_id = data[4:8].hex()
            return word(1 if interface_id in self.interfaces else 0)
        if selector == "8da5cb5b":  # owner()
            if self.owner is None:
                raise RpcError("execution reverted", code=3)
            return address_word(self.owner)
        if selector in ("18160ddd", "313ce567"):  # totalSupply / decimals
            if not self.erc20:
                raise RpcError("execution reverted", code=3)
            return word(1_000_000 if selector == "18160ddd" else 18)
        # Anything else is the exact-call simulation.
        if self.simulation_reverts:
            raise RpcError("execution reverted: mint not open", code=3)
        return word(1)


def check(fake=None, **overrides):
    kwargs = dict(
        contract=CONTRACT,
        method="mint(uint256)",
        args=[1],
        value_wei=0,
        from_address=SENDER,
        transport=fake if fake is not None else FakeRpc(),
    )
    kwargs.update(overrides)
    return run_check(**kwargs)


class GateTests(unittest.TestCase):
    def test_free_mint_can_be_go(self):
        report = check()
        self.assertEqual(report.verdict, "GO")
        self.assertEqual(report.exit_code, 0)
        self.assertEqual(report.chain_id, 56)
        self.assertEqual(report.checks["simulation"], "succeeded")

    def test_nonzero_value_blocks_by_default(self):
        report = check(value_wei=1)
        self.assertEqual(report.verdict, "BLOCK")
        codes = {f.code for f in report.findings}
        self.assertIn("value_above_max", codes)
        self.assertIn("paid_mint", codes)

    def test_value_within_raised_max_is_caution_not_go(self):
        report = check(value_wei=10, max_value_wei=10)
        self.assertEqual(report.verdict, "CAUTION")

    def test_approve_is_blocked_offline(self):
        report = run_check(
            contract=CONTRACT,
            method="approve(address,uint256)",
            args=[SENDER, 100],
            transport=None,
        )
        self.assertEqual(report.verdict, "BLOCK")

    def test_set_approval_for_all_is_blocked(self):
        report = check(method="setApprovalForAll(address,bool)",
                       args=[SENDER, True])
        self.assertEqual(report.verdict, "BLOCK")

    def test_withdraw_is_caution(self):
        fake = FakeRpc(code=code_with_selector("withdraw()"))
        report = check(fake, method="withdraw()", args=[])
        self.assertEqual(report.verdict, "CAUTION")

    def test_invalid_contract_address_blocks(self):
        report = run_check(contract="0x123", method="mint()", transport=None)
        self.assertEqual(report.verdict, "BLOCK")

    def test_no_code_blocks(self):
        report = check(FakeRpc(code=b""))
        self.assertEqual(report.verdict, "BLOCK")
        self.assertIn("no_code", {f.code for f in report.findings})

    def test_proxy_detection_is_caution(self):
        fake = FakeRpc(
            storage={EIP1967_SLOTS["implementation"]: address_word(IMPLEMENTATION)},
            implementation_code=code_with_selector(),
        )
        report = check(fake)
        self.assertEqual(report.verdict, "CAUTION")
        self.assertEqual(report.checks["eip1967"]["implementation"], IMPLEMENTATION)

    def test_eip1967_implementation_slot_constant(self):
        self.assertEqual(
            EIP1967_SLOTS["implementation"],
            "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
        )

    def test_delegatecall_opcode_is_caution(self):
        fake = FakeRpc(code=code_with_selector(extra=b"\xf4"))
        report = check(fake)
        self.assertEqual(report.verdict, "CAUTION")
        self.assertIn("delegatecall_opcode", {f.code for f in report.findings})

    def test_simulation_revert_blocks(self):
        report = check(FakeRpc(simulation_reverts=True))
        self.assertEqual(report.verdict, "BLOCK")
        self.assertEqual(report.checks["simulation"], "reverted")

    def test_rpc_failure_fails_closed(self):
        report = check(FakeRpc(transport_down=True))
        self.assertEqual(report.verdict, "INCOMPLETE")
        self.assertNotEqual(report.verdict, "GO")

    def test_offline_mode_never_go(self):
        report = run_check(contract=CONTRACT, method="mint(uint256)",
                           args=[1], from_address=SENDER, transport=None)
        self.assertEqual(report.verdict, "INCOMPLETE")

    def test_missing_from_means_no_go(self):
        report = check(from_address=None)
        self.assertEqual(report.verdict, "INCOMPLETE")
        self.assertEqual(report.checks["simulation"], "skipped_no_from")

    def test_missing_selector_is_caution(self):
        fake = FakeRpc(code=b"\x60\x00\x00")  # PUSH1 0, STOP: no dispatcher
        report = check(fake)
        self.assertEqual(report.verdict, "CAUTION")

    def test_interfaces_and_owner_are_reported(self):
        fake = FakeRpc(interfaces={"80ac58cd", "01ffc9a7"}, owner=OWNER)
        report = check(fake)
        self.assertEqual(report.verdict, "GO")
        self.assertTrue(report.checks["erc165_interfaces"]["ERC-721"])
        self.assertEqual(report.checks["owner"], OWNER)

    def test_high_gas_estimate_is_caution(self):
        report = check(FakeRpc(gas=5_000_000))
        self.assertEqual(report.verdict, "CAUTION")

    def test_json_shape(self):
        payload = check().to_dict()
        for key in ("schema_version", "verdict", "exit_code", "contract",
                    "method", "selector", "calldata", "value_wei",
                    "max_value_wei", "chain_id", "checks", "findings"):
            self.assertIn(key, payload)
        self.assertEqual(payload["value_wei"], "0")
        for finding in payload["findings"]:
            self.assertEqual(set(finding), {"level", "code", "message"})


class OpcodeWalkTests(unittest.TestCase):
    def test_push_immediates_are_skipped(self):
        # PUSH4 f4 ff f4 ff, STOP: the f4/ff bytes are data, not opcodes.
        counts = walk_opcodes(b"\x63\xf4\xff\xf4\xff\x00")
        self.assertNotIn(0xF4, counts)
        self.assertNotIn(0xFF, counts)

    def test_real_opcodes_are_counted(self):
        counts = walk_opcodes(b"\xf4\xff\x00")
        self.assertEqual(counts[0xF4], 1)
        self.assertEqual(counts[0xFF], 1)


if __name__ == "__main__":
    unittest.main()
