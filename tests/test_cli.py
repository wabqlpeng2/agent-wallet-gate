import contextlib
import io
import json
import unittest

from agent_wallet_gate.cli import main

CONTRACT = "0x" + "11" * 20
SENDER = "0x" + "22" * 20


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class CliTests(unittest.TestCase):
    def test_selector_command(self):
        code, out, _ = run_cli(["selector", "transfer(address,uint256)"])
        self.assertEqual(code, 0)
        self.assertIn("0xa9059cbb", out)

    def test_selector_json(self):
        code, out, _ = run_cli(["selector", "mint()", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["selector"], "0x1249c58b")

    def test_offline_check_json_is_incomplete(self):
        code, out, _ = run_cli([
            "check", "--offline", "--contract", CONTRACT,
            "--method", "mint(uint256)", "--args", "1",
            "--value-wei", "0", "--from", SENDER, "--json",
        ])
        self.assertEqual(code, 3)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], "INCOMPLETE")
        self.assertEqual(payload["method"], "mint(uint256)")

    def test_offline_paid_mint_blocks(self):
        code, out, _ = run_cli([
            "check", "--offline", "--contract", CONTRACT,
            "--method", "mint(uint256)", "--args", "1",
            "--value-wei", "1000",
        ])
        self.assertEqual(code, 4)
        self.assertIn("Verdict : BLOCK", out)

    def test_check_requires_rpc_or_offline(self):
        code, _, err = run_cli([
            "check", "--contract", CONTRACT, "--method", "mint()",
        ])
        self.assertEqual(code, 2)
        self.assertIn("--rpc", err)

    def test_selectors_command_lists_policy(self):
        code, out, _ = run_cli(["selectors"])
        self.assertEqual(code, 0)
        self.assertIn("setApprovalForAll", out)
        self.assertIn("0x095ea7b3", out)


if __name__ == "__main__":
    unittest.main()
