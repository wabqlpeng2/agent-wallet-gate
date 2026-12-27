import hashlib
import unittest

from agent_wallet_gate.abi import AbiError, encode_calldata, parse_signature
from agent_wallet_gate.keccak import keccak256


class KeccakTests(unittest.TestCase):
    def test_empty_string_vector(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_abc_vector(self):
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_keccak_is_not_sha3(self):
        # Ethereum padding differs from NIST SHA3-256; confusing them is the
        # classic selector bug this module exists to avoid.
        self.assertNotEqual(keccak256(b"abc"), hashlib.sha3_256(b"abc").digest())

    def test_multi_block_input_is_deterministic(self):
        data = bytes(range(256)) * 3  # spans several 136-byte rate blocks
        self.assertEqual(len(keccak256(data)), 32)
        self.assertEqual(keccak256(data), keccak256(data))


class SelectorTests(unittest.TestCase):
    def test_known_selectors(self):
        known = {
            "transfer(address,uint256)": "0xa9059cbb",
            "approve(address,uint256)": "0x095ea7b3",
            "balanceOf(address)": "0x70a08231",
            "mint()": "0x1249c58b",
            "supportsInterface(bytes4)": "0x01ffc9a7",
            "owner()": "0x8da5cb5b",
            "setApprovalForAll(address,bool)": "0xa22cb465",
            "transferFrom(address,address,uint256)": "0x23b872dd",
        }
        for signature, selector in known.items():
            with self.subTest(signature=signature):
                self.assertEqual(parse_signature(signature).selector_hex, selector)

    def test_aliases_canonicalise(self):
        self.assertEqual(parse_signature("mint(uint)").canonical, "mint(uint256)")
        self.assertEqual(
            parse_signature(" mint( uint ) ").selector_hex,
            parse_signature("mint(uint256)").selector_hex,
        )

    def test_tuple_types_rejected(self):
        with self.assertRaises(AbiError):
            parse_signature("foo((address,uint256))")

    def test_garbage_signature_rejected(self):
        with self.assertRaises(AbiError):
            parse_signature("not a signature")


class EncodingTests(unittest.TestCase):
    def test_encode_uint(self):
        calldata = encode_calldata(parse_signature("mint(uint256)"), [1])
        self.assertEqual(
            calldata.hex(),
            parse_signature("mint(uint256)").selector.hex() + "0" * 63 + "1",
        )

    def test_encode_address_and_bool(self):
        calldata = encode_calldata(
            parse_signature("setApprovalForAll(address,bool)"),
            ["0x" + "11" * 20, False],
        )
        self.assertTrue(calldata.hex().startswith("a22cb465"))
        self.assertTrue(calldata.hex().endswith("0" * 64))

    def test_encode_dynamic_string(self):
        calldata = encode_calldata(parse_signature("setName(string)"), ["hi"])
        body = calldata[4:]
        self.assertEqual(int.from_bytes(body[0:32], "big"), 32)   # offset
        self.assertEqual(int.from_bytes(body[32:64], "big"), 2)   # length
        self.assertEqual(body[64:66], b"hi")

    def test_encode_array(self):
        calldata = encode_calldata(parse_signature("mintBatch(uint256[])"), [[1, 2]])
        body = calldata[4:]
        self.assertEqual(int.from_bytes(body[32:64], "big"), 2)

    def test_out_of_range_uint_rejected(self):
        with self.assertRaises(AbiError):
            encode_calldata(parse_signature("mint(uint8)"), [256])

    def test_wrong_argument_count_rejected(self):
        with self.assertRaises(AbiError):
            encode_calldata(parse_signature("mint(uint256)"), [])


if __name__ == "__main__":
    unittest.main()
