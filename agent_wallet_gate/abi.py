"""Minimal ABI signature parsing and calldata encoding.

Only the types an agent typically needs for a preflight are supported:
integers, ``address``, ``bool``, fixed/dynamic ``bytes``, ``string`` and
arrays of static types.  Tuples are rejected loudly instead of being encoded
incorrectly -- a wrong calldata simulation is worse than no simulation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .keccak import keccak256

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SIGNATURE_RE = re.compile(r"^([A-Za-z_$][A-Za-z0-9_$]*)\((.*)\)$", re.DOTALL)


class AbiError(ValueError):
    """Raised when a signature or argument cannot be encoded safely."""


def is_address(value: object) -> bool:
    return isinstance(value, str) and bool(_ADDRESS_RE.match(value.strip()))


def normalize_address(value: str) -> str:
    """Return a lowercase ``0x`` address, or raise :class:`AbiError`."""
    if not is_address(value):
        raise AbiError(f"invalid EVM address: {value!r}")
    return value.strip().lower()


@dataclass(frozen=True)
class Signature:
    name: str
    types: tuple[str, ...]

    @property
    def canonical(self) -> str:
        return f"{self.name}({','.join(self.types)})"

    @property
    def selector(self) -> bytes:
        return keccak256(self.canonical.encode("utf-8"))[:4]

    @property
    def selector_hex(self) -> str:
        return "0x" + self.selector.hex()


def _canonical_type(raw: str) -> str:
    text = raw.strip().replace(" ", "")
    if not text:
        raise AbiError("empty type in signature")
    if text.startswith("("):
        raise AbiError("tuple types are not supported by this preflight tool")

    # Split an array suffix, e.g. uint256[3] or address[].
    base, suffix = text, ""
    bracket = text.find("[")
    if bracket != -1:
        base, suffix = text[:bracket], text[bracket:]
        if not re.fullmatch(r"(\[\d*\])+", suffix):
            raise AbiError(f"unsupported array type: {raw!r}")

    aliases = {"uint": "uint256", "int": "int256", "byte": "bytes1"}
    base = aliases.get(base, base)

    if base in ("address", "bool", "string", "bytes"):
        return base + suffix
    match = re.fullmatch(r"(u?int)(\d+)", base)
    if match:
        bits = int(match.group(2))
        if bits % 8 or not 8 <= bits <= 256:
            raise AbiError(f"invalid integer width in type: {raw!r}")
        return base + suffix
    match = re.fullmatch(r"bytes(\d+)", base)
    if match:
        size = int(match.group(1))
        if not 1 <= size <= 32:
            raise AbiError(f"invalid fixed-bytes width in type: {raw!r}")
        return base + suffix
    raise AbiError(f"unsupported ABI type: {raw!r}")


def parse_signature(text: str) -> Signature:
    """Parse ``name(type,...)`` into a canonical :class:`Signature`."""
    if not isinstance(text, str):
        raise AbiError("method signature must be a string")
    compact = text.strip().replace(" ", "")
    match = _SIGNATURE_RE.match(compact)
    if not match:
        raise AbiError(
            f"invalid method signature {text!r}; expected e.g. 'mint(uint256)'"
        )
    name, inner = match.group(1), match.group(2)
    if not inner:
        return Signature(name=name, types=())
    # Split on top-level commas only (tuples are rejected per-type anyway).
    parts, depth, current = [], 0, ""
    for char in inner:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return Signature(name=name, types=tuple(_canonical_type(p) for p in parts))


def function_selector(signature: str) -> str:
    """Return the ``0x``-prefixed 4-byte selector for *signature*."""
    return parse_signature(signature).selector_hex


def _is_dynamic(type_name: str) -> bool:
    if type_name in ("bytes", "string"):
        return True
    if type_name.endswith("[]"):
        return True
    match = re.search(r"\[(\d+)\]$", type_name)
    if match:  # fixed array is dynamic only if its element type is
        return _is_dynamic(type_name[:match.start()])
    return False


def _coerce_int(value: object, type_name: str) -> int:
    if isinstance(value, bool):
        raise AbiError(f"boolean is not a valid {type_name}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip().replace("_", "")
        try:
            return int(text, 16) if text.lower().startswith(("0x", "-0x")) else int(text, 10)
        except ValueError as exc:
            raise AbiError(f"invalid integer for {type_name}: {value!r}") from exc
    raise AbiError(f"invalid integer for {type_name}: {value!r}")


def _encode_static(type_name: str, value: object) -> bytes:
    match = re.fullmatch(r"(.+)\[(\d+)\]", type_name)
    if match:
        element, count = match.group(1), int(match.group(2))
        if not isinstance(value, (list, tuple)) or len(value) != count:
            raise AbiError(f"{type_name} expects a list of {count} items")
        return b"".join(_encode_value(element, item) for item in value)

    if type_name == "address":
        return int(normalize_address(str(value)), 16).to_bytes(32, "big")
    if type_name == "bool":
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in ("true", "1"):
                value = True
            elif lowered in ("false", "0"):
                value = False
        if not isinstance(value, bool):
            raise AbiError(f"invalid bool value: {value!r}")
        return (1 if value else 0).to_bytes(32, "big")

    match = re.fullmatch(r"(u?int)(\d+)", type_name)
    if match:
        bits = int(match.group(2))
        number = _coerce_int(value, type_name)
        if match.group(1) == "uint":
            if not 0 <= number < (1 << bits):
                raise AbiError(f"value {number} out of range for {type_name}")
        elif not -(1 << (bits - 1)) <= number < (1 << (bits - 1)):
            raise AbiError(f"value {number} out of range for {type_name}")
        return (number % (1 << 256)).to_bytes(32, "big")

    match = re.fullmatch(r"bytes(\d+)", type_name)
    if match:
        size = int(match.group(1))
        raw = _coerce_bytes(value, type_name)
        if len(raw) != size:
            raise AbiError(f"{type_name} expects exactly {size} bytes")
        return raw.ljust(32, b"\x00")

    raise AbiError(f"cannot statically encode type {type_name!r}")


def _coerce_bytes(value: object, type_name: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        text = value.strip()
        if text.startswith(("0x", "0X")):
            try:
                return bytes.fromhex(text[2:])
            except ValueError as exc:
                raise AbiError(f"invalid hex for {type_name}: {value!r}") from exc
        return text.encode("utf-8")
    raise AbiError(f"invalid bytes value for {type_name}: {value!r}")


def _encode_dynamic(type_name: str, value: object) -> bytes:
    if type_name == "string":
        raw = str(value).encode("utf-8")
        return len(raw).to_bytes(32, "big") + raw.ljust(
            ((len(raw) + 31) // 32) * 32, b"\x00"
        )
    if type_name == "bytes":
        raw = _coerce_bytes(value, type_name)
        return len(raw).to_bytes(32, "big") + raw.ljust(
            ((len(raw) + 31) // 32) * 32, b"\x00"
        )
    if type_name.endswith("[]"):
        element = type_name[:-2]
        if _is_dynamic(element):
            raise AbiError(f"arrays of dynamic type {element!r} are not supported")
        if not isinstance(value, (list, tuple)):
            raise AbiError(f"{type_name} expects a list (use --args-json)")
        body = b"".join(_encode_static(element, item) for item in value)
        return len(value).to_bytes(32, "big") + body
    raise AbiError(f"cannot dynamically encode type {type_name!r}")


def _encode_value(type_name: str, value: object) -> bytes:
    if _is_dynamic(type_name):
        return _encode_dynamic(type_name, value)
    return _encode_static(type_name, value)


def encode_calldata(signature: Signature, args: list | tuple) -> bytes:
    """Encode selector + ABI arguments for *signature*."""
    if len(args) != len(signature.types):
        raise AbiError(
            f"{signature.canonical} expects {len(signature.types)} argument(s), "
            f"got {len(args)}"
        )
    heads: list[bytes] = []
    tails: list[bytes] = []
    head_size = 32 * len(signature.types)
    offset = head_size
    for type_name, value in zip(signature.types, args):
        if _is_dynamic(type_name):
            tail = _encode_dynamic(type_name, value)
            heads.append(offset.to_bytes(32, "big"))
            tails.append(tail)
            offset += len(tail)
        else:
            heads.append(_encode_static(type_name, value))
    return signature.selector + b"".join(heads) + b"".join(tails)
