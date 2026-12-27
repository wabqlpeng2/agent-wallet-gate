"""Pure-Python Keccak-256.

Ethereum uses original Keccak padding (``0x01`` ... ``0x80``), which differs
from the NIST SHA3-256 padding exposed as :func:`hashlib.sha3_256`.  Getting
this wrong silently produces wrong function selectors, so the permutation is
implemented here from the Keccak-f[1600] specification and covered by
known-answer tests.  No third-party code is used.
"""

from __future__ import annotations

_MASK64 = (1 << 64) - 1

# Round constants for the iota step of Keccak-f[1600].
_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rotation offsets r[x][y] for the rho step, flattened as r[x + 5*y].
_ROTATION_OFFSETS = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)

# Lane permutation for the pi step, flattened the same way: the lane at
# (x, y) moves to (y, (2x + 3y) mod 5).
_PI_LANES = tuple(
    y + 5 * ((2 * x + 3 * y) % 5) for y in range(5) for x in range(5)
)

_RATE_BYTES = 136  # 1088-bit rate for Keccak-256 (capacity 512 bits).


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    """Apply the 24-round Keccak-f[1600] permutation in place."""
    for rc in _ROUND_CONSTANTS:
        # Theta: mix column parities back into every lane.
        columns = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        for x in range(5):
            delta = columns[(x - 1) % 5] ^ _rotl(columns[(x + 1) % 5], 1)
            for y in range(5):
                state[x + 5 * y] ^= delta

        # Rho and Pi: rotate each lane and move it to its new position.
        moved = [0] * 25
        for index, lane in enumerate(state):
            moved[_PI_LANES[index]] = _rotl(lane, _ROTATION_OFFSETS[index])

        # Chi: the only non-linear step.
        for y in range(5):
            row = moved[5 * y:5 * y + 5]
            for x in range(5):
                state[x + 5 * y] = (
                    row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
                ) & _MASK64

        # Iota.
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Return the 32-byte Keccak-256 digest of *data*."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("keccak256 expects bytes")

    # pad10*1 with the original Keccak domain suffix 0x01.
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % _RATE_BYTES != _RATE_BYTES - 1:
        padded.append(0x00)
    padded.append(0x80)

    state = [0] * 25
    for block_start in range(0, len(padded), _RATE_BYTES):
        block = padded[block_start:block_start + _RATE_BYTES]
        for lane in range(_RATE_BYTES // 8):
            state[lane] ^= int.from_bytes(
                block[lane * 8:(lane + 1) * 8], "little"
            )
        _keccak_f1600(state)

    output = bytearray()
    while len(output) < 32:
        for lane in range(_RATE_BYTES // 8):
            output.extend(state[lane].to_bytes(8, "little"))
            if len(output) >= 32:
                break
        if len(output) < 32:
            _keccak_f1600(state)
    return bytes(output[:32])
