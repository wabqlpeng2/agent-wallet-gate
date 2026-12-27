"""agent-wallet-gate: a read-only pre-signing gate for AI agent wallets."""

from .abi import AbiError, function_selector, parse_signature
from .gate import Report, run_check
from .keccak import keccak256

__version__ = "0.1.0"

__all__ = [
    "AbiError",
    "Report",
    "__version__",
    "function_selector",
    "keccak256",
    "parse_signature",
    "run_check",
]
