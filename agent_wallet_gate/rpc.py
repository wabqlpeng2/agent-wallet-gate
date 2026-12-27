"""Read-only JSON-RPC transport.

A *transport* is any callable ``(method, params) -> result`` that raises
:class:`RpcError` on failure.  Tests inject an in-process fake; production
uses :class:`HttpRpcTransport`.  Only ``eth_call`` / ``eth_getCode`` /
``eth_getStorageAt`` / ``eth_estimateGas`` style reads are ever issued by this
package -- there is deliberately no code path that can sign or broadcast.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable

Transport = Callable[[str, list], Any]


class RpcError(Exception):
    """A JSON-RPC error response or a transport-level failure."""

    def __init__(self, message: str, *, code: int | None = None,
                 data: Any = None, transport: bool = False):
        super().__init__(message)
        self.code = code
        self.data = data
        # True when we never got a well-formed answer from the node (network
        # down, HTTP error, malformed JSON).  Such failures must fail closed.
        self.transport = transport

    @property
    def is_revert(self) -> bool:
        text = str(self).lower()
        return (
            self.code == 3
            or "execution reverted" in text
            or "revert" in text
        )


class HttpRpcTransport:
    """JSON-RPC over HTTP(S) using only the standard library."""

    def __init__(self, url: str, *, timeout: float = 15.0):
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError("RPC URL must start with http:// or https://")
        self.url = url
        self.timeout = timeout
        self._next_id = 1

    def __call__(self, method: str, params: list) -> Any:
        request_id = self._next_id
        self._next_id += 1
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        }).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "agent-wallet-gate/0.1.0 (read-only preflight)",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                body = resp.read()
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RpcError(f"RPC request failed: {exc}", transport=True) from exc
        try:
            decoded = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise RpcError("RPC returned malformed JSON", transport=True) from exc
        if not isinstance(decoded, dict):
            raise RpcError("RPC returned a non-object response", transport=True)
        if decoded.get("error") is not None:
            error = decoded["error"]
            if isinstance(error, dict):
                raise RpcError(
                    str(error.get("message", "unknown RPC error")),
                    code=error.get("code") if isinstance(error.get("code"), int) else None,
                    data=error.get("data"),
                )
            raise RpcError(str(error))
        if "result" not in decoded:
            raise RpcError("RPC response has no result field", transport=True)
        return decoded["result"]
