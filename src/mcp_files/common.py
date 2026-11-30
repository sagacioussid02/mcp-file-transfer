"""Shared constants and helpers."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

EXT_ID = "io.modelcontextprotocol/files"
CLIENT_CAPS_META = "io.modelcontextprotocol/clientCapabilities"

# JSON-RPC codes the draft's Errors table uses.
INVALID_PARAMS = -32602
MISSING_REQUIRED_CLIENT_CAPABILITY = -32021


class RpcError(Exception):
    """A JSON-RPC error response."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.data = data

    def to_json(self) -> dict[str, Any]:
        err: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err


def b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256_digest(data: bytes) -> dict[str, str]:
    """A FileInput/DownloadTarget digest: SHA-256, base64url with no padding."""
    return {"algorithm": "sha-256", "value": b64url_nopad(hashlib.sha256(data).digest())}


def _normalize(value: Any) -> Any:
    # JSON Schema instance equality: member order and number spelling do not matter,
    # so 1, 1.0 and 1e0 are the same instance.
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    if isinstance(value, dict):
        return {k: _normalize(v) for k, v in value.items()}
    raise TypeError(f"not a JSON value: {type(value).__name__}")


def canonical_hash(value: Any) -> str:
    """Hash a JSON value in a form that preserves JSON Schema instance equality."""
    text = json.dumps(_normalize(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return b64url_nopad(hashlib.sha256(text.encode("utf-8")).digest())
