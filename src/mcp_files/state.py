"""requestState: an opaque, tamper-proof, expiring record the server issues and the client echoes.

The draft (Upload Request) requires the server to bind the tool name, all arguments, each
file's target and the authenticated principal to requestState, give it an expiry, and
protect it as MRTR requires. This prototype signs a JSON payload with HMAC-SHA256. It does
not encrypt it, so it carries only hashes and storage keys, never file bytes or arguments.
"""

from __future__ import annotations

import hmac
import hashlib
import json
import secrets
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

from mcp_files.common import b64url_decode, b64url_nopad


class InvalidState(Exception):
    """requestState failed verification: bad signature, malformed, expired or consumed."""


class RequestStateCodec:
    def __init__(self, key: bytes, clock: Callable[[], float] = time.time) -> None:
        if len(key) < 32:
            raise ValueError("signing key must be at least 32 bytes")
        self._key = key
        self._clock = clock

    def issue(self, payload: dict[str, Any], expires_at: float) -> str:
        body = dict(payload)
        body["exp"] = expires_at
        # Distinct per result, so a consumed record can name exactly one requestState.
        body["jti"] = secrets.token_urlsafe(16)
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, raw, hashlib.sha256).digest()
        return f"v1.{b64url_nopad(raw)}.{b64url_nopad(sig)}"

    def verify(self, token: Any) -> dict[str, Any]:
        if not isinstance(token, str):
            raise InvalidState("requestState is not a string")
        try:
            version, raw_b64, sig_b64 = token.split(".")
            raw = b64url_decode(raw_b64)
            sig = b64url_decode(sig_b64)
        except ValueError as exc:
            raise InvalidState("malformed requestState") from exc
        if version != "v1":
            raise InvalidState("unknown requestState version")
        expected = hmac.new(self._key, raw, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            raise InvalidState("requestState signature mismatch")
        body = json.loads(raw)
        if self._clock() >= float(body["exp"]):
            raise InvalidState("requestState expired")
        return body


class ConsumedStore(Protocol):
    """Shared record of consumed requestStates (Repeated Retries).

    Every server instance must share it; consume must be atomic.
    """

    def consume(self, jti: str, expires_at: float) -> bool:
        """Mark jti used. Returns False if it was already consumed."""
        ...


class InMemoryConsumedStore:
    """Single-process ConsumedStore. A real deployment needs a shared store (Redis SET NX, a DB row)."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._clock = clock

    def consume(self, jti: str, expires_at: float) -> bool:
        with self._lock:
            now = self._clock()
            # Records only need to live until their requestState expires.
            for key in [k for k, exp in self._seen.items() if exp <= now]:
                del self._seen[key]
            if jti in self._seen:
                return False
            self._seen[jti] = expires_at
            return True
