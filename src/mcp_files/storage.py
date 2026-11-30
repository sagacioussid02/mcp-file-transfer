"""A local, S3-like object store with pre-signed URLs, so tests need no cloud account.

It behaves the way the draft's Staging section asks of upload targets: each pre-signed
upload URL accepts one write, of exactly the declared size, before its expiry. It computes
SHA-256 on write, so the server can verify a digest from a hash the storage computed.

It serves plain http on 127.0.0.1. The draft requires https url targets; a client
reaches this store only through an operator allowlist for loopback http, which the
draft permits.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mcp_files.common import b64url_nopad


@dataclass
class StoredObject:
    data: bytes
    content_type: str
    sha256: str  # base64url, no padding


def _rfc3339(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


class LocalObjectStore:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._objects: dict[str, StoredObject] = {}
        self._lock = threading.Lock()
        self._key = secrets.token_bytes(32)
        self.clock = clock
        # Test knobs.
        self.enforce_size = True
        self.force_status: int | None = None
        self.requests: list[tuple[str, str]] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler_class())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    # -- lifecycle ---------------------------------------------------------
    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self) -> LocalObjectStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- server-side API (what the MCP server calls) -------------------------
    def stat(self, key: str) -> StoredObject | None:
        with self._lock:
            return self._objects.get(key)

    def read(self, key: str) -> bytes:
        with self._lock:
            return self._objects[key].data

    def put(self, key: str, data: bytes, content_type: str) -> None:
        with self._lock:
            self._objects[key] = StoredObject(
                data, content_type, b64url_nopad(hashlib.sha256(data).digest())
            )

    def copy(self, src: str, dst: str) -> None:
        with self._lock:
            self._objects[dst] = self._objects[src]

    def delete(self, key: str) -> None:
        with self._lock:
            self._objects.pop(key, None)

    def keys(self) -> list[str]:
        with self._lock:
            return sorted(self._objects)

    def upload_target(
        self,
        file_id: str,
        key: str,
        size: int,
        content_type: str,
        expires_at: float,
        valid_until: float,
        *,
        form: bool = False,
    ) -> dict[str, Any]:
        """Issue an UploadTarget. expires_at is the advisory start deadline; valid_until is the hard one."""
        exp = str(int(valid_until))
        if form:
            sig = self._sign("POST", key, exp, str(size))
            return {
                "fileId": file_id,
                "url": f"{self.base_url}/form",
                "method": "POST",
                "form": {
                    "fields": [
                        {"name": "key", "value": key},
                        {"name": "exp", "value": exp},
                        {"name": "len", "value": str(size)},
                        {"name": "sig", "value": sig},
                    ],
                    "fileField": "file",
                },
                "credentials": "omit",
                "expiresAt": _rfc3339(expires_at),
            }
        sig = self._sign("PUT", key, exp, str(size), content_type)
        query = f"exp={exp}&len={size}&ct={quote(content_type, safe='')}&sig={sig}"
        return {
            "fileId": file_id,
            "url": f"{self.base_url}/o/{quote(key, safe='')}?{query}",
            "headers": {"Content-Type": content_type},
            "credentials": "omit",
            "expiresAt": _rfc3339(expires_at),
        }

    def download_target(
        self, key: str, name: str, expires_at: float, valid_until: float
    ) -> dict[str, Any]:
        obj = self.stat(key)
        if obj is None:
            raise KeyError(key)
        exp = str(int(valid_until))
        sig = self._sign("GET", key, exp)
        return {
            "name": name,
            "mimeType": obj.content_type,
            "size": len(obj.data),
            "digest": {"algorithm": "sha-256", "value": obj.sha256},
            "url": f"{self.base_url}/o/{quote(key, safe='')}?exp={exp}&sig={sig}",
            "credentials": "omit",
            "expiresAt": _rfc3339(expires_at),
        }

    # -- signing -----------------------------------------------------------
    def _sign(self, *parts: str) -> str:
        msg = "\n".join(parts).encode("utf-8")
        return b64url_nopad(hmac.new(self._key, msg, hashlib.sha256).digest())

    def _check(self, sig: str, *parts: str) -> bool:
        return hmac.compare_digest(sig, self._sign(*parts))

    # -- HTTP --------------------------------------------------------------
    def _handler_class(self) -> type[BaseHTTPRequestHandler]:
        store = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _reply(self, status: int, body: bytes = b"", ctype: str = "text/plain") -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _expired(self, exp: str) -> bool:
                return store.clock() >= int(exp)

            def do_PUT(self) -> None:
                store.requests.append(("PUT", self.path))
                if store.force_status:
                    return self._reply(store.force_status)
                parts = urlsplit(self.path)
                if not parts.path.startswith("/o/"):
                    return self._reply(404)
                key = unquote(parts.path[3:])
                q = {k: v[0] for k, v in parse_qs(parts.query).items()}
                try:
                    exp, length, ctype, sig = q["exp"], q["len"], q["ct"], q["sig"]
                except KeyError:
                    return self._reply(403)
                if not store._check(sig, "PUT", key, exp, length, ctype):
                    return self._reply(403)
                if self._expired(exp):
                    return self._reply(403, b"expired")
                if self.headers.get("Content-Type") != ctype:
                    return self._reply(403, b"content-type not signed")
                sent = int(self.headers.get("Content-Length", "-1"))
                if store.enforce_size and sent != int(length):
                    return self._reply(400, b"size mismatch")
                data = self.rfile.read(sent)
                with store._lock:
                    if key in store._objects:
                        return self._reply(409, b"already written")
                store.put(key, data, ctype)
                return self._reply(200)

            def do_POST(self) -> None:
                store.requests.append(("POST", self.path))
                if store.force_status:
                    return self._reply(store.force_status)
                if self.path != "/form":
                    return self._reply(404)
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                header = f"Content-Type: {self.headers.get('Content-Type')}\r\n\r\n".encode()
                msg = BytesParser(policy=HTTP).parsebytes(header + raw)
                if not msg.is_multipart():
                    return self._reply(400)
                fields: dict[str, str] = {}
                file_data: bytes | None = None
                file_type = "application/octet-stream"
                for part in msg.iter_parts():
                    name = part.get_param("name", header="content-disposition")
                    payload = part.get_payload(decode=True) or b""
                    if name == "file":
                        file_data = payload
                        file_type = part.get_content_type()
                    elif name:
                        fields[name] = payload.decode("utf-8")
                try:
                    key, exp, size, sig = fields["key"], fields["exp"], fields["len"], fields["sig"]
                except KeyError:
                    return self._reply(403)
                if file_data is None or not store._check(sig, "POST", key, exp, size):
                    return self._reply(403)
                if self._expired(exp):
                    return self._reply(403, b"expired")
                if store.enforce_size and len(file_data) != int(size):
                    return self._reply(400, b"size mismatch")
                with store._lock:
                    if key in store._objects:
                        return self._reply(409, b"already written")
                store.put(key, file_data, file_type)
                return self._reply(204)

            def do_GET(self) -> None:
                store.requests.append(("GET", self.path))
                if store.force_status:
                    return self._reply(store.force_status)
                parts = urlsplit(self.path)
                if not parts.path.startswith("/o/"):
                    return self._reply(404)
                key = unquote(parts.path[3:])
                q = {k: v[0] for k, v in parse_qs(parts.query).items()}
                if not store._check(q.get("sig", ""), "GET", key, q.get("exp", "")):
                    return self._reply(403)
                if self._expired(q["exp"]):
                    return self._reply(403, b"expired")
                obj = store.stat(key)
                if obj is None:
                    return self._reply(404)
                return self._reply(200, obj.data, obj.content_type)

        return Handler
