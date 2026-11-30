"""Client side of the draft extension: a transfer helper a host calls instead of tools/call.

``FilesClient.call_tool`` takes the tool's arguments with FileInput objects that omit
``size`` and ``data``, plus the bytes for each file id. It fills in sizes, sends small files
inline, uploads the rest to the server's targets, and retries with requestState, all
without returning control to the model. It never puts a target in what it returns.

The transport to the MCP server is a callable (request dict -> response dict), so the same
helper works over stdio, Streamable HTTP or an in-process server in tests. File bytes go
over HTTP directly, never through that callable.
"""

from __future__ import annotations

import base64
import ipaddress
import itertools
import os
import re
import secrets
import socket
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from mcp_files.common import CLIENT_CAPS_META, EXT_ID, RpcError, sha256_digest

Send = Callable[[dict[str, Any]], dict[str, Any]]


class TargetRejected(Exception):
    """A target broke a Targets rule. The tool did not run."""


class ToolDidNotRun(Exception):
    """The upload flow stopped before the retry. Bytes may still have been stored."""


class UnknownOutcome(Exception):
    """The retry was sent and its outcome is unknown. Never resend it automatically."""


# Fetch spec forbidden request headers, plus prefixes.
_FORBIDDEN = {
    "accept-charset", "accept-encoding", "access-control-request-headers",
    "access-control-request-method", "connection", "content-length", "cookie", "cookie2",
    "date", "dnt", "expect", "host", "keep-alive", "origin", "referer", "set-cookie", "te",
    "trailer", "transfer-encoding", "upgrade", "via", "authorization",
}
_FORBIDDEN_PREFIXES = ("proxy-", "sec-")
_ROUTING = {
    "forwarded", "x-original-url", "x-rewrite-url", "x-http-method-override", "x-http-method",
    "x-method-override",
}
_FORM_BANNED = {"content-type", "content-encoding", "content-range", "content-digest", "repr-digest"}
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_PATH = re.compile(r"^(/[A-Za-z0-9\-_~.]+)+$")
_TARGET_KEYS = {"fileId", "url", "path", "method", "form", "headers", "credentials", "expiresAt", "_meta"}
_DOWNLOAD_KEYS = {"name", "mimeType", "size", "digest", "url", "path", "headers", "credentials", "expiresAt", "_meta"}
_MEDIA_TYPE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+/[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a 3xx surfaces as an HTTPError: a failed transfer


def _strip_nulls(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_nulls(v) for k, v in value.items() if v is not None}
    return value


def _parse_time(text: Any) -> float:
    try:
        ts = datetime.fromisoformat(text)
    except (TypeError, ValueError) as exc:
        raise TargetRejected("expiresAt is not an RFC 3339 timestamp") from exc
    if ts.tzinfo is None:
        raise TargetRejected("expiresAt needs a time zone")
    return ts.timestamp()


class FilesClient:
    def __init__(
        self,
        send: Send,
        *,
        mcp_address: str | None = None,
        allow_http_loopback: bool = False,
        origin_allowlist: set[str] | None = None,
        max_put_attempts: int = 2,
        timeout: float = 30,
        with_digest: bool = True,
    ) -> None:
        self._send = send
        self.mcp_address = mcp_address
        self.allow_http_loopback = allow_http_loopback
        # Origins like "https://upload.example.com" an operator allows; None = any public origin.
        self.origin_allowlist = origin_allowlist
        self.max_put_attempts = max_put_attempts
        self.timeout = timeout
        self.with_digest = with_digest
        self._ids = itertools.count(1)
        # Direct connections only, so the address check below sees the real destination.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self.server_settings: dict[str, Any] | None = None
        self.settings: dict[str, Any] = {"upload": {}, "download": {}}

    # -- MCP requests -------------------------------------------------------
    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        params = dict(params)
        meta = dict(params.get("_meta") or {})
        # Same settings on every request of a logical call.
        meta[CLIENT_CAPS_META] = {"extensions": {EXT_ID: self.settings}}
        params["_meta"] = meta
        response = self._send({"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params})
        if "error" in response:
            err = response["error"]
            raise RpcError(err["code"], err.get("message", ""), err.get("data"))
        return response["result"]

    def discover(self) -> dict[str, Any] | None:
        result = self._send({"jsonrpc": "2.0", "id": next(self._ids), "method": "server/discover"})
        caps = result.get("result", {}).get("capabilities", {})
        self.server_settings = (caps.get("extensions") or {}).get(EXT_ID)
        return self.server_settings

    def list_tools(self) -> list[dict[str, Any]]:
        return self._request("tools/list", {})["tools"]

    def call_tool(
        self, name: str, arguments: dict[str, Any], files: dict[str, bytes]
    ) -> dict[str, Any]:
        """Call a tool. ``files`` maps each FileInput id in ``arguments`` to its bytes.

        Raises ToolDidNotRun if the upload flow stops before the retry, and UnknownOutcome
        if the retry was sent but no usable response came back.
        """
        if self.server_settings is None:
            self.discover()
        server = self.server_settings
        if server is None and files:
            raise ToolDidNotRun("server did not advertise the files extension")
        server = server or {}
        max_inline = int(server.get("maxInlineBytes") or 0)
        can_upload = "upload" in server

        # Fill in size/digest/data on each FileInput the caller named.
        inline_budget = max_inline
        out_of_band: dict[str, bytes] = {}
        for fid, data in sorted(files.items(), key=lambda kv: len(kv[1])):
            meta = _find_file(arguments, fid)
            meta["size"] = len(data)
            meta.setdefault("mimeType", "application/octet-stream")
            if self.with_digest:
                meta["digest"] = sha256_digest(data)
            meta.pop("data", None)
            if len(data) == 0:
                continue  # size 0: omit data, nothing to transfer
            if len(data) <= inline_budget:
                meta["data"] = base64.b64encode(data).decode("ascii")
                inline_budget -= len(data)
            elif can_upload:
                out_of_band[fid] = data
            else:
                raise ToolDidNotRun(f"file {fid} is too large to send inline and the server has no upload")

        result = self._request("tools/call", {"name": name, "arguments": arguments})
        if result.get("resultType") != "upload_required":
            return result

        uploads = result.get("uploads")
        request_state = result.get("requestState")
        if not isinstance(request_state, str):
            raise ToolDidNotRun("upload request has no valid requestState")
        if not isinstance(uploads, list) or sorted(u.get("fileId") for u in uploads if isinstance(u, dict)) != sorted(out_of_band) or len(uploads) != len(out_of_band):
            raise ToolDidNotRun("upload request does not list each out-of-band file exactly once")

        targets = [self.check_target(u, upload=True) for u in uploads]  # reject before any transfer
        for target in targets:
            meta = _find_file(arguments, target["fileId"])
            self._transfer(target, meta, out_of_band[target["fileId"]])

        try:
            retry = self._request(
                "tools/call", {"name": name, "arguments": arguments, "requestState": request_state}
            )
        except RpcError as err:
            if err.code == -32602:
                raise UnknownOutcome("server rejected the retry; the tool may or may not have run") from err
            raise
        except Exception as exc:  # transport failure after sending
            raise UnknownOutcome(str(exc)) from exc
        if retry.get("resultType") == "upload_required":
            raise ToolDidNotRun("server sent a second upload request")
        return retry

    # -- targets ------------------------------------------------------------
    def check_target(self, raw: Any, *, upload: bool) -> dict[str, Any]:
        """Apply the draft's Targets rules. Returns the target with null members removed."""
        if not isinstance(raw, dict):
            raise TargetRejected("target is not an object")
        t = _strip_nulls(raw)
        allowed = _TARGET_KEYS if upload else _DOWNLOAD_KEYS
        unknown = set(t) - allowed
        if unknown:
            raise TargetRejected(f"unknown target members: {sorted(unknown)}")
        if ("url" in t) == ("path" in t):
            raise TargetRejected("target needs exactly one of url and path")
        if t.get("credentials") not in ("omit", "include"):
            raise TargetRejected("credentials must be omit or include")
        if upload and not isinstance(t.get("fileId"), str):
            raise TargetRejected("fileId is required")
        method = t.get("method", "PUT") if upload else "GET"
        if upload and method not in ("PUT", "POST"):
            raise TargetRejected("method must be PUT or POST")

        headers = t.get("headers", {})
        if not isinstance(headers, dict):
            raise TargetRejected("headers must be an object")
        for name, value in headers.items():
            lname = name.lower() if isinstance(name, str) else ""
            if not isinstance(name, str) or not _TOKEN.match(name) or not isinstance(value, str) or any(c in value for c in "\r\n\0"):
                raise TargetRejected("invalid header")
            if lname in _FORBIDDEN or lname.startswith(_FORBIDDEN_PREFIXES):
                raise TargetRejected(f"forbidden header {name}")
            if ("path" in t or t["credentials"] == "include") and (lname in _ROUTING or lname.startswith("x-forwarded-")):
                raise TargetRejected(f"routing header {name} not allowed here")

        if "form" in t:
            form = t["form"]
            if method != "POST":
                raise TargetRejected("form target must use POST")
            if not isinstance(form, dict) or set(form) - {"fields", "fileField"} or not isinstance(form.get("fields"), list):
                raise TargetRejected("malformed form")
            if any(h.lower() in _FORM_BANNED for h in headers):
                raise TargetRejected("form target sets a body header")
            file_field = form.get("fileField")
            _check_part_name(file_field)
            for fld in form["fields"]:
                if not isinstance(fld, dict) or set(fld) != {"name", "value"}:
                    raise TargetRejected("malformed form field")
                _check_part_name(fld["name"])
                if fld["name"] == file_field:
                    raise TargetRejected("form field name equals fileField")
                if not isinstance(fld["value"], str) or any(c in fld["value"] for c in "\r\n\0"):
                    raise TargetRejected("invalid form field value")

        t["_resolved"] = self._resolve(t)
        return t

    def _resolve(self, t: dict[str, Any]) -> str:
        if "path" in t:
            if not isinstance(t["path"], str) or not _PATH.match(t["path"]) or any(seg in (".", "..") for seg in t["path"].split("/")[1:]):
                raise TargetRejected("invalid path")
            if self.mcp_address is None:
                raise TargetRejected("path target with no MCP address (stdio allows only url targets)")
            base = urlsplit(self.mcp_address)
            if base.scheme != "https" and not (self.allow_http_loopback and _is_loopback(base.hostname)):
                raise TargetRejected("path target over http")
            url = f"{base.scheme}://{base.netloc}{base.path.rstrip('/')}{t['path']}"
            return url + (f"?{base.query}" if base.query else "")

        url = t["url"]
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts is None or not parts.hostname or parts.username is not None or parts.password is not None:
            raise TargetRejected("url must be absolute with no userinfo")
        loopback_http = parts.scheme == "http" and self.allow_http_loopback and _is_loopback(parts.hostname)
        if parts.scheme != "https" and not loopback_http:
            raise TargetRejected("url must be https")
        if t["credentials"] == "include":
            if self.mcp_address is None or _origin(url) != _origin(self.mcp_address):
                raise TargetRejected("include target is not on the server's origin")
        origin = _origin(url)
        if self.origin_allowlist is not None and origin not in self.origin_allowlist:
            raise TargetRejected(f"origin {origin} is not on the allowlist")
        if not loopback_http and not (self.origin_allowlist and origin in self.origin_allowlist):
            _require_global(parts.hostname)
        return url

    # -- transfers ----------------------------------------------------------
    def _transfer(self, t: dict[str, Any], meta: dict[str, Any], data: bytes) -> None:
        if "expiresAt" in t and time.time() > _parse_time(t["expiresAt"]):
            raise ToolDidNotRun(f"target for {t['fileId']} expired before the transfer started")
        if len(data) != meta["size"]:
            raise ToolDidNotRun("never send more or fewer bytes than the declared size")
        method = t.get("method", "PUT")
        headers = dict(t.get("headers", {}))
        if "form" in t:
            body, ctype = _multipart(t["form"], meta, data)
            headers["Content-Type"] = ctype
        else:
            body = data  # Content-Type only as headers lists it
        headers["Content-Length"] = str(len(body))
        if t["credentials"] == "include":
            raise TargetRejected("this prototype holds no MCP credential to include")

        attempts = self.max_put_attempts if method == "PUT" else 1  # never auto-resend a POST
        last: Exception | None = None
        for _ in range(attempts):
            req = urllib.request.Request(t["_resolved"], data=body, method=method, headers=headers)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    if 200 <= resp.status < 300:
                        return
                    last = ToolDidNotRun(f"transfer failed with {resp.status}")
            except urllib.error.HTTPError as err:
                # 3xx (not followed), 401/403 (no auth discovery) and everything else fail.
                last = ToolDidNotRun(f"transfer failed with {err.code}")
                if err.code < 500:
                    break
            except OSError as err:
                last = ToolDidNotRun(f"transfer failed: {err}")
        raise last or ToolDidNotRun("transfer failed")

    def download(self, raw: Any, dest_dir: str) -> str:
        """Fetch one download target into dest_dir. Returns the saved path."""
        t = self.check_target(raw, upload=False)
        size = t.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0 or not isinstance(t.get("mimeType"), str):
            raise TargetRejected("download needs mimeType and a non-negative size")
        if "expiresAt" in t and time.time() > _parse_time(t["expiresAt"]):
            raise ToolDidNotRun("download target expired")
        name = _safe_name(t.get("name"))
        path = os.path.join(dest_dir, name)
        if os.path.exists(path):
            raise FileExistsError(f"{name} exists; overwriting needs the user's approval")
        req = urllib.request.Request(t["_resolved"], method="GET", headers=t.get("headers", {}))
        chunks, total = [], 0
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                if resp.status != 200:
                    raise ToolDidNotRun(f"download failed with {resp.status}")
                while chunk := resp.read(65536):
                    total += len(chunk)
                    if total > size:
                        raise ToolDidNotRun("download exceeded its declared size")
                    chunks.append(chunk)
        except urllib.error.HTTPError as err:
            raise ToolDidNotRun(f"download failed with {err.code}") from err
        data = b"".join(chunks)
        if len(data) != size:
            raise ToolDidNotRun("download size does not match")
        if "digest" in t and t["digest"].get("value") != sha256_digest(data)["value"]:
            raise ToolDidNotRun("download digest does not match")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # no execute bit, no overwrite
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return path


def _find_file(arguments: dict[str, Any], fid: str) -> dict[str, Any]:
    for value in arguments.values():
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict) and item.get("id") == fid:
                return item
    raise KeyError(f"no FileInput with id {fid} in arguments")


def _check_part_name(name: Any) -> None:
    if not isinstance(name, str) or not name or any(ord(c) < 32 or c in '"\\\x7f' for c in name):
        raise TargetRejected("invalid form part name")


def _multipart(form: dict[str, Any], meta: dict[str, Any], data: bytes) -> tuple[bytes, str]:
    boundary = "----mcpfiles" + secrets.token_hex(16)  # 128 bits of randomness

    def quote(text: str) -> str:
        return text.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")

    parts = []
    for fld in form["fields"]:
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{quote(fld["name"])}"\r\n\r\n'.encode()
            + fld["value"].encode("utf-8") + b"\r\n"
        )
    base = re.split(r"[\\/]", meta.get("name") or "")[-1]
    filename = base if base not in ("", ".", "..") else "file"
    mime = meta.get("mimeType", "")
    ctype = mime if _MEDIA_TYPE.match(mime.split(";")[0].strip()) else "application/octet-stream"
    parts.append(
        (
            f'--{boundary}\r\nContent-Disposition: form-data; name="{quote(form["fileField"])}"; '
            f'filename="{quote(filename)}"\r\nContent-Type: {ctype}\r\n\r\n'
        ).encode("utf-8")
        + data
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _safe_name(name: Any) -> str:
    base = re.split(r"[\\/]", name)[-1] if isinstance(name, str) else ""
    base = "".join(c for c in base if c.isprintable()).strip().lstrip(".")
    return base or "download"


def _origin(url: str) -> str:
    p = urlsplit(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    return f"{p.scheme}://{(p.hostname or '').lower()}:{port}"


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host or "").is_loopback
    except ValueError:
        return False


def _require_global(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:
        raise TargetRejected(f"cannot resolve {host}") from exc
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        if not addr.is_global:
            raise TargetRejected(f"{host} resolves to a non-public address")
