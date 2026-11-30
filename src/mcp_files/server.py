"""Server side of the draft extension: a middleware that wraps ordinary tool handlers.

A tool handler receives verified bytes and never sees targets, requestState or staging.
The middleware handles server/discover, tools/list and tools/call, including:
- inline files (base64 ``data``), checked against maxInlineBytes, size and digest
- metadata checks before any bytes move (accept, maxSize)
- the ``upload_required`` result with pre-signed targets into a staging prefix
- the retry: verify requestState, check binding, confirm bytes with storage, consume
  requestState for tools unsafe to run twice, finalize a copy, then run the tool
- download targets in ``_meta["io.modelcontextprotocol/files"].downloads``
"""

from __future__ import annotations

import base64
import binascii
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from mcp_files.common import (
    CLIENT_CAPS_META,
    EXT_ID,
    INVALID_PARAMS,
    MISSING_REQUIRED_CLIENT_CAPABILITY,
    RpcError,
    canonical_hash,
    sha256_digest,
)
from mcp_files.state import ConsumedStore, InMemoryConsumedStore, InvalidState, RequestStateCodec
from mcp_files.storage import LocalObjectStore


@dataclass
class ReceivedFile:
    id: str
    name: str | None
    mime_type: str
    size: int
    data: bytes


@dataclass
class DownloadFile:
    name: str
    mime_type: str
    data: bytes


@dataclass
class ToolOutput:
    content: list[dict[str, Any]]
    downloads: list[DownloadFile] = field(default_factory=list)
    is_error: bool = False


Handler = Callable[[dict[str, Any], dict[str, ReceivedFile]], ToolOutput]


@dataclass
class Tool:
    name: str
    input_schema: dict[str, Any]
    handler: Handler
    description: str = ""
    # False for tools where a second run would do harm (e.g. create a duplicate file).
    repeat_safe: bool = True
    # True if the tool can only return its result as a download.
    download_only: bool = False
    # Optional byte inspection for tools that restrict type; return False to reject.
    inspect: Callable[[ReceivedFile], bool] | None = None


class ToolError(Exception):
    """Return isError: true without running the tool."""


@dataclass
class _Slot:
    prop: str
    descriptor: dict[str, Any]
    digest_required: bool
    is_array: bool


@dataclass
class _File:
    slot: _Slot
    meta: dict[str, Any]


def _file_slots(schema: dict[str, Any]) -> list[_Slot]:
    """Find x-mcp-file arguments: top-level properties, or array items. anyOf/oneOf is not handled."""
    slots = []
    for prop, sub in (schema.get("properties") or {}).items():
        is_array = sub.get("type") == "array" and isinstance(sub.get("items"), dict)
        target = sub["items"] if is_array else sub
        if "x-mcp-file" in target:
            slots.append(
                _Slot(prop, target["x-mcp-file"] or {}, "digest" in target.get("required", []), is_array)
            )
    return slots


def _accepts(descriptor: dict[str, Any], mime: str, name: str | None) -> bool:
    accept = descriptor.get("accept")
    if not accept:
        return True
    mime = mime.lower()
    for item in accept:
        item = item.lower()
        if item.startswith("."):
            if name and name.lower().endswith(item):
                return True
        elif item.endswith("/*"):
            if mime.startswith(item[:-1]):
                return True
        elif mime == item:
            return True
    return False


def _check_shape(meta: Any) -> None:
    if not isinstance(meta, dict):
        raise ToolError("file argument is not an object")
    fid = meta.get("id")
    if not isinstance(fid, str) or not 1 <= len(fid) <= 128:
        raise ToolError("file id must be a string of 1 to 128 characters")
    if not isinstance(meta.get("mimeType"), str):
        raise ToolError(f"file {fid}: mimeType is required")
    size = meta.get("size")
    # JSON Schema "integer" admits 41204133.0, so normalize integral floats.
    if isinstance(size, float) and size.is_integer():
        size = meta["size"] = int(size)
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ToolError(f"file {fid}: size must be a non-negative integer")
    if "name" in meta and not isinstance(meta["name"], str):
        raise ToolError(f"file {fid}: name must be a string")
    digest = meta.get("digest")
    if digest is not None and (
        not isinstance(digest, dict)
        or digest.get("algorithm") != "sha-256"
        or not isinstance(digest.get("value"), str)
    ):
        raise ToolError(f"file {fid}: digest must be sha-256 with a string value")
    if "data" in meta and not isinstance(meta["data"], str):
        # Includes data: null, which the draft treats as undecodable inline data.
        raise ToolError(f"file {fid}: data is undecodable")


class FilesServer:
    def __init__(
        self,
        store: LocalObjectStore,
        *,
        signing_key: bytes,
        upload: bool = True,
        max_inline_bytes: int = 1024 * 1024,
        consumed: ConsumedStore | None = None,
        clock: Callable[[], float] = time.time,
        target_ttl: float = 600,
        transfer_window: float = 600,
        retry_window: float = 300,
        form_targets: bool = False,
    ) -> None:
        self.store = store
        self.upload = upload
        self.max_inline_bytes = max_inline_bytes
        self.clock = clock
        self.codec = RequestStateCodec(signing_key, clock)
        self.consumed = consumed or InMemoryConsumedStore(clock)
        self.target_ttl = target_ttl
        self.transfer_window = transfer_window
        self.retry_window = retry_window
        self.form_targets = form_targets
        self.tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self.tools[tool.name] = tool

    # -- JSON-RPC entry point ------------------------------------------------
    def handle(self, request: dict[str, Any], principal: str | None = None) -> dict[str, Any]:
        rid = request.get("id")
        try:
            method = request.get("method")
            params = request.get("params") or {}
            if method == "server/discover":
                result = self.discover()
            elif method == "tools/list":
                result = self._tools_list(params)
            elif method == "tools/call":
                result = self._tools_call(params, principal)
            else:
                raise RpcError(-32601, f"method not found: {method}")
        except RpcError as err:
            return {"jsonrpc": "2.0", "id": rid, "error": err.to_json()}
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def discover(self) -> dict[str, Any]:
        settings: dict[str, Any] = {}
        if self.upload:
            settings["upload"] = {}
        if self.max_inline_bytes:
            settings["maxInlineBytes"] = self.max_inline_bytes
        return {"capabilities": {"tools": {}, "extensions": {EXT_ID: settings}}}

    # -- tools/list ---------------------------------------------------------
    def _tools_list(self, params: dict[str, Any]) -> dict[str, Any]:
        declared = _declared(params)
        tools = []
        for tool in self.tools.values():
            # SHOULD omit x-mcp-file tools for requests that did not declare the extension.
            if _file_slots(tool.input_schema) and declared is None:
                continue
            tools.append(
                {"name": tool.name, "description": tool.description, "inputSchema": tool.input_schema}
            )
        return {"tools": tools}

    # -- tools/call ---------------------------------------------------------
    def _tools_call(self, params: dict[str, Any], principal: str | None) -> dict[str, Any]:
        name = params.get("name")
        tool = self.tools.get(name)  # type: ignore[arg-type]
        if tool is None:
            raise RpcError(INVALID_PARAMS, f"unknown tool: {name}")
        arguments = params.get("arguments") or {}
        declared = _declared(params)
        is_retry = "requestState" in params

        state: dict[str, Any] | None = None
        if is_retry:
            # Retry step 1 and 2: verify requestState, then check what it binds.
            try:
                state = self.codec.verify(params["requestState"])
            except InvalidState as exc:
                raise RpcError(INVALID_PARAMS, "requestState failed verification") from exc
            if (
                state.get("tool") != name
                or state.get("args") != canonical_hash(arguments)
                or state.get("sub") != principal
            ):
                raise RpcError(INVALID_PARAMS, "retry does not match the original call")

        if tool.download_only and "download" not in (declared or {}):
            raise RpcError(
                MISSING_REQUIRED_CLIENT_CAPABILITY,
                "this tool returns its result as a download",
                {"requiredCapabilities": {"extensions": {EXT_ID: {"download": {}}}}},
            )

        try:
            files, pending, inline = self._collect(tool, arguments)
            if state is None and pending:
                if not self.upload:
                    raise ToolError("this server cannot accept these files")
                if "upload" not in (declared or {}):
                    raise RpcError(
                        MISSING_REQUIRED_CLIENT_CAPABILITY,
                        "out-of-band upload needs the upload capability",
                        {"requiredCapabilities": {"extensions": {EXT_ID: {"upload": {}}}}},
                    )
                return self._upload_request(tool, arguments, pending, principal)
            if state is not None:
                received = self._confirm(tool, state, pending)  # step 3
            else:
                received = {}
            received.update(inline)
        except ToolError as exc:
            return _tool_error(str(exc))

        if state is not None and not tool.repeat_safe:
            # Step 4: consume atomically in storage shared by every instance.
            if not self.consumed.consume(state["jti"], state["exp"]):
                raise RpcError(INVALID_PARAMS, "requestState was already used")

        # Step 5: finalize (a copy the target cannot write), then run the tool.
        out = tool.handler(arguments, received)
        return self._result(out, declared)

    def _collect(
        self, tool: Tool, arguments: dict[str, Any]
    ) -> tuple[list[_File], list[_File], dict[str, ReceivedFile]]:
        files: list[_File] = []
        for slot in _file_slots(tool.input_schema):
            if slot.prop not in arguments:
                continue
            value = arguments[slot.prop]
            for meta in value if slot.is_array and isinstance(value, list) else [value]:
                _check_shape(meta)
                files.append(_File(slot, meta))

        ids = [f.meta["id"] for f in files]
        if len(ids) != len(set(ids)):
            raise ToolError("duplicate file id")

        pending: list[_File] = []
        inline: dict[str, ReceivedFile] = {}
        inline_total = 0
        for f in files:
            meta, desc = f.meta, f.slot.descriptor
            fid, size = meta["id"], meta["size"]
            # Checks that need no bytes, before any target is issued.
            if "maxSize" in desc and size > desc["maxSize"]:
                raise ToolError(f"file {fid} is larger than this tool accepts")
            if not _accepts(desc, meta["mimeType"], meta.get("name")):
                raise ToolError(f"file {fid} is not a type this tool accepts")
            if f.slot.digest_required and "digest" not in meta:
                raise ToolError(f"file {fid} needs a digest")

            if size == 0:
                if meta.get("data") not in (None, ""):
                    raise ToolError(f"file {fid}: data does not match size 0")
                self._check_digest(meta, b"")
                inline[fid] = ReceivedFile(fid, meta.get("name"), meta["mimeType"], 0, b"")
            elif "data" in meta:
                try:
                    raw = base64.b64decode(meta["data"], validate=True)
                except binascii.Error as exc:
                    raise ToolError(f"file {fid}: data is undecodable") from exc
                inline_total += len(raw)
                if inline_total > self.max_inline_bytes:
                    raise ToolError("inline files exceed maxInlineBytes")
                if len(raw) != size:
                    raise ToolError(f"file {fid}: data does not match size")
                self._check_digest(meta, raw)
                inline[fid] = ReceivedFile(fid, meta.get("name"), meta["mimeType"], size, raw)
            else:
                pending.append(f)
        return files, pending, inline

    @staticmethod
    def _check_digest(meta: dict[str, Any], data: bytes) -> None:
        if "digest" in meta and meta["digest"]["value"] != sha256_digest(data)["value"]:
            raise ToolError(f"file {meta['id']}: digest does not match")

    def _upload_request(
        self, tool: Tool, arguments: dict[str, Any], pending: list[_File], principal: str | None
    ) -> dict[str, Any]:
        now = self.clock()
        expires_at = now + self.target_ttl
        valid_until = expires_at + self.transfer_window
        state_exp = valid_until + self.retry_window  # covers a transfer started at expiresAt, plus the retry
        uploads, bound = [], {}
        for f in pending:
            key = f"staging/{secrets.token_urlsafe(12)}"
            uploads.append(
                self.store.upload_target(
                    f.meta["id"],
                    key,
                    f.meta["size"],
                    f.meta["mimeType"],
                    expires_at,
                    valid_until,  # never valid after the requestState expires
                    form=self.form_targets,
                )
            )
            bound[f.meta["id"]] = {"key": key, "size": f.meta["size"]}
        request_state = self.codec.issue(
            {
                "tool": tool.name,
                "args": canonical_hash(arguments),
                "sub": principal,
                "upload": True,
                "files": bound,
            },
            state_exp,
        )
        return {"resultType": "upload_required", "uploads": uploads, "requestState": request_state}

    def _confirm(
        self, tool: Tool, state: dict[str, Any], pending: list[_File]
    ) -> dict[str, ReceivedFile]:
        bound = state.get("files", {})
        if sorted(bound) != sorted(f.meta["id"] for f in pending):
            raise ToolError("files do not match the upload request")
        received = {}
        for f in pending:
            meta = f.meta
            key = bound[meta["id"]]["key"]
            obj = self.store.stat(key)
            if obj is None:
                raise ToolError(f"file {meta['id']} has not arrived")
            if len(obj.data) != meta["size"]:
                raise ToolError(f"file {meta['id']} does not match its declared size")
            # A storage-computed SHA-256 verifies a digest; the client's own claim does not.
            if "digest" in meta and meta["digest"]["value"] != obj.sha256:
                raise ToolError(f"file {meta['id']}: digest does not match")
            final_key = "final/" + key.removeprefix("staging/")
            self.store.copy(key, final_key)  # idempotent, so a repeated retry treats it as confirmed
            rf = ReceivedFile(meta["id"], meta.get("name"), meta["mimeType"], meta["size"], self.store.read(final_key))
            if tool.inspect is not None and not tool.inspect(rf):
                self.store.delete(final_key)
                raise ToolError(f"file {meta['id']} is not a type this tool accepts")
            received[meta["id"]] = rf
        return received

    def _result(self, out: ToolOutput, declared: dict[str, Any] | None) -> dict[str, Any]:
        result: dict[str, Any] = {"resultType": "complete", "content": out.content}
        if out.is_error:
            result["isError"] = True
        if out.downloads and "download" in (declared or {}):
            now = self.clock()
            targets = []
            for d in out.downloads:
                key = f"downloads/{secrets.token_urlsafe(12)}"
                self.store.put(key, d.data, d.mime_type)
                targets.append(
                    self.store.download_target(key, d.name, now + self.target_ttl, now + self.target_ttl + self.transfer_window)
                )
            result["_meta"] = {EXT_ID: {"downloads": targets}}
        return result


def _declared(params: dict[str, Any]) -> dict[str, Any] | None:
    caps = (params.get("_meta") or {}).get(CLIENT_CAPS_META) or {}
    settings = (caps.get("extensions") or {}).get(EXT_ID)
    return settings if isinstance(settings, dict) else None


def _tool_error(message: str) -> dict[str, Any]:
    return {"resultType": "complete", "content": [{"type": "text", "text": message}], "isError": True}
