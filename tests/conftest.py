from __future__ import annotations

from typing import Any

import pytest

from mcp_files import DownloadFile, FilesClient, FilesServer, LocalObjectStore, Tool, ToolOutput

SAVED: dict[str, bytes] = {}


def save_to_folder(args: dict[str, Any], files: dict[str, Any]) -> ToolOutput:
    f = files[args["file"]["id"]]
    SAVED[f"{args['folderId']}/{f.name}"] = f.data
    return ToolOutput([{"type": "text", "text": f"Saved {f.name} ({f.size} bytes)."}])


def export_orders(args: dict[str, Any], files: dict[str, Any]) -> ToolOutput:
    csv = b"id,total\n" + b"".join(f"{i},{i * 3}\n".encode() for i in range(1000))
    return ToolOutput(
        [{"type": "text", "text": "Exported q3-orders.csv."}],
        downloads=[DownloadFile("q3-orders.csv", "text/csv", csv)],
    )


def file_schema(accept: list[str] | None = None, max_size: int | None = None, digest: bool = False) -> dict[str, Any]:
    desc: dict[str, Any] = {}
    if accept:
        desc["accept"] = accept
    if max_size is not None:
        desc["maxSize"] = max_size
    required = ["id", "mimeType", "size"] + (["digest"] if digest else [])
    return {
        "type": "object",
        "x-mcp-file": desc,
        "properties": {
            "id": {"type": "string", "minLength": 1, "maxLength": 128},
            "name": {"type": "string"},
            "mimeType": {"type": "string"},
            "size": {"type": "integer", "minimum": 0},
            "digest": {
                "type": "object",
                "properties": {"algorithm": {"const": "sha-256"}, "value": {"type": "string"}},
                "required": ["algorithm", "value"],
            },
            "data": {"type": "string"},
        },
        "required": required,
    }


SAVE_SCHEMA = {
    "type": "object",
    "properties": {
        "folderId": {"type": "string"},
        "file": file_schema(accept=["application/pdf"], max_size=150 * 1024 * 1024),
    },
    "required": ["folderId", "file"],
}


@pytest.fixture
def store():
    with LocalObjectStore() as s:
        yield s


@pytest.fixture
def server(store):
    SAVED.clear()
    srv = FilesServer(store, signing_key=b"k" * 32, max_inline_bytes=1024)
    srv.register(Tool("save_to_folder", SAVE_SCHEMA, save_to_folder, repeat_safe=False))
    srv.register(
        Tool("export_orders", {"type": "object", "properties": {}}, export_orders, download_only=True)
    )
    return srv


class Recorder:
    """In-process MCP transport that records every request, for assertions."""

    def __init__(self, server: FilesServer, principal: str | None = "user-1") -> None:
        self.server = server
        self.principal = principal
        self.sent: list[dict[str, Any]] = []
        self.rewrite = None  # optional hook to tamper with responses

    def __call__(self, request: dict[str, Any]) -> dict[str, Any]:
        self.sent.append(request)
        response = self.server.handle(request, self.principal)
        return self.rewrite(request, response) if self.rewrite else response


@pytest.fixture
def transport(server):
    return Recorder(server)


@pytest.fixture
def client(transport):
    return FilesClient(transport, allow_http_loopback=True)


def pdf(n: int) -> bytes:
    return b"%PDF-1.7\n" + bytes(i % 251 for i in range(n - 9))
