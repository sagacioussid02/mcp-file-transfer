"""Prototype of the draft MCP extension ``io.modelcontextprotocol/files``.

Tracks the draft in modelcontextprotocol/experimental-ext-file-uploads
(specification/draft/file-uploads.md) as read on 2026-11-30. The draft can change.
"""

from mcp_files.client import FilesClient, TargetRejected, ToolDidNotRun, UnknownOutcome
from mcp_files.common import EXT_ID, RpcError
from mcp_files.server import FilesServer, ReceivedFile, Tool, ToolOutput, DownloadFile
from mcp_files.storage import LocalObjectStore

__all__ = [
    "EXT_ID",
    "DownloadFile",
    "FilesClient",
    "FilesServer",
    "LocalObjectStore",
    "ReceivedFile",
    "RpcError",
    "TargetRejected",
    "Tool",
    "ToolDidNotRun",
    "ToolOutput",
    "UnknownOutcome",
]
