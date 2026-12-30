"""ForgeAgent LSP (Language Server Protocol) subsystem — pure-Python async JSON-RPC 2.0 over stdio."""

from __future__ import annotations

from forge_agent.lsp.client import (
    BUILTIN_LSP_SPECS,
    LSPServerSpec,
    LSPError,
    LSPProtocolError,
    LSPResponseError,
    LSPUnavailableError,
    StdioLSPClient,
    path_to_uri,
    uri_to_path,
)
from forge_agent.lsp.manager import LSPManager, get_lsp_manager, set_lsp_manager

__all__ = [
    "BUILTIN_LSP_SPECS",
    "LSPServerSpec",
    "LSPError",
    "LSPProtocolError",
    "LSPResponseError",
    "LSPUnavailableError",
    "StdioLSPClient",
    "path_to_uri",
    "uri_to_path",
    "LSPManager",
    "get_lsp_manager",
    "set_lsp_manager",
]
