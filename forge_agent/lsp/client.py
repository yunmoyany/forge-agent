"""Standard LSP JSON-RPC 2.0 client over stdio (`Content-Length` framed, never line-delimited).

The client is intentionally dependency-free: only Python's standard library and the repository's
subprocess-safety helpers (`build_scrubbed_env`, Windows Job Object, `kill_process_tree`).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import url2pathname

from forge_agent import __version__
from forge_agent.sandbox.local import (
    attach_windows_process_job,
    build_scrubbed_env,
    kill_process_tree,
)

logger = logging.getLogger(__name__)

_MAX_LSP_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB hard cap per frame (prevents OOM on hostile servers)


class LSPError(RuntimeError):
    """Base class for all LSP client/manager failures."""


class LSPUnavailableError(LSPError):
    """No LSP binary for this language, or the per-server circuit breaker is open."""


class LSPProtocolError(LSPError):
    """Malformed `Content-Length` framing or an oversized frame."""


class LSPResponseError(LSPError):
    """JSON-RPC error object returned by the language server for a specific request."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"LSP error {code}: {message}")
        self.code = code
        self.message = message
        self.data = data


@dataclass(slots=True)
class LSPServerSpec:
    """Declarative description of one language-server binary and the files it handles."""

    language: str
    command: str
    args: list[str] = field(default_factory=list)
    extensions: tuple[str, ...] = ()
    root_markers: tuple[str, ...] = ()
    timeout: float = 15.0


# Priority order: the first binary found on PATH for a language wins.
BUILTIN_LSP_SPECS: list[LSPServerSpec] = [
    LSPServerSpec(
        language="python",
        command="basedpyright-langserver",
        args=["--stdio"],
        extensions=(".py", ".pyi"),
        root_markers=("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", ".git"),
    ),
    LSPServerSpec(
        language="python",
        command="pyright-langserver",
        args=["--stdio"],
        extensions=(".py", ".pyi"),
        root_markers=("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", ".git"),
    ),
    LSPServerSpec(
        language="python",
        command="pylsp",
        args=[],
        extensions=(".py", ".pyi"),
        root_markers=("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", ".git"),
    ),
    LSPServerSpec(
        language="typescript",
        command="typescript-language-server",
        args=["--stdio"],
        extensions=(".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"),
        root_markers=("tsconfig.json", "jsconfig.json", "package.json", ".git"),
    ),
    LSPServerSpec(
        language="go",
        command="gopls",
        args=["serve"],
        extensions=(".go",),
        root_markers=("go.mod", ".git"),
    ),
    LSPServerSpec(
        language="rust",
        command="rust-analyzer",
        args=[],
        extensions=(".rs",),
        root_markers=("Cargo.toml", ".git"),
    ),
]

_EXT_LANGUAGE_ID: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".ts": "typescript",
    ".tsx": "typescriptreact",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascriptreact",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".rs": "rust",
}


def path_to_uri(path: Path) -> str:
    """Convert a filesystem path to a standards-compliant `file://` URI (Windows & POSIX)."""
    return Path(path).resolve().as_uri()


def uri_to_path(uri: str) -> Path | None:
    """Convert an LSP `file://` URI back to a local path; returns None for non-file URIs."""
    if not isinstance(uri, str) or not uri:
        return None
    try:
        parsed = urlparse(uri)
        if parsed.scheme.lower() != "file":
            return None
        # `urllib.request.url2pathname` already percent-decodes once on both Windows
        # (nturl2path) and POSIX (urllib.parse.unquote). Decoding a second time here
        # would turn a literal `%20` in a filename (encoded as `%2520`) into a space.
        path_part = parsed.path
        if parsed.netloc and parsed.netloc.lower() not in {"", "localhost"}:
            path_part = f"//{parsed.netloc}{path_part}"
        local = url2pathname(path_part)
        if os.name == "nt":
            if re.match(r"^[\\/][A-Za-z]:", local):
                local = local[1:]
            if re.match(r"^[a-z]:", local):
                local = local[0].upper() + local[1:]
        return Path(local)
    except Exception:
        return None


def _canonical_uri(uri: str) -> str:
    """Normalize `file://` URIs for cache keys (Windows drive case + percent-encoding)."""
    if not isinstance(uri, str) or not uri:
        return uri
    try:
        parsed = urlparse(uri)
        if parsed.scheme.lower() != "file":
            return uri
        path = uri_to_path(uri)
        if path is None:
            return uri
        return path_to_uri(path)
    except Exception:
        return uri


def language_id_for_path(path: Path) -> str:
    return _EXT_LANGUAGE_ID.get(Path(path).suffix.lower(), "plaintext")


def _normalize_locations(result: Any) -> list[dict[str, Any]]:
    """Normalize LSP `Location | Location[] | LocationLink[] | null` into a flat list of locations."""
    if result is None:
        return []
    if isinstance(result, dict):
        result = [result]
    if not isinstance(result, list):
        return []
    out: list[dict[str, Any]] = []
    for item in result:
        if not isinstance(item, dict):
            continue
        if "uri" in item:
            out.append(item)
            continue
        # LocationLink: targetUri + targetSelectionRange / targetRange
        target_uri = item.get("targetUri") or item.get("targetUri")
        if target_uri:
            out.append(
                {
                    "uri": target_uri,
                    "range": item.get("targetSelectionRange")
                    or item.get("targetRange")
                    or {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 0}},
                }
            )
    return out


class StdioLSPClient:
    """Async LSP JSON-RPC 2.0 client speaking `Content-Length` framed messages over a child process."""

    def __init__(self, spec: LSPServerSpec) -> None:
        self.spec = spec
        self.workspace_root: Path | None = None
        self.server_info: dict[str, Any] = {}
        self.capabilities: dict[str, Any] = {}
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._stderr_tail: deque[str] = deque(maxlen=40)
        self._pending: dict[Any, asyncio.Future[Any]] = {}
        self._next_id: int = 1
        self._write_lock = asyncio.Lock()
        self._win_job: Any = None
        self._alive: bool = False
        self._closing: bool = False
        self._last_error: str = ""
        self._doc_versions: dict[str, int] = {}
        self._doc_texts: dict[str, str] = {}
        self._diagnostics_by_uri: dict[str, list[dict[str, Any]]] = {}
        self._diagnostics_seq: dict[str, int] = {}
        self._published_versions: dict[str, int] = {}
        self._diag_waiters: dict[str, list[asyncio.Future[list[dict[str, Any]]]]] = {}
        self.server_requests_handled: int = 0

    # ------------------------------------------------------------------ lifecycle
    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None

    def is_alive(self) -> bool:
        return bool(
            self._proc is not None
            and self._proc.returncode is None
            and self._alive
            and not self._closing
        )

    def _fail_pending(self, exc: BaseException) -> None:
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending.clear()

    async def start(self, workspace_root: Path) -> dict[str, Any]:
        """Spawn the server, perform `initialize` + `initialized` handshake and return the initialize result."""
        self.workspace_root = Path(workspace_root).resolve()
        merged_env = build_scrubbed_env()
        resolved_cmd = self.spec.command
        import shutil

        resolved_cmd = shutil.which(self.spec.command) or self.spec.command
        popen_kwargs: dict[str, Any] = {}
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        else:
            import subprocess as _subprocess

            popen_kwargs["creationflags"] = getattr(_subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            self._proc = await asyncio.create_subprocess_exec(
                resolved_cmd,
                *[str(a) for a in self.spec.args],
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(self.workspace_root),
                env=merged_env,
                limit=1024 * 1024,
                **popen_kwargs,
            )
        except OSError as exc:
            raise LSPUnavailableError(
                f"Failed to start LSP server '{self.spec.command}': {exc}"
            ) from exc
        try:
            self._win_job = attach_windows_process_job(self._proc.pid)
            self._alive = True
            self._closing = False
            self._reader_task = asyncio.create_task(self._read_loop())
            self._stderr_task = asyncio.create_task(self._drain_stderr())
            root_uri = path_to_uri(self.workspace_root)
            init_result = await self._request(
                "initialize",
                {
                    "processId": os.getpid(),
                    "rootPath": str(self.workspace_root),
                    "rootUri": root_uri,
                    "workspaceFolders": [{"uri": root_uri, "name": self.workspace_root.name or "workspace"}],
                    "capabilities": {
                        "workspace": {
                            "configuration": True,
                            "workspaceFolders": True,
                            "didChangeConfiguration": {"dynamicRegistration": False},
                        },
                        "textDocument": {
                            "synchronization": {"didSave": True, "willSave": False, "dynamicRegistration": False},
                            "hover": {"contentFormat": ["markdown", "plaintext"]},
                            "definition": {"linkSupport": True},
                            "references": {},
                            "rename": {"prepareSupport": True},
                            "publishDiagnostics": {"relatedInformation": True, "versionSupport": True},
                        },
                    },
                    "clientInfo": {"name": "forge-agent", "version": __version__},
                },
                timeout=max(float(self.spec.timeout or 15.0), 8.0),
            )
            self.server_info = dict((init_result or {}).get("serverInfo") or {})
            self.capabilities = dict((init_result or {}).get("capabilities") or {})
            await self._notify("initialized", {})
            return dict(init_result or {})
        except BaseException:
            await self.close()
            raise

    async def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._alive = False
        self._fail_pending(LSPError("LSP client closed"))
        self._wake_diag_waiters()
        tasks = [t for t in (self._reader_task, self._stderr_task) if t is not None]
        for t in tasks:
            t.cancel()
        proc = self._proc
        if proc is not None:
            try:
                if proc.stdin is not None and not proc.stdin.is_closing():
                    proc.stdin.close()
            except Exception:
                pass
            try:
                await kill_process_tree(proc, job=self._win_job)
            except Exception:
                pass
        for t in tasks:
            try:
                await asyncio.wait_for(asyncio.gather(t, return_exceptions=True), timeout=1.0)
            except Exception:
                pass
        self._proc = None
        self._win_job = None
        self._reader_task = None
        self._stderr_task = None

    # ------------------------------------------------------------------ transport
    async def _drain_stderr(self) -> None:
        if self._proc is None or self._proc.stderr is None:
            return
        try:
            while True:
                chunk = await self._proc.stderr.read(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                for line in text.splitlines():
                    if line.strip():
                        self._stderr_tail.append(line.strip()[:400])
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    async def _read_frame(self) -> dict[str, Any] | None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return None
        reader = proc.stdout
        try:
            header = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            return None
        except asyncio.LimitOverrunError as exc:
            raise LSPProtocolError("LSP header exceeds stream buffer limit") from exc
        length: int | None = None
        for line in header.decode("ascii", errors="replace").split("\r\n"):
            if line.lower().startswith("content-length:"):
                try:
                    length = int(line.split(":", 1)[1].strip())
                except ValueError as exc:
                    raise LSPProtocolError(f"Invalid Content-Length header: {line!r}") from exc
        if length is None:
            raise LSPProtocolError("Missing Content-Length header in LSP frame")
        if length <= 0 or length > _MAX_LSP_FRAME_BYTES:
            raise LSPProtocolError(
                f"LSP frame size {length} outside allowed range (1..{_MAX_LSP_FRAME_BYTES})"
            )
        try:
            body = await reader.readexactly(length)
        except asyncio.IncompleteReadError as exc:
            return None
        try:
            msg = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LSPProtocolError(f"Malformed JSON payload in LSP frame: {exc}") from exc
        return msg if isinstance(msg, dict) else None

    async def _read_loop(self) -> None:
        try:
            while True:
                msg = await self._read_frame()
                if msg is None:
                    break
                await self._handle_message(msg)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._last_error = f"{type(exc).__name__}: {exc}"
            logger.debug("LSP reader stopped (%s): %s", self.spec.language, self._last_error)
        finally:
            self._alive = False
            self._fail_pending(LSPError(f"LSP server connection closed ({self._last_error or 'EOF'})"))
            self._wake_diag_waiters()

    def _wake_diag_waiters(self) -> None:
        """Fail every pending diagnostics waiter immediately so a crash cannot masquerade as zero diagnostics."""
        waiters_map = self._diag_waiters
        self._diag_waiters = {}
        exc = LSPError("LSP server connection closed before diagnostics arrived")
        for waiters in waiters_map.values():
            for fut in waiters:
                if not fut.done():
                    try:
                        fut.set_exception(exc)
                        # Mark the exception retrieved; awaiting the future still raises it.
                        if not fut.cancelled():
                            fut.exception()
                    except Exception:
                        pass

    async def _send_message(self, msg: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.returncode is not None:
            raise LSPError("LSP server process is not running")
        body = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        frame = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        async with self._write_lock:
            try:
                proc.stdin.write(frame)
                await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError, RuntimeError, OSError) as exc:
                raise LSPError(f"Failed to write to LSP server: {exc}") from exc

    async def _notify(self, method: str, params: dict[str, Any]) -> None:
        await self._send_message({"jsonrpc": "2.0", "method": method, "params": params})

    async def _request(self, method: str, params: dict[str, Any], *, timeout: float | None = None) -> Any:
        loop = asyncio.get_running_loop()
        mid = self._next_id
        self._next_id += 1
        fut: asyncio.Future[Any] = loop.create_future()
        self._pending[mid] = fut
        try:
            await self._send_message({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
            return await asyncio.wait_for(fut, timeout=float(timeout or self.spec.timeout or 15.0))
        finally:
            self._pending.pop(mid, None)

    # ------------------------------------------------------------------ inbound dispatch
    async def _handle_message(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        if isinstance(method, str):
            if "id" in msg:
                await self._handle_server_request(msg)
            else:
                self._handle_notification(method, msg.get("params") or {})
            return
        # Only a true Response (id present, no method, result/error present) may resolve a pending client request.
        if "id" in msg and ("result" in msg or "error" in msg):
            fut = self._pending.pop(msg.get("id"), None)
            if fut is not None and not fut.done():
                err = msg.get("error")
                if err is not None:
                    if isinstance(err, dict):
                        fut.set_exception(
                            LSPResponseError(
                                int(err.get("code", -32000) or -32000),
                                str(err.get("message") or "Unknown LSP error"),
                                err.get("data"),
                            )
                        )
                    else:
                        fut.set_exception(LSPResponseError(-32000, str(err)))
                else:
                    fut.set_result(msg.get("result"))

    async def _handle_server_request(self, msg: dict[str, Any]) -> None:
        method = str(msg.get("method") or "")
        params = msg.get("params") or {}
        result: Any = None
        try:
            if method == "workspace/configuration":
                items = params.get("items") if isinstance(params, dict) else None
                result = [None for _ in items] if isinstance(items, list) else []
            elif method == "workspace/workspaceFolders":
                if self.workspace_root is not None:
                    result = [{"uri": path_to_uri(self.workspace_root), "name": self.workspace_root.name or "workspace"}]
                else:
                    result = []
            elif method == "workspace/applyEdit":
                result = {"applied": False, "failureReason": "ForgeAgent LSP client is read-only for rename previews."}
            else:
                # window/workDoneProgress/create, client/registerCapability, etc.
                result = None
            self.server_requests_handled += 1
            await self._send_message({"jsonrpc": "2.0", "id": msg.get("id"), "result": result})
        except Exception:
            try:
                await self._send_message(
                    {
                        "jsonrpc": "2.0",
                        "id": msg.get("id"),
                        "error": {"code": -32603, "message": f"Unhandled server request: {method}"},
                    }
                )
            except Exception:
                pass

    def _handle_notification(self, method: str, params: dict[str, Any]) -> None:
        if method == "textDocument/publishDiagnostics" and isinstance(params, dict):
            uri = _canonical_uri(str(params.get("uri") or ""))
            if not uri:
                return
            diags = params.get("diagnostics")
            normalized = [d for d in diags if isinstance(d, dict)] if isinstance(diags, list) else []
            self._diagnostics_by_uri[uri] = normalized
            self._diagnostics_seq[uri] = self._diagnostics_seq.get(uri, 0) + 1
            pub_version = params.get("version")
            if isinstance(pub_version, int) and not isinstance(pub_version, bool):
                self._published_versions[uri] = pub_version
            waiters = self._diag_waiters.pop(uri, [])
            for fut in waiters:
                if not fut.done():
                    fut.set_result(normalized)
        # window/logMessage, $/progress, telemetry/event, etc. are intentionally ignored.

    # ------------------------------------------------------------------ document sync
    async def sync_document(self, file_path: Path, text: str) -> bool:
        """Open/update a document and send `didSave`; returns True when a new version was sent."""
        uri = _canonical_uri(path_to_uri(file_path))
        if uri in self._doc_versions and self._doc_texts.get(uri) == text:
            return False
        language_id = language_id_for_path(file_path)
        if uri not in self._doc_versions:
            version = 1
            self._doc_versions[uri] = version
            await self._notify(
                "textDocument/didOpen",
                {"textDocument": {"uri": uri, "languageId": language_id, "version": version, "text": text}},
            )
        else:
            version = self._doc_versions[uri] + 1
            self._doc_versions[uri] = version
            await self._notify(
                "textDocument/didChange",
                {"textDocument": {"uri": uri, "version": version}, "contentChanges": [{"text": text}]},
            )
        self._doc_texts[uri] = text
        await self._notify("textDocument/didSave", {"textDocument": {"uri": uri}})
        return True

    # ------------------------------------------------------------------ LSP requests (external 1-based line/column)
    async def hover(self, file_path: Path, line: int, character: int) -> dict[str, Any] | None:
        """Return hover info. `line` and `character` are 1-based (converted to LSP's 0-based here)."""
        uri = path_to_uri(file_path)
        pos = {"line": max(0, int(line) - 1), "character": max(0, int(character) - 1)}
        result = await self._request("textDocument/hover", {"textDocument": {"uri": uri}, "position": pos})
        return result if isinstance(result, dict) else None

    async def definition(self, file_path: Path, line: int, character: int) -> list[dict[str, Any]]:
        uri = path_to_uri(file_path)
        pos = {"line": max(0, int(line) - 1), "character": max(0, int(character) - 1)}
        result = await self._request("textDocument/definition", {"textDocument": {"uri": uri}, "position": pos})
        return _normalize_locations(result)

    async def references(
        self, file_path: Path, line: int, character: int, *, include_declaration: bool = True
    ) -> list[dict[str, Any]]:
        uri = path_to_uri(file_path)
        pos = {"line": max(0, int(line) - 1), "character": max(0, int(character) - 1)}
        result = await self._request(
            "textDocument/references",
            {"textDocument": {"uri": uri}, "position": pos, "context": {"includeDeclaration": bool(include_declaration)}},
        )
        return _normalize_locations(result)

    async def prepare_and_preview_rename(
        self, file_path: Path, line: int, character: int, new_name: str
    ) -> dict[str, Any]:
        """Read-only rename preview: calls `prepareRename` + `rename` and never writes to disk."""
        uri = path_to_uri(file_path)
        pos = {"line": max(0, int(line) - 1), "character": max(0, int(character) - 1)}
        # Some servers (e.g. pylsp) support `textDocument/rename` but not `prepareRename`; skip prepare
        # when capabilities advertise no prepareProvider or the server answers MethodNotFound/InvalidRequest.
        rename_cap = self.capabilities.get("renameProvider")
        prepare_supported = True
        if isinstance(rename_cap, dict):
            prepare_supported = bool(rename_cap.get("prepareProvider"))
        elif rename_cap is False:
            prepare_supported = False
        if prepare_supported:
            try:
                prepared = await self._request(
                    "textDocument/prepareRename", {"textDocument": {"uri": uri}, "position": pos}
                )
            except LSPResponseError as exc:
                if exc.code not in {-32601, -32600}:
                    raise
            else:
                if prepared is None or prepared is False:
                    return {"applicable": False, "changes": {}, "files": []}
        result = await self._request(
            "textDocument/rename",
            {"textDocument": {"uri": uri}, "position": pos, "newName": new_name},
        )
        changes: dict[str, list[dict[str, Any]]] = {}
        if isinstance(result, dict):
            raw_changes = result.get("changes")
            if isinstance(raw_changes, dict):
                for u, edits in raw_changes.items():
                    if isinstance(u, str) and isinstance(edits, list):
                        changes.setdefault(u, []).extend(e for e in edits if isinstance(e, dict))
            doc_changes = result.get("documentChanges")
            if isinstance(doc_changes, list):
                for item in doc_changes:
                    if not isinstance(item, dict):
                        continue
                    td = item.get("textDocument")
                    edits = item.get("edits")
                    if isinstance(td, dict) and isinstance(td.get("uri"), str) and isinstance(edits, list):
                        changes.setdefault(td["uri"], []).extend(e for e in edits if isinstance(e, dict))
        if not changes:
            return {"applicable": False, "changes": {}, "files": []}
        return {"applicable": True, "changes": changes, "files": sorted(changes.keys())}

    # ------------------------------------------------------------------ diagnostics cache
    def diagnostics_seq(self, file_path: Path) -> int:
        return self._diagnostics_seq.get(_canonical_uri(path_to_uri(file_path)), 0)

    def cached_diagnostics(self, file_path: Path) -> list[dict[str, Any]]:
        uri = _canonical_uri(path_to_uri(file_path))
        return [dict(d) for d in self._diagnostics_by_uri.get(uri, [])]

    def document_version(self, file_path: Path) -> int | None:
        return self._doc_versions.get(_canonical_uri(path_to_uri(file_path)))

    def published_version(self, file_path: Path) -> int | None:
        return self._published_versions.get(_canonical_uri(path_to_uri(file_path)))

    async def wait_for_diagnostics(
        self, file_path: Path, *, after_seq: int = 0, timeout_s: float = 0.8
    ) -> list[dict[str, Any]] | None:
        """Wait for the next `publishDiagnostics` for this file; returns None on timeout."""
        if not self.is_alive():
            raise LSPError("LSP server connection closed before diagnostics arrived")
        uri = _canonical_uri(path_to_uri(file_path))
        if self._diagnostics_seq.get(uri, 0) > after_seq:
            return self.cached_diagnostics(file_path)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[list[dict[str, Any]]] = loop.create_future()
        self._diag_waiters.setdefault(uri, []).append(fut)
        try:
            return await asyncio.wait_for(fut, timeout=max(0.05, float(timeout_s)))
        except asyncio.TimeoutError:
            return None
        finally:
            waiters = self._diag_waiters.get(uri)
            if waiters and fut in waiters:
                waiters.remove(fut)
            if waiters is not None and not waiters:
                self._diag_waiters.pop(uri, None)
            if fut.done() and not fut.cancelled():
                try:
                    fut.exception()
                except Exception:
                    pass
