"""Standard Model Context Protocol (MCP) JSON-RPC 2.0 clients: Stdio & Streamable HTTP."""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Literal, Protocol, TypeVar

import httpx

from forge_agent import __version__
from forge_agent.core.redaction import redact_text
from forge_agent.sandbox.local import (
    attach_windows_process_job,
    build_scrubbed_env,
    kill_process_tree,
)

logger = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2025-03-26"
_MAX_MCP_PAGES = 20
_MAX_STDIO_FRAME_BYTES = 10 * 1024 * 1024  # 10 MB max single JSON-RPC stdio line
_T = TypeVar("_T")

MCPPolicyMode = Literal["default", "read_only", "require_approval", "deny"]
VALID_MCP_POLICIES: tuple[str, ...] = ("default", "read_only", "require_approval", "deny")


def normalize_mcp_policy(raw: str | None) -> MCPPolicyMode:
    val = (raw or "default").strip().lower()
    if val in VALID_MCP_POLICIES:
        return val  # type: ignore[return-value]
    return "default"


def normalize_mcp_server_key(name: str) -> str:
    return "".join(c if c.isalnum() or c == "_" else "_" for c in (name or "")).lower()


@dataclass(slots=True)
class MCPCircuitBreaker:
    """Per-MCP-server circuit breaker (`closed` -> `open` -> `half_open`) preventing runaway stalls."""

    threshold: int = 3
    cooldown_s: float = 60.0
    state: Literal["closed", "open", "half_open"] = "closed"
    consecutive_failures: int = 0
    total_failures: int = 0
    opened_count: int = 0
    short_circuited_count: int = 0
    last_error: str = ""
    _open_until_mono: float = 0.0
    _half_open_in_flight: bool = False

    def __post_init__(self) -> None:
        try:
            thr = int(self.threshold if self.threshold is not None else 3)
        except (TypeError, ValueError, OverflowError):
            thr = 3
        self.threshold = max(1, min(20, thr))
        try:
            cd = float(self.cooldown_s if self.cooldown_s is not None else 60.0)
        except (TypeError, ValueError, OverflowError):
            cd = 60.0
        if not math.isfinite(cd):
            cd = 60.0
        self.cooldown_s = max(1.0, min(3600.0, cd))

    def allow_request(self, now: float | None = None) -> tuple[bool, float]:
        ts = time.monotonic() if now is None else now
        if self.state == "closed":
            return True, 0.0
        if self.state == "open":
            if ts >= self._open_until_mono:
                self.state = "half_open"
                self._half_open_in_flight = True
                return True, 0.0
            self.short_circuited_count += 1
            return False, max(0.0, self._open_until_mono - ts)
        if self._half_open_in_flight:
            self.short_circuited_count += 1
            return False, min(self.cooldown_s, 5.0)
        self._half_open_in_flight = True
        return True, 0.0

    def release_probe(self) -> None:
        """Release an in-flight half-open probe slot (e.g. on CancelledError)."""
        self._half_open_in_flight = False

    def record_success(self) -> None:
        self.state = "closed"
        self.consecutive_failures = 0
        self._open_until_mono = 0.0
        self._half_open_in_flight = False

    def record_failure(self, error: str = "", now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        prev_state = self.state
        self._half_open_in_flight = False
        self.consecutive_failures += 1
        self.total_failures += 1
        if error:
            self.last_error = redact_text(str(error))[:300]
        if prev_state == "open":
            self._open_until_mono = max(self._open_until_mono, ts + self.cooldown_s)
            return False
        if prev_state == "half_open" or self.consecutive_failures >= self.threshold:
            self.state = "open"
            self.opened_count += 1
            self._open_until_mono = ts + self.cooldown_s
            return True
        return False

    def reset(self) -> None:
        self.state = "closed"
        self.consecutive_failures = 0
        self._open_until_mono = 0.0
        self._half_open_in_flight = False
        self.last_error = ""

    def snapshot(self, now: float | None = None) -> dict[str, Any]:
        ts = time.monotonic() if now is None else now
        eff_state = self.state
        retry_after = 0.0
        if self.state == "open":
            rem = self._open_until_mono - ts
            if rem <= 0.0:
                eff_state = "half_open"
            else:
                retry_after = round(rem, 1)
        return {
            "state": eff_state,
            "consecutive_failures": self.consecutive_failures,
            "threshold": self.threshold,
            "cooldown_s": self.cooldown_s,
            "retry_after_s": retry_after,
            "total_failures": self.total_failures,
            "opened_count": self.opened_count,
            "short_circuited_count": self.short_circuited_count,
            "last_error": self.last_error,
        }


@dataclass(slots=True)
class MCPToolMetrics:
    """Per-tool runtime call latency and failure-rate telemetry."""

    calls: int = 0
    failures: int = 0
    timeouts: int = 0
    short_circuited: int = 0
    total_latency_ms: float = 0.0
    last_latency_ms: int = 0
    last_error: str = ""
    last_called_at: str = ""

    def record(
        self,
        latency_ms: int,
        *,
        ok: bool,
        timed_out: bool = False,
        short_circuited: bool = False,
        error: str = "",
    ) -> None:
        self.calls += 1
        self.last_latency_ms = max(0, int(latency_ms))
        self.total_latency_ms += float(self.last_latency_ms)
        if not ok:
            self.failures += 1
        if timed_out:
            self.timeouts += 1
        if short_circuited:
            self.short_circuited += 1
        if error:
            self.last_error = redact_text(str(error))[:240]
        elif ok:
            self.last_error = ""
        self.last_called_at = datetime.now(timezone.utc).isoformat()

    @property
    def avg_latency_ms(self) -> float:
        return round(self.total_latency_ms / self.calls, 1) if self.calls > 0 else 0.0

    @property
    def failure_rate(self) -> float:
        return round(self.failures / self.calls, 4) if self.calls > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "failures": self.failures,
            "timeouts": self.timeouts,
            "short_circuited": self.short_circuited,
            "failure_rate": self.failure_rate,
            "avg_latency_ms": self.avg_latency_ms,
            "last_latency_ms": self.last_latency_ms,
            "last_error": self.last_error,
            "last_called_at": self.last_called_at,
        }


@dataclass(slots=True)
class MCPServerConfig:
    name: str
    transport: Literal["stdio", "http"] = "stdio"
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    timeout: float = 30.0
    enabled: bool = True
    policy: MCPPolicyMode = "default"
    circuit_breaker_threshold: int = 3
    circuit_breaker_cooldown_s: float = 60.0


@dataclass(slots=True)
class MCPToolDef:
    server_name: str
    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool = False

    @property
    def qualified_name(self) -> str:
        safe_server = "".join(c if c.isalnum() or c == "_" else "_" for c in self.server_name)
        safe_tool = "".join(c if c.isalnum() or c == "_" else "_" for c in self.name)
        raw = f"mcp__{safe_server}__{safe_tool}"
        if len(raw) <= 64:
            return raw
        digest = hashlib.sha256(f"{self.server_name}::{self.name}".encode("utf-8")).hexdigest()[:8]
        return f"{raw[:55]}_{digest}"


@dataclass(slots=True)
class MCPResourceDef:
    server_name: str
    uri: str
    name: str
    description: str = ""
    mime_type: str = "text/plain"

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mime_type": self.mime_type,
        }


@dataclass(slots=True)
class MCPPromptDef:
    server_name: str
    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = field(default_factory=list)

    @property
    def slash_name(self) -> str:
        safe_server = "".join(c if c.isalnum() or c == "_" else "_" for c in self.server_name.lower())
        safe_prompt = "".join(c if c.isalnum() or c == "_" else "_" for c in self.name.lower())
        return f"mcp__{safe_server}__{safe_prompt}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_name": self.server_name,
            "name": self.name,
            "slash_name": self.slash_name,
            "cmd": f"/{self.slash_name}",
            "description": self.description,
            "arguments": self.arguments,
        }


class MCPClient(Protocol):
    config: MCPServerConfig
    server_info: dict[str, Any]

    async def connect(self) -> dict[str, Any]: ...
    async def list_tools(self) -> list[MCPToolDef]: ...
    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]: ...
    async def list_resources(self) -> list[MCPResourceDef]: ...
    async def read_resource(self, uri: str) -> str: ...
    async def list_prompts(self) -> list[MCPPromptDef]: ...
    async def get_prompt(self, name: str, arguments: dict[str, str] | None = None) -> str: ...
    async def close(self) -> None: ...


def _parse_mcp_tool_list(server_name: str, result: dict[str, Any]) -> list[MCPToolDef]:
    tools: list[MCPToolDef] = []
    for item in result.get("tools", []):
        if not isinstance(item, dict) or not item.get("name"):
            continue
        annotations = item.get("annotations") or {}
        read_only = bool(annotations.get("readOnlyHint", False))
        schema = item.get("inputSchema") or {"type": "object", "properties": {}}
        tools.append(
            MCPToolDef(
                server_name=server_name,
                name=str(item["name"]),
                description=str(item.get("description") or f"MCP tool {item['name']} from {server_name}"),
                input_schema=schema,
                read_only=read_only,
            )
        )
    return tools


def _format_mcp_call_result(result: dict[str, Any]) -> tuple[str, bool]:
    is_error = bool(result.get("isError", False))
    content = result.get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if not isinstance(block, dict):
                parts.append(str(block))
                continue
            btype = block.get("type", "text")
            if btype == "text":
                parts.append(str(block.get("text", "")))
            elif btype == "image":
                mime = str(block.get("mimeType") or "image/png")
                b64_len = len(str(block.get("data") or ""))
                parts.append(f"[image ({mime}): {b64_len} base64 chars omitted]")
            elif btype == "resource":
                res = block.get("resource") or {}
                parts.append(str(res.get("text") or json.dumps(res, ensure_ascii=False)))
            else:
                parts.append(json.dumps(block, ensure_ascii=False))
        return "\n".join(parts).strip(), is_error

    if "structuredContent" in result:
        return json.dumps(result["structuredContent"], ensure_ascii=False, indent=2), is_error
    return json.dumps(result, ensure_ascii=False), is_error


def _parse_mcp_resource_list(server_name: str, result: dict[str, Any]) -> list[MCPResourceDef]:
    out: list[MCPResourceDef] = []
    for item in result.get("resources", []):
        if not isinstance(item, dict) or not item.get("uri"):
            continue
        out.append(
            MCPResourceDef(
                server_name=server_name,
                uri=str(item["uri"]),
                name=str(item.get("name") or item["uri"]),
                description=str(item.get("description") or ""),
                mime_type=str(item.get("mimeType") or "text/plain"),
            )
        )
    return out


def _format_mcp_resource_contents(result: dict[str, Any]) -> str:
    contents = result.get("contents")
    if isinstance(contents, list):
        parts: list[str] = []
        for entry in contents:
            if not isinstance(entry, dict):
                parts.append(str(entry))
                continue
            if "text" in entry and entry["text"] is not None:
                parts.append(str(entry["text"]))
            elif "blob" in entry:
                parts.append(
                    f"[binary resource ({entry.get('mimeType', 'application/octet-stream')}): "
                    f"{len(str(entry['blob']))} base64 chars]"
                )
            else:
                parts.append(json.dumps(entry, ensure_ascii=False))
        return "\n\n".join(parts).strip()
    return json.dumps(result, ensure_ascii=False)


def _parse_mcp_prompt_list(server_name: str, result: dict[str, Any]) -> list[MCPPromptDef]:
    out: list[MCPPromptDef] = []
    for item in result.get("prompts", []):
        if not isinstance(item, dict) or not item.get("name"):
            continue
        args = [a for a in (item.get("arguments") or []) if isinstance(a, dict)]
        out.append(
            MCPPromptDef(
                server_name=server_name,
                name=str(item["name"]),
                description=str(item.get("description") or f"MCP prompt {item['name']} from {server_name}"),
                arguments=args,
            )
        )
    return out


def _format_mcp_prompt_messages(result: dict[str, Any]) -> str:
    messages = result.get("messages")
    if not isinstance(messages, list):
        return json.dumps(result, ensure_ascii=False)
    parts: list[str] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, dict):
            if content.get("type") == "text":
                parts.append(str(content.get("text") or ""))
            elif content.get("type") == "resource":
                res = content.get("resource") or {}
                parts.append(str(res.get("text") or json.dumps(res, ensure_ascii=False)))
            else:
                parts.append(json.dumps(content, ensure_ascii=False))
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    parts.append(str(block.get("text") or ""))
                else:
                    parts.append(json.dumps(block, ensure_ascii=False))
    return "\n\n".join(p for p in parts if p).strip()


async def _paginate_mcp_list(
    request_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    method: str,
    server_name: str,
    parser: Callable[[str, dict[str, Any]], list[_T]],
    *,
    allow_not_found: bool = False,
) -> list[_T]:
    """Follow MCP `nextCursor` pagination safely up to `_MAX_MCP_PAGES` pages."""
    items: list[_T] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    for _ in range(_MAX_MCP_PAGES):
        params: dict[str, Any] = {"cursor": cursor} if cursor else {}
        try:
            res = await request_fn(method, params)
        except RuntimeError as exc:
            if allow_not_found and ("-32601" in str(exc) or "not found" in str(exc).lower()):
                return items
            raise
        items.extend(parser(server_name, res))
        next_cursor = res.get("nextCursor")
        if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen_cursors:
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    return items


class StdioMCPClient:
    """Async newline-delimited JSON-RPC 2.0 MCP client over subprocess stdio."""

    def __init__(self, config: MCPServerConfig) -> None:
        self.config = config
        self.server_info: dict[str, Any] = {}
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._stderr_tail: deque[str] = deque(maxlen=40)
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._next_id: int = 1
        self._write_lock = asyncio.Lock()
        self._win_job: Any = None

    async def connect(self) -> dict[str, Any]:
        if not self.config.command:
            raise ValueError(f"MCP stdio server '{self.config.name}' requires 'command'.")

        # Never forward host API keys / tokens to third-party MCP server subprocesses; only explicit config.env is added.
        merged_env = build_scrubbed_env(self.config.env)

        resolved_cmd = shutil.which(self.config.command) or self.config.command
        popen_kwargs: dict[str, Any] = {}
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True
        else:
            import subprocess as _subprocess

            popen_kwargs["creationflags"] = getattr(_subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            self._proc = await asyncio.create_subprocess_exec(
                resolved_cmd,
                *self.config.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=self.config.cwd,
                env=merged_env,
                limit=10 * 1024 * 1024,  # 10 MB line buffer (avoids 64 KiB LimitOverrunError on large JSON-RPC payloads)
                **popen_kwargs,
            )
            self._win_job = attach_windows_process_job(self._proc.pid)
            self._reader_task = asyncio.create_task(self._read_loop())
            self._stderr_task = asyncio.create_task(self._drain_stderr())

            init_res = await self._request(
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "forge-agent", "version": __version__},
                },
                timeout_override=max(self.config.timeout, 5.0),
            )
            self.server_info = init_res.get("serverInfo") or {}
            await self._notify("notifications/initialized", {})
            return init_res
        except BaseException:
            await self.close()
            raise

    async def _drain_stderr(self) -> None:
        """Continuously drain stderr into a small ring buffer so noisy MCP servers never deadlock on a full pipe."""
        if self._proc is None or self._proc.stderr is None:
            return
        try:
            while True:
                chunk = await self._proc.stderr.read(4096)
                if not chunk:
                    break
                for ln in chunk.decode("utf-8", errors="replace").splitlines():
                    if ln.strip():
                        self._stderr_tail.append(ln[:300])
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    def is_alive(self) -> bool:
        return (
            self._proc is not None
            and self._proc.returncode is None
            and self._reader_task is not None
            and not self._reader_task.done()
        )

    async def reconnect(self) -> dict[str, Any]:
        await self.close()
        return await self.connect()

    def _handle_stdio_line(self, raw_line: bytes) -> None:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            return
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return
        if not isinstance(msg, dict):
            return
        # Ignore server-initiated requests/notifications so matching server IDs never hijack client requests.
        if "method" in msg or ("result" not in msg and "error" not in msg):
            return
        req_id = msg.get("id")
        if req_id is not None and req_id in self._pending:
            fut = self._pending.pop(req_id)
            if not fut.done():
                fut.set_result(msg)

    async def _read_loop(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        buf = bytearray()
        discarding = False
        try:
            while True:
                chunk = await self._proc.stdout.read(65536)
                if not chunk:
                    if buf and not discarding:
                        self._handle_stdio_line(bytes(buf))
                    break
                pos = 0
                n = len(chunk)
                while pos < n:
                    nl = chunk.find(b"\n", pos)
                    if discarding:
                        if nl == -1:
                            break
                        discarding = False
                        pos = nl + 1
                        continue
                    if nl != -1:
                        piece_len = nl - pos
                        if len(buf) + piece_len > _MAX_STDIO_FRAME_BYTES:
                            logger.warning(
                                "MCP stdio server '%s' emitted oversized frame (>%d bytes); skipping frame.",
                                self.config.name,
                                _MAX_STDIO_FRAME_BYTES,
                            )
                            buf.clear()
                        else:
                            if buf:
                                buf.extend(chunk[pos:nl])
                                line_bytes = bytes(buf)
                                buf.clear()
                            else:
                                line_bytes = chunk[pos:nl]
                            self._handle_stdio_line(line_bytes)
                        pos = nl + 1
                    else:
                        piece_len = n - pos
                        if len(buf) + piece_len > _MAX_STDIO_FRAME_BYTES:
                            logger.warning(
                                "MCP stdio server '%s' emitted oversized frame (>%d bytes); skipping frame.",
                                self.config.name,
                                _MAX_STDIO_FRAME_BYTES,
                            )
                            buf.clear()
                            discarding = True
                        else:
                            buf.extend(chunk[pos:])
                        break
        except asyncio.CancelledError:
            pass
        finally:
            # Fail any still-waiting requests if subprocess exited unexpectedly
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(
                        RuntimeError(f"MCP stdio server '{self.config.name}' disconnected.")
                    )
            self._pending.clear()

    async def _send_json(self, payload: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError(f"MCP stdio server '{self.config.name}' is not connected.")
        data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        async with self._write_lock:
            self._proc.stdin.write(data)
            await self._proc.stdin.drain()

    async def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._send_json(payload)

    async def _request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_override: float | None = None,
    ) -> dict[str, Any]:
        if not self.is_alive():
            raise RuntimeError(f"MCP stdio server '{self.config.name}' is not connected.")
        req_id = self._next_id
        self._next_id += 1
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = fut

        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        eff_timeout = self.config.timeout if timeout_override is None else timeout_override
        try:
            await self._send_json(payload)
            resp = await asyncio.wait_for(fut, timeout=eff_timeout)
        except asyncio.TimeoutError as exc:
            raise TimeoutError(
                f"MCP stdio request '{method}' to '{self.config.name}' timed out after {eff_timeout}s."
            ) from exc
        finally:
            self._pending.pop(req_id, None)

        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            raise RuntimeError(f"MCP error ({err.get('code')}): {err.get('message')}")
        return resp.get("result") or {}

    async def list_tools(self) -> list[MCPToolDef]:
        return await _paginate_mcp_list(
            self._request, "tools/list", self.config.name, _parse_mcp_tool_list
        )

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        res = await self._request("tools/call", {"name": name, "arguments": arguments})
        return _format_mcp_call_result(res)

    async def list_resources(self) -> list[MCPResourceDef]:
        return await _paginate_mcp_list(
            self._request,
            "resources/list",
            self.config.name,
            _parse_mcp_resource_list,
            allow_not_found=True,
        )

    async def read_resource(self, uri: str) -> str:
        res = await self._request("resources/read", {"uri": uri})
        return _format_mcp_resource_contents(res)

    async def list_prompts(self) -> list[MCPPromptDef]:
        return await _paginate_mcp_list(
            self._request,
            "prompts/list",
            self.config.name,
            _parse_mcp_prompt_list,
            allow_not_found=True,
        )

    async def get_prompt(self, name: str, arguments: dict[str, str] | None = None) -> str:
        params: dict[str, Any] = {"name": name}
        if arguments:
            params["arguments"] = arguments
        res = await self._request("prompts/get", params)
        return _format_mcp_prompt_messages(res)

    async def close(self) -> None:
        if self._stderr_task is not None:
            self._stderr_task.cancel()
            try:
                await self._stderr_task
            except asyncio.CancelledError:
                pass
            self._stderr_task = None
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass
            self._reader_task = None
        if self._proc is not None:
            if self._proc.stdin is not None:
                try:
                    self._proc.stdin.close()
                except Exception:
                    pass
            if self._proc.returncode is None:
                # Give the process group a brief graceful SIGTERM window before killing the entire tree.
                if os.name != "nt" and self._proc.pid:
                    import signal as _signal

                    try:
                        os.killpg(self._proc.pid, _signal.SIGTERM)
                    except (ProcessLookupError, PermissionError, OSError):
                        pass
                    try:
                        await asyncio.wait_for(self._proc.wait(), timeout=1.5)
                    except Exception:
                        pass
            # Always run tree cleanup even if top shell already exited (reaps orphaned grandchildren in pgid).
            try:
                await kill_process_tree(self._proc, job=self._win_job)
            except Exception:
                pass
            self._win_job = None
            transport = getattr(self._proc, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
            self._proc = None


class StreamableHttpMCPClient:
    """Async MCP client over Streamable HTTP (JSON-RPC 2.0 POST supporting JSON and SSE replies)."""

    def __init__(self, config: MCPServerConfig, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.config = config
        self.server_info: dict[str, Any] = {}
        self._session_id: str | None = None
        self._next_id: int = 1
        self._transport = transport
        self._client = httpx.AsyncClient(
            timeout=config.timeout,
            transport=transport,
            trust_env=False,
        )

    def is_alive(self) -> bool:
        return not self._client.is_closed

    async def reconnect(self) -> dict[str, Any]:
        self._session_id = None
        if self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=self.config.timeout,
                transport=self._transport,
                trust_env=False,
            )
        return await self.connect()

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            **self.config.headers,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    @staticmethod
    def _parse_sse_events(lines: list[str], expected_id: int) -> dict[str, Any] | None:
        """Parse single-line and multi-line SSE `data:` frames; ONLY accept frames for `expected_id`."""
        last_matched: dict[str, Any] | None = None
        data_buf: list[str] = []

        def _flush() -> dict[str, Any] | None:
            nonlocal last_matched
            if not data_buf:
                return None
            raw = "\n".join(data_buf).strip()
            data_buf.clear()
            if not raw or raw == "[DONE]":
                return None
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                return None
            if (
                isinstance(parsed, dict)
                and parsed.get("id") == expected_id
                and "method" not in parsed
                and ("result" in parsed or "error" in parsed)
            ):
                last_matched = parsed
                return parsed
            return None

        for line in lines:
            if line == "":
                hit = _flush()
                if hit is not None:
                    return hit
            elif line.startswith("data:"):
                val = line[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_buf.append(val)
        hit = _flush()
        return hit if hit is not None else last_matched

    async def _request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        _retry_session: bool = True,
    ) -> dict[str, Any]:
        if not self.config.url:
            raise ValueError(f"MCP HTTP server '{self.config.name}' requires 'url'.")
        from forge_agent.core.providers import validate_provider_url_async

        ok_url, url_err = await validate_provider_url_async(self.config.url)
        if not ok_url:
            raise ValueError(url_err)

        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        max_bytes = 4 * 1024 * 1024
        total_deadline = max(5.0, min(120.0, float(self.config.timeout or 30.0)))
        sent_session_id = self._session_id
        retry_expired_session = False
        body: Any = None
        try:
            async with asyncio.timeout(total_deadline):
                async with self._client.stream(
                    "POST",
                    self.config.url,
                    json=payload,
                    headers=self._build_headers(),
                ) as resp:
                    if (
                        resp.status_code in (404, 410)
                        and sent_session_id
                        and _retry_session
                        and method != "initialize"
                    ):
                        retry_expired_session = True
                    else:
                        resp.raise_for_status()
                        sid = resp.headers.get("mcp-session-id")
                        if sid:
                            self._session_id = sid
                        ctype = resp.headers.get("content-type", "").lower()

                        if "text/event-stream" in ctype:
                            seen_lines: list[str] = []
                            data_buf: list[str] = []
                            total_bytes = 0
                            matched_obj: dict[str, Any] | None = None
                            async for line in resp.aiter_lines():
                                total_bytes += len(line.encode("utf-8", errors="ignore")) + 1
                                if total_bytes > max_bytes:
                                    raise RuntimeError("MCP HTTP SSE stream exceeded 4 MB safety limit.")
                                if len(seen_lines) < 20_000:
                                    seen_lines.append(line)
                                if line == "":
                                    if data_buf:
                                        raw = "\n".join(data_buf).strip()
                                        data_buf.clear()
                                        if raw and raw != "[DONE]":
                                            try:
                                                parsed = json.loads(raw)
                                                if (
                                                    isinstance(parsed, dict)
                                                    and parsed.get("id") == req_id
                                                    and "method" not in parsed
                                                    and ("result" in parsed or "error" in parsed)
                                                ):
                                                    matched_obj = parsed
                                                    break
                                            except json.JSONDecodeError:
                                                pass
                                elif line.startswith("data:"):
                                    val = line[5:]
                                    if val.startswith(" "):
                                        val = val[1:]
                                    data_buf.append(val)
                            body = matched_obj or self._parse_sse_events(seen_lines, expected_id=req_id)
                            if body is None:
                                raise RuntimeError("Empty SSE stream or missing matching response id from MCP HTTP server.")
                        else:
                            buf = bytearray()
                            async for chunk in resp.aiter_bytes():
                                buf.extend(chunk)
                                if len(buf) > max_bytes:
                                    raise RuntimeError("MCP HTTP JSON response exceeded 4 MB safety limit.")
                            body = json.loads(bytes(buf).decode("utf-8", errors="replace"))
        except TimeoutError as exc:
            raise TimeoutError(
                f"MCP HTTP request '{method}' to '{self.config.name}' timed out after {total_deadline:.0f}s."
            ) from exc

        if retry_expired_session:
            self._session_id = None
            await self.connect()
            return await self._request(method, params, _retry_session=False)

        if not isinstance(body, dict):
            raise RuntimeError("MCP HTTP server returned a non-object JSON-RPC response.")

        if "error" in body and body["error"] is not None:
            err = body["error"]
            raise RuntimeError(f"MCP HTTP error ({err.get('code')}): {err.get('message')}")
        return body.get("result") or {}

    async def connect(self) -> dict[str, Any]:
        self._session_id = None
        init_res = await self._request(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "forge-agent", "version": __version__},
            },
        )
        self.server_info = init_res.get("serverInfo") or {}
        # Best-effort initialized notification (some servers return 202 Accepted / 204)
        try:
            await self._client.post(
                self.config.url,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                headers=self._build_headers(),
            )
        except Exception:
            pass
        return init_res

    async def list_tools(self) -> list[MCPToolDef]:
        return await _paginate_mcp_list(
            self._request, "tools/list", self.config.name, _parse_mcp_tool_list
        )

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        res = await self._request("tools/call", {"name": name, "arguments": arguments})
        return _format_mcp_call_result(res)

    async def list_resources(self) -> list[MCPResourceDef]:
        return await _paginate_mcp_list(
            self._request,
            "resources/list",
            self.config.name,
            _parse_mcp_resource_list,
            allow_not_found=True,
        )

    async def read_resource(self, uri: str) -> str:
        res = await self._request("resources/read", {"uri": uri})
        return _format_mcp_resource_contents(res)

    async def list_prompts(self) -> list[MCPPromptDef]:
        return await _paginate_mcp_list(
            self._request,
            "prompts/list",
            self.config.name,
            _parse_mcp_prompt_list,
            allow_not_found=True,
        )

    async def get_prompt(self, name: str, arguments: dict[str, str] | None = None) -> str:
        params: dict[str, Any] = {"name": name}
        if arguments:
            params["arguments"] = arguments
        res = await self._request("prompts/get", params)
        return _format_mcp_prompt_messages(res)

    async def close(self) -> None:
        if self._session_id and self.config.url:
            try:
                await self._client.delete(self.config.url, headers=self._build_headers(), timeout=3.0)
            except Exception:
                pass
            self._session_id = None
        await self._client.aclose()
