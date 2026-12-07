"""Standard Model Context Protocol (MCP) JSON-RPC 2.0 clients: Stdio & Streamable HTTP."""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

import httpx

from forge_agent import __version__

MCP_PROTOCOL_VERSION = "2025-03-26"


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
        return f"mcp__{safe_server}__{safe_tool}"


class MCPClient(Protocol):
    config: MCPServerConfig
    server_info: dict[str, Any]

    async def connect(self) -> dict[str, Any]: ...
    async def list_tools(self) -> list[MCPToolDef]: ...
    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]: ...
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
            elif btype == "resource":
                res = block.get("resource") or {}
                parts.append(str(res.get("text") or json.dumps(res, ensure_ascii=False)))
            else:
                parts.append(json.dumps(block, ensure_ascii=False))
        return "\n".join(parts).strip(), is_error

    if "structuredContent" in result:
        return json.dumps(result["structuredContent"], ensure_ascii=False, indent=2), is_error
    return json.dumps(result, ensure_ascii=False), is_error


class StdioMCPClient:
    """Async newline-delimited JSON-RPC 2.0 MCP client over subprocess stdio."""

    def __init__(self, config: MCPServerConfig) -> None:
        self.config = config
        self.server_info: dict[str, Any] = {}
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._next_id: int = 1
        self._write_lock = asyncio.Lock()

    async def connect(self) -> dict[str, Any]:
        if not self.config.command:
            raise ValueError(f"MCP stdio server '{self.config.name}' requires 'command'.")

        merged_env = os.environ.copy()
        merged_env.update(self.config.env)

        self._proc = await asyncio.create_subprocess_exec(
            self.config.command,
            *self.config.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=self.config.cwd,
            env=merged_env,
        )
        self._reader_task = asyncio.create_task(self._read_loop())

        init_res = await self._request(
            "initialize",
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "forge-agent", "version": __version__},
            },
        )
        self.server_info = init_res.get("serverInfo") or {}
        await self._notify("notifications/initialized", {})
        return init_res

    async def _read_loop(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            while True:
                raw_line = await self._proc.stdout.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                req_id = msg.get("id")
                if req_id is not None and req_id in self._pending:
                    fut = self._pending.pop(req_id)
                    if not fut.done():
                        fut.set_result(msg)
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

    async def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = fut

        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        await self._send_json(payload)

        try:
            resp = await asyncio.wait_for(fut, timeout=self.config.timeout)
        except asyncio.TimeoutError as exc:
            self._pending.pop(req_id, None)
            raise TimeoutError(
                f"MCP stdio request '{method}' to '{self.config.name}' timed out after {self.config.timeout}s."
            ) from exc

        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            raise RuntimeError(f"MCP error ({err.get('code')}): {err.get('message')}")
        return resp.get("result") or {}

    async def list_tools(self) -> list[MCPToolDef]:
        res = await self._request("tools/list", {})
        return _parse_mcp_tool_list(self.config.name, res)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        res = await self._request("tools/call", {"name": name, "arguments": arguments})
        return _format_mcp_call_result(res)

    async def close(self) -> None:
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
                try:
                    self._proc.terminate()
                    await asyncio.wait_for(self._proc.wait(), timeout=3.0)
                except Exception:
                    try:
                        self._proc.kill()
                        await self._proc.wait()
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
        self._client = httpx.AsyncClient(
            timeout=config.timeout,
            transport=transport,
        )

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self.config.headers,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    @staticmethod
    def _parse_response(resp: httpx.Response, expected_id: int) -> dict[str, Any]:
        ctype = resp.headers.get("content-type", "").lower()
        if "text/event-stream" in ctype:
            last_obj: dict[str, Any] | None = None
            for line in resp.text.splitlines():
                if line.startswith("data:"):
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    try:
                        parsed = json.loads(raw)
                        if isinstance(parsed, dict):
                            last_obj = parsed
                            if parsed.get("id") == expected_id:
                                return parsed
                    except json.JSONDecodeError:
                        continue
            if last_obj is not None:
                return last_obj
            raise RuntimeError("Empty SSE stream from MCP HTTP server.")
        return resp.json()

    async def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.config.url:
            raise ValueError(f"MCP HTTP server '{self.config.name}' requires 'url'.")
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        resp = await self._client.post(
            self.config.url,
            json=payload,
            headers=self._build_headers(),
        )
        resp.raise_for_status()
        sid = resp.headers.get("mcp-session-id")
        if sid:
            self._session_id = sid

        body = self._parse_response(resp, expected_id=req_id)
        if "error" in body and body["error"] is not None:
            err = body["error"]
            raise RuntimeError(f"MCP HTTP error ({err.get('code')}): {err.get('message')}")
        return body.get("result") or {}

    async def connect(self) -> dict[str, Any]:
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
        res = await self._request("tools/list", {})
        return _parse_mcp_tool_list(self.config.name, res)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        res = await self._request("tools/call", {"name": name, "arguments": arguments})
        return _format_mcp_call_result(res)

    async def close(self) -> None:
        await self._client.aclose()
