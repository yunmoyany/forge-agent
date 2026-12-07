"""MCP Manager: loads server configs, maintains connections, and mounts MCP tools into ToolRegistry."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.mcp.client import (
    MCPClient,
    MCPServerConfig,
    MCPToolDef,
    StdioMCPClient,
    StreamableHttpMCPClient,
)
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry


@dataclass(slots=True)
class ConnectedMCPServer:
    config: MCPServerConfig
    client: MCPClient
    tools: list[MCPToolDef] = field(default_factory=list)
    error: str | None = None


class MCPManager:
    """Manages multiple MCP servers and bridges their remote tools into ForgeAgent's ToolRegistry."""

    def __init__(self) -> None:
        self._servers: dict[str, ConnectedMCPServer] = {}
        self._failed: dict[str, str] = {}

    @staticmethod
    def load_configs_from_file(config_path: Path) -> list[MCPServerConfig]:
        """Parse standard `{"mcpServers": { ... }}` JSON configuration."""
        if not config_path.exists():
            return []
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        servers_map = raw.get("mcpServers") if isinstance(raw, dict) else None
        if not isinstance(servers_map, dict):
            return []

        configs: list[MCPServerConfig] = []
        for name, spec in servers_map.items():
            if not isinstance(spec, dict):
                continue
            if spec.get("enabled") is False:
                continue
            transport = spec.get("transport")
            if not transport:
                transport = "http" if spec.get("url") else "stdio"
            configs.append(
                MCPServerConfig(
                    name=str(name),
                    transport="http" if transport in {"http", "streamable_http", "sse"} else "stdio",
                    command=str(spec.get("command") or ""),
                    args=[str(a) for a in (spec.get("args") or [])],
                    env={str(k): str(v) for k, v in (spec.get("env") or {}).items()},
                    cwd=str(spec["cwd"]) if spec.get("cwd") else None,
                    url=str(spec.get("url") or ""),
                    headers={str(k): str(v) for k, v in (spec.get("headers") or {}).items()},
                    timeout=float(spec.get("timeout", 30.0)),
                    enabled=True,
                )
            )
        return configs

    async def connect_server(
        self,
        config: MCPServerConfig,
        client_override: MCPClient | None = None,
    ) -> list[MCPToolDef]:
        if config.name in self._servers:
            await self.disconnect_server(config.name)

        client: MCPClient
        if client_override is not None:
            client = client_override
        elif config.transport == "http":
            client = StreamableHttpMCPClient(config)
        else:
            client = StdioMCPClient(config)

        try:
            await client.connect()
            tools = await client.list_tools()
        except Exception as exc:
            await client.close()
            self._failed[config.name] = f"{type(exc).__name__}: {exc}"
            raise

        self._failed.pop(config.name, None)
        self._servers[config.name] = ConnectedMCPServer(
            config=config,
            client=client,
            tools=tools,
        )
        return tools

    def save_configs_to_file(self, config_path: Path) -> None:
        """Persist currently connected MCP server configs in standard `{"mcpServers": {...}}` JSON."""
        config_path.parent.mkdir(parents=True, exist_ok=True)
        servers_map: dict[str, Any] = {}
        for name, entry in self._servers.items():
            c = entry.config
            if c.transport == "http":
                item: dict[str, Any] = {
                    "transport": "http",
                    "url": c.url,
                    "timeout": c.timeout,
                    "enabled": True,
                }
                if c.headers:
                    item["headers"] = c.headers
            else:
                item = {
                    "transport": "stdio",
                    "command": c.command,
                    "args": c.args,
                    "timeout": c.timeout,
                    "enabled": True,
                }
                if c.env:
                    item["env"] = c.env
                if c.cwd:
                    item["cwd"] = c.cwd
            servers_map[name] = item
        config_path.write_text(
            json.dumps({"mcpServers": servers_map}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    async def connect_from_dict(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Connect MCP servers from a parsed `{"mcpServers": {...}}` JSON object."""
        servers_map = raw.get("mcpServers") if isinstance(raw, dict) else None
        if not isinstance(servers_map, dict):
            raise ValueError('JSON must contain a top-level "mcpServers" object.')
        connected: list[str] = []
        errors: dict[str, str] = {}
        for name, spec in servers_map.items():
            if not isinstance(spec, dict) or spec.get("enabled") is False:
                continue
            transport = spec.get("transport") or ("http" if spec.get("url") else "stdio")
            cfg = MCPServerConfig(
                name=str(name),
                transport="http" if transport in {"http", "streamable_http", "sse"} else "stdio",
                command=str(spec.get("command") or ""),
                args=[str(a) for a in (spec.get("args") or [])],
                env={str(k): str(v) for k, v in (spec.get("env") or {}).items()},
                cwd=str(spec["cwd"]) if spec.get("cwd") else None,
                url=str(spec.get("url") or ""),
                headers={str(k): str(v) for k, v in (spec.get("headers") or {}).items()},
                timeout=float(spec.get("timeout", 30.0)),
                enabled=True,
            )
            try:
                await self.connect_server(cfg)
                connected.append(cfg.name)
            except Exception as exc:
                errors[cfg.name] = f"{type(exc).__name__}: {exc}"
        return {"connected": connected, "errors": errors}

    async def connect_from_file(self, config_path: Path) -> dict[str, Any]:
        configs = self.load_configs_from_file(config_path)
        connected: list[str] = []
        errors: dict[str, str] = {}
        for cfg in configs:
            try:
                await self.connect_server(cfg)
                connected.append(cfg.name)
            except Exception as exc:
                errors[cfg.name] = f"{type(exc).__name__}: {exc}"
        return {"connected": connected, "errors": errors}

    async def disconnect_server(self, name: str) -> bool:
        entry = self._servers.pop(name, None)
        if entry is None:
            return False
        await entry.client.close()
        return True

    async def close_all(self) -> None:
        for name in list(self._servers.keys()):
            await self.disconnect_server(name)

    def list_tools(self) -> list[MCPToolDef]:
        result: list[MCPToolDef] = []
        for entry in self._servers.values():
            result.extend(entry.tools)
        return result

    def mount_into_registry(self, registry: ToolRegistry) -> list[str]:
        """Register all discovered MCP tools into ToolRegistry without altering the core loop."""
        mounted_names: list[str] = []
        for entry in self._servers.values():
            for tool_def in entry.tools:
                qname = tool_def.qualified_name

                def _make_handler(
                    client: MCPClient, remote_name: str, server_name: str
                ):
                    async def _handler(
                        arguments: dict[str, Any], ctx: ToolContext
                    ) -> ToolExecutionResult:
                        text, is_error = await client.call_tool(remote_name, arguments)
                        return ToolExecutionResult(
                            output=text,
                            is_error=is_error,
                            metadata={
                                "mcp_server": server_name,
                                "mcp_tool": remote_name,
                            },
                        )

                    return _handler

                registry.register(
                    Tool(
                        name=qname,
                        description=f"[MCP:{entry.config.name}] {tool_def.description}",
                        parameters=tool_def.input_schema,
                        handler=_make_handler(entry.client, tool_def.name, entry.config.name),
                        read_only=tool_def.read_only,
                    )
                )
                mounted_names.append(qname)
        return mounted_names

    def status_summary(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for name, entry in self._servers.items():
            rows.append(
                {
                    "name": name,
                    "transport": entry.config.transport,
                    "status": "connected",
                    "server_info": entry.client.server_info,
                    "tools": [
                        {
                            "name": t.name,
                            "qualified_name": t.qualified_name,
                            "description": t.description,
                            "read_only": t.read_only,
                        }
                        for t in entry.tools
                    ],
                }
            )
        for name, err in self._failed.items():
            rows.append(
                {
                    "name": name,
                    "transport": "unknown",
                    "status": "error",
                    "error": err,
                    "tools": [],
                }
            )
        return rows
