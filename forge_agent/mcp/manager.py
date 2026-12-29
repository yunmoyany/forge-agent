"""MCP Manager: loads server configs, maintains connections, and mounts MCP tools into ToolRegistry."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.crypto import SecretCipher, is_encrypted_secret
from forge_agent.core.redaction import redact_text
from forge_agent.mcp.client import (
    MCPCircuitBreaker,
    MCPClient,
    MCPPromptDef,
    MCPResourceDef,
    MCPServerConfig,
    MCPToolDef,
    MCPToolMetrics,
    StdioMCPClient,
    StreamableHttpMCPClient,
    VALID_MCP_POLICIES,
    normalize_mcp_policy,
)
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry

_MAX_MCP_TOOL_DESC_CHARS = 800


@dataclass(slots=True)
class ConnectedMCPServer:
    config: MCPServerConfig
    client: MCPClient
    tools: list[MCPToolDef] = field(default_factory=list)
    resources: list[MCPResourceDef] = field(default_factory=list)
    prompts: list[MCPPromptDef] = field(default_factory=list)
    breaker: MCPCircuitBreaker = field(default_factory=MCPCircuitBreaker)
    tool_metrics: dict[str, MCPToolMetrics] = field(default_factory=dict)
    error: str | None = None


class MCPManager:
    """Manages multiple MCP servers and bridges their remote tools into ForgeAgent's ToolRegistry."""

    def __init__(self) -> None:
        self._servers: dict[str, ConnectedMCPServer] = {}
        self._failed: dict[str, str] = {}

    @staticmethod
    def _decrypt_map(raw_map: Any, cipher: SecretCipher) -> dict[str, str]:
        if not isinstance(raw_map, dict):
            return {}
        out: dict[str, str] = {}
        for k, v in raw_map.items():
            s = str(v)
            if is_encrypted_secret(s):
                try:
                    out[str(k)] = cipher.decrypt(s)
                except ValueError:
                    out[str(k)] = ""
            else:
                out[str(k)] = s
        return out

    @staticmethod
    def _encrypt_map(raw_map: dict[str, str], cipher: SecretCipher) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in raw_map.items():
            if not v:
                out[k] = ""
            elif is_encrypted_secret(v):
                out[k] = v
            else:
                out[k] = cipher.encrypt(v)
        return out

    @staticmethod
    def load_configs_from_file(config_path: Path) -> list[MCPServerConfig]:
        """Parse standard `{"mcpServers": { ... }}` JSON configuration (decrypting enc:v1 secrets)."""
        if not config_path.exists():
            return []
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        servers_map = raw.get("mcpServers") if isinstance(raw, dict) else None
        if not isinstance(servers_map, dict):
            return []

        cipher = SecretCipher(config_path.parent)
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
                    env=MCPManager._decrypt_map(spec.get("env"), cipher),
                    cwd=str(spec["cwd"]) if spec.get("cwd") else None,
                    url=str(spec.get("url") or ""),
                    headers=MCPManager._decrypt_map(spec.get("headers"), cipher),
                    timeout=float(spec.get("timeout", 30.0)),
                    enabled=True,
                    policy=normalize_mcp_policy(spec.get("policy")),
                    circuit_breaker_threshold=max(1, min(20, int(spec.get("circuit_breaker_threshold", 3) or 3))),
                    circuit_breaker_cooldown_s=max(
                        1.0, min(3600.0, float(spec.get("circuit_breaker_cooldown_s", 60.0) or 60.0))
                    ),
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

        # Best-effort discovery of MCP Resources and Prompts (optional per MCP spec)
        resources: list[MCPResourceDef] = []
        prompts: list[MCPPromptDef] = []
        if hasattr(client, "list_resources"):
            try:
                resources = await client.list_resources()
            except Exception:
                resources = []
        if hasattr(client, "list_prompts"):
            try:
                prompts = await client.list_prompts()
            except Exception:
                prompts = []

        self._failed.pop(config.name, None)
        tools_sorted = sorted(tools, key=lambda t: (t.server_name, t.name))
        resources_sorted = sorted(resources, key=lambda r: (r.server_name, r.uri))
        prompts_sorted = sorted(prompts, key=lambda p: (p.server_name, p.name))
        self._servers[config.name] = ConnectedMCPServer(
            config=config,
            client=client,
            tools=tools_sorted,
            resources=resources_sorted,
            prompts=prompts_sorted,
            breaker=MCPCircuitBreaker(
                threshold=config.circuit_breaker_threshold,
                cooldown_s=config.circuit_breaker_cooldown_s,
            ),
            tool_metrics={t.name: MCPToolMetrics() for t in tools_sorted},
        )
        return tools_sorted

    def save_configs_to_file(self, config_path: Path) -> None:
        """Persist connected MCP configs while preserving temporarily unreachable/failed configs on disk."""
        config_path.parent.mkdir(parents=True, exist_ok=True)
        existing_map: dict[str, Any] = {}
        if config_path.is_file():
            try:
                raw_old = json.loads(config_path.read_text(encoding="utf-8"))
                if isinstance(raw_old, dict) and isinstance(raw_old.get("mcpServers"), dict):
                    existing_map = dict(raw_old["mcpServers"])
            except (OSError, json.JSONDecodeError):
                existing_map = {}

        servers_map: dict[str, Any] = {}
        # Preserve failed servers' saved definitions so a transient outage never wipes user config
        for failed_name in self._failed:
            if failed_name in existing_map:
                servers_map[failed_name] = existing_map[failed_name]

        cipher = SecretCipher(config_path.parent)
        for name, entry in self._servers.items():
            c = entry.config
            if c.transport == "http":
                item: dict[str, Any] = {
                    "transport": "http",
                    "url": c.url,
                    "timeout": c.timeout,
                    "enabled": True,
                    "policy": normalize_mcp_policy(c.policy),
                    "circuit_breaker_threshold": c.circuit_breaker_threshold,
                    "circuit_breaker_cooldown_s": c.circuit_breaker_cooldown_s,
                }
                if c.headers:
                    item["headers"] = self._encrypt_map(c.headers, cipher)
            else:
                item = {
                    "transport": "stdio",
                    "command": c.command,
                    "args": c.args,
                    "timeout": c.timeout,
                    "enabled": True,
                    "policy": normalize_mcp_policy(c.policy),
                    "circuit_breaker_threshold": c.circuit_breaker_threshold,
                    "circuit_breaker_cooldown_s": c.circuit_breaker_cooldown_s,
                }
                if c.env:
                    item["env"] = self._encrypt_map(c.env, cipher)
                if c.cwd:
                    item["cwd"] = c.cwd
            servers_map[name] = item
        config_path.write_text(
            json.dumps({"mcpServers": servers_map}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        try:
            os.chmod(config_path, 0o600)
        except OSError:
            pass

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
                policy=normalize_mcp_policy(spec.get("policy")),
                circuit_breaker_threshold=max(1, min(20, int(spec.get("circuit_breaker_threshold", 3) or 3))),
                circuit_breaker_cooldown_s=max(
                    1.0, min(3600.0, float(spec.get("circuit_breaker_cooldown_s", 60.0) or 60.0))
                ),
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
        was_failed = self._failed.pop(name, None) is not None
        if entry is None:
            return was_failed
        await entry.client.close()
        return True

    async def close_all(self) -> None:
        for name in list(self._servers.keys()):
            await self.disconnect_server(name)

    def list_tools(self) -> list[MCPToolDef]:
        result: list[MCPToolDef] = []
        for name in sorted(self._servers):
            result.extend(sorted(self._servers[name].tools, key=lambda t: (t.server_name, t.name)))
        return result

    def list_resources(self) -> list[MCPResourceDef]:
        result: list[MCPResourceDef] = []
        for name in sorted(self._servers):
            result.extend(sorted(self._servers[name].resources, key=lambda r: (r.server_name, r.uri)))
        return result

    async def read_resource(self, server_name: str, uri: str) -> str:
        entry = self._servers.get(server_name)
        if entry is None:
            raise KeyError(f"MCP server '{server_name}' is not connected.")
        if normalize_mcp_policy(entry.config.policy) == "deny":
            raise PermissionError(
                f"MCP server '{server_name}' resource access is blocked by policy ('deny')."
            )
        allowed, retry_after = entry.breaker.allow_request()
        if not allowed:
            raise RuntimeError(
                f"MCP server '{server_name}' circuit is open (retry in {retry_after:.0f}s)."
            )
        try:
            content = await entry.client.read_resource(uri)
        except Exception as exc:
            entry.breaker.record_failure(f"{type(exc).__name__}: {exc}")
            raise
        entry.breaker.record_success()
        return redact_text(content)

    def list_prompts(self) -> list[MCPPromptDef]:
        result: list[MCPPromptDef] = []
        for name in sorted(self._servers):
            result.extend(sorted(self._servers[name].prompts, key=lambda p: (p.server_name, p.name)))
        return result

    def find_prompt_by_slash_name(self, slash_name: str) -> MCPPromptDef | None:
        key = slash_name.strip().lstrip("/").lower()
        for p in self.list_prompts():
            if p.slash_name == key:
                return p
        return None

    async def get_prompt(
        self,
        server_name: str,
        prompt_name: str,
        arguments: dict[str, str] | None = None,
    ) -> str:
        entry = self._servers.get(server_name)
        if entry is None:
            raise KeyError(f"MCP server '{server_name}' is not connected.")
        allowed, retry_after = entry.breaker.allow_request()
        if not allowed:
            raise RuntimeError(
                f"MCP server '{server_name}' circuit is open (retry in {retry_after:.0f}s)."
            )
        try:
            text = await entry.client.get_prompt(prompt_name, arguments)
        except Exception as exc:
            entry.breaker.record_failure(f"{type(exc).__name__}: {exc}")
            raise
        entry.breaker.record_success()
        return redact_text(text)

    def set_server_policy(self, server_name: str, policy: str) -> str:
        entry = self._servers.get(server_name)
        if entry is None:
            raise KeyError(f"MCP server '{server_name}' is not connected.")
        clean = (policy or "").strip().lower()
        if clean not in VALID_MCP_POLICIES:
            raise ValueError(
                f"Invalid MCP policy '{policy}'. Expected one of: {', '.join(VALID_MCP_POLICIES)}"
            )
        entry.config.policy = clean  # type: ignore[assignment]
        return clean

    def reset_circuit(self, server_name: str) -> dict[str, Any]:
        entry = self._servers.get(server_name)
        if entry is None:
            raise KeyError(f"MCP server '{server_name}' is not connected.")
        entry.breaker.reset()
        return entry.breaker.snapshot()

    def server_policies(self) -> dict[str, str]:
        """Return policy map indexed by both server name and mounted qualified tool names."""
        policies: dict[str, str] = {}
        claimed_by: dict[str, str] = {}
        for name in sorted(self._servers):
            entry = self._servers[name]
            pol = normalize_mcp_policy(entry.config.policy)
            policies[name] = pol
            for tool_def in sorted(entry.tools, key=lambda t: (t.server_name, t.name)):
                qname = tool_def.qualified_name
                prev_owner = claimed_by.get(qname)
                if prev_owner is not None and prev_owner != entry.config.name:
                    suffix = hashlib.sha1(entry.config.name.encode("utf-8")).hexdigest()[:6]
                    max_base = 64 - 1 - len(suffix)
                    base = qname[:max_base] if len(qname) > max_base else qname
                    qname = f"{base}_{suffix}"
                claimed_by[qname] = entry.config.name
                policies[qname] = pol
        return policies

    async def call_tool(
        self, server_name: str, remote_name: str, arguments: dict[str, Any]
    ) -> ToolExecutionResult:
        """Invoke a remote MCP tool with circuit-breaker isolation, latency/failure telemetry, and redaction."""
        entry = self._servers.get(server_name)
        if entry is None:
            return ToolExecutionResult(
                output=f"[MCP Error] Server '{server_name}' is not connected.",
                is_error=True,
                metadata={"mcp_server": server_name, "mcp_tool": remote_name},
            )
        metrics = entry.tool_metrics.setdefault(remote_name, MCPToolMetrics())
        t0 = time.perf_counter()
        allowed, retry_after = entry.breaker.allow_request()
        if not allowed:
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            msg = (
                f"[MCP Circuit Open] Server '{server_name}' is temporarily isolated after "
                f"{entry.breaker.consecutive_failures} consecutive failures "
                f"(retry in {retry_after:.0f}s). Use alternative tools."
            )
            metrics.record(elapsed_ms, ok=False, short_circuited=True, error="circuit_open")
            return ToolExecutionResult(
                output=msg,
                is_error=True,
                metadata={
                    "mcp_server": server_name,
                    "mcp_tool": remote_name,
                    "circuit_state": "open",
                    "retry_after_s": round(retry_after, 1),
                    "latency_ms": elapsed_ms,
                },
            )

        try:
            text, is_error = await entry.client.call_tool(remote_name, arguments)
        except (TimeoutError, asyncio.TimeoutError) as exc:
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            tripped = entry.breaker.record_failure(f"TimeoutError: {exc}")
            metrics.record(elapsed_ms, ok=False, timed_out=True, error=str(exc))
            suffix = (
                f" Circuit breaker for '{server_name}' is now OPEN; subsequent calls will fail fast."
                if tripped
                else ""
            )
            return ToolExecutionResult(
                output=redact_text(
                    f"[MCP Timeout] Tool '{remote_name}' on server '{server_name}' timed out: {exc}.{suffix}"
                ),
                is_error=True,
                metadata={
                    "mcp_server": server_name,
                    "mcp_tool": remote_name,
                    "circuit_state": entry.breaker.state,
                    "circuit_tripped": tripped,
                    "timed_out": True,
                    "latency_ms": elapsed_ms,
                },
            )
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            err_label = f"{type(exc).__name__}: {exc}"
            tripped = entry.breaker.record_failure(err_label)
            metrics.record(elapsed_ms, ok=False, error=err_label)
            suffix = (
                f" Circuit breaker for '{server_name}' is now OPEN; subsequent calls will fail fast."
                if tripped
                else ""
            )
            return ToolExecutionResult(
                output=redact_text(
                    f"[MCP Error] Tool '{remote_name}' on server '{server_name}' failed: {err_label}.{suffix}"
                ),
                is_error=True,
                metadata={
                    "mcp_server": server_name,
                    "mcp_tool": remote_name,
                    "circuit_state": entry.breaker.state,
                    "circuit_tripped": tripped,
                    "latency_ms": elapsed_ms,
                },
            )

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        entry.breaker.record_success()
        safe_text = redact_text(text)
        metrics.record(
            elapsed_ms,
            ok=not is_error,
            error=(safe_text[:180] if is_error else ""),
        )
        return ToolExecutionResult(
            output=safe_text,
            is_error=is_error,
            metadata={
                "mcp_server": server_name,
                "mcp_tool": remote_name,
                "circuit_state": entry.breaker.state,
                "latency_ms": elapsed_ms,
            },
        )

    def mount_into_registry(self, registry: ToolRegistry) -> list[str]:
        """Register all discovered MCP tools (and static read-only resource tools) into ToolRegistry."""
        mounted_names: list[str] = []
        claimed_by: dict[str, str] = {}
        for name in sorted(self._servers):
            entry = self._servers[name]
            for tool_def in sorted(entry.tools, key=lambda t: (t.server_name, t.name)):
                qname = tool_def.qualified_name
                prev_owner = claimed_by.get(qname)
                if prev_owner is not None and prev_owner != entry.config.name:
                    suffix = hashlib.sha1(entry.config.name.encode("utf-8")).hexdigest()[:6]
                    max_base = 64 - 1 - len(suffix)
                    base = qname[:max_base] if len(qname) > max_base else qname
                    qname = f"{base}_{suffix}"
                claimed_by[qname] = entry.config.name

                def _make_handler(remote_name: str, server_name: str):
                    async def _handler(
                        arguments: dict[str, Any], ctx: ToolContext
                    ) -> ToolExecutionResult:
                        return await self.call_tool(server_name, remote_name, arguments)

                    return _handler

                raw_desc = f"[MCP:{entry.config.name}] {tool_def.description}".strip()
                if len(raw_desc) > _MAX_MCP_TOOL_DESC_CHARS:
                    raw_desc = raw_desc[: _MAX_MCP_TOOL_DESC_CHARS - 3].rstrip() + "..."

                registry.register(
                    Tool(
                        name=qname,
                        description=raw_desc,
                        parameters=tool_def.input_schema,
                        handler=_make_handler(tool_def.name, entry.config.name),
                        read_only=tool_def.read_only,
                    )
                )
                mounted_names.append(qname)

        # If any connected server exposes MCP Resources, mount static read-only resource discovery & reader tools
        all_resources = self.list_resources()
        if all_resources:
            async def _list_mcp_resources(
                arguments: dict[str, Any], ctx: ToolContext
            ) -> ToolExecutionResult:
                server_filter = str(arguments.get("server") or "").strip()
                resources = self.list_resources()
                if server_filter:
                    resources = [r for r in resources if r.server_name == server_filter]
                if not resources:
                    msg = (
                        f"No MCP resources found for server '{server_filter}'."
                        if server_filter
                        else "No MCP resources available."
                    )
                    return ToolExecutionResult(output=msg, is_error=False, metadata={"count": 0, "resources": []})
                lines: list[str] = []
                for r in resources:
                    desc = f" — {r.description}" if r.description else ""
                    lines.append(f"- [{r.server_name}] {r.uri} ({r.name}, {r.mime_type}){desc}")
                return ToolExecutionResult(
                    output="\n".join(lines),
                    is_error=False,
                    metadata={"count": len(resources), "resources": [r.to_dict() for r in resources]},
                )

            registry.register(
                Tool(
                    name="mcp_list_resources",
                    description=(
                        "List resources exposed by connected MCP servers (server name, URI, name, MIME type, and description)."
                    ),
                    parameters={
                        "type": "object",
                        "properties": {
                            "server": {
                                "type": "string",
                                "description": "Optional MCP server name filter.",
                            },
                        },
                    },
                    handler=_list_mcp_resources,
                    read_only=True,
                )
            )
            mounted_names.append("mcp_list_resources")

            async def _read_mcp_resource(
                arguments: dict[str, Any], ctx: ToolContext
            ) -> ToolExecutionResult:
                server = str(arguments.get("server") or "").strip()
                uri = str(arguments.get("uri") or "").strip()
                if not uri:
                    return ToolExecutionResult(output="Missing required 'uri' parameter.", is_error=True)
                if not server:
                    # Auto-resolve server by URI match (deterministic sorted order)
                    for r in self.list_resources():
                        if r.uri == uri:
                            server = r.server_name
                            break
                if not server:
                    return ToolExecutionResult(
                        output=f"Could not resolve MCP server for resource URI '{uri}'. Specify 'server' explicitly.",
                        is_error=True,
                    )
                try:
                    content = await self.read_resource(server, uri)
                except Exception as exc:
                    return ToolExecutionResult(output=f"MCP resource read failed: {exc}", is_error=True)
                return ToolExecutionResult(
                    output=content,
                    is_error=False,
                    metadata={"mcp_server": server, "mcp_resource": uri},
                )

            registry.register(
                Tool(
                    name="mcp_read_resource",
                    description=(
                        "Read a resource exposed by a connected MCP server by server name and URI. "
                        "Use mcp_list_resources to discover available URIs."
                    ),
                    parameters={
                        "type": "object",
                        "properties": {
                            "uri": {"type": "string", "description": "MCP resource URI to read."},
                            "server": {
                                "type": "string",
                                "description": "Optional MCP server name (auto-resolved if unique).",
                            },
                        },
                        "required": ["uri"],
                    },
                    handler=_read_mcp_resource,
                    read_only=True,
                )
            )
            mounted_names.append("mcp_read_resource")

        return mounted_names

    def status_summary(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for name in sorted(self._servers):
            entry = self._servers[name]
            sorted_tools = sorted(entry.tools, key=lambda t: (t.server_name, t.name))
            sorted_resources = sorted(entry.resources, key=lambda r: (r.server_name, r.uri))
            sorted_prompts = sorted(entry.prompts, key=lambda p: (p.server_name, p.name))
            total_calls = sum(m.calls for m in entry.tool_metrics.values())
            total_failures = sum(m.failures for m in entry.tool_metrics.values())
            total_latency_ms = sum(m.total_latency_ms for m in entry.tool_metrics.values())
            health = {
                **entry.breaker.snapshot(),
                "total_calls": total_calls,
                "total_tool_failures": total_failures,
                "failure_rate": round(total_failures / total_calls, 4) if total_calls > 0 else 0.0,
                "avg_latency_ms": round(total_latency_ms / total_calls, 1) if total_calls > 0 else 0.0,
            }
            rows.append(
                {
                    "name": name,
                    "transport": entry.config.transport,
                    "status": "degraded" if health["state"] == "open" else "connected",
                    "policy": normalize_mcp_policy(entry.config.policy),
                    "health": health,
                    "server_info": entry.client.server_info,
                    "tools": [
                        {
                            "name": t.name,
                            "qualified_name": t.qualified_name,
                            "description": t.description,
                            "read_only": t.read_only,
                            "metrics": entry.tool_metrics.get(t.name, MCPToolMetrics()).to_dict(),
                        }
                        for t in sorted_tools
                    ],
                    "resources": [r.to_dict() for r in sorted_resources],
                    "prompts": [p.to_dict() for p in sorted_prompts],
                }
            )
        for name in sorted(self._failed):
            err = self._failed[name]
            rows.append(
                {
                    "name": name,
                    "transport": "unknown",
                    "status": "error",
                    "policy": "default",
                    "health": {
                        "state": "error",
                        "consecutive_failures": 1,
                        "threshold": 3,
                        "cooldown_s": 60.0,
                        "retry_after_s": 0.0,
                        "total_calls": 0,
                        "total_tool_failures": 0,
                        "failure_rate": 0.0,
                        "avg_latency_ms": 0.0,
                        "last_error": redact_text(err)[:300],
                    },
                    "error": redact_text(err),
                    "tools": [],
                    "resources": [],
                    "prompts": [],
                }
            )
        return rows
