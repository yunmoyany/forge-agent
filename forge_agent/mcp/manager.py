"""MCP Manager: loads server configs, maintains connections, and mounts MCP tools into ToolRegistry."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.crypto import SecretCipher, is_encrypted_secret
from forge_agent.core.redaction import redact_secrets, redact_text, redact_value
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
    normalize_mcp_server_key,
)
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry

logger = logging.getLogger(__name__)

_MAX_MCP_TOOL_DESC_CHARS = 800
_MCP_SERVER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_MCP_POLICY_RANK: dict[str, int] = {
    "default": 1,
    "read_only": 2,
    "require_approval": 3,
    "deny": 4,
}


def validate_mcp_server_name(name: str) -> str:
    """Validate an MCP server name against `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`."""
    clean = str(name or "").strip()
    if not _MCP_SERVER_NAME_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid MCP server name {name!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$."
        )
    return clean


def _strictest_mcp_policy(a: str, b: str) -> str:
    return a if _MCP_POLICY_RANK.get(a, 1) >= _MCP_POLICY_RANK.get(b, 1) else b


def _validate_finite_float(raw: Any, default: float, lo: float, hi: float, field_name: str, server_name: str) -> float:
    if isinstance(raw, bool):
        raise ValueError(f"MCP server '{server_name}' field '{field_name}' must be a number, not bool.")
    val = default if raw is None else float(raw)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"MCP server '{server_name}' field '{field_name}' must be a finite positive number.")
    return max(lo, min(hi, val))


def _validate_threshold(raw: Any, default: int, server_name: str) -> int:
    if isinstance(raw, bool):
        raise ValueError(
            f"MCP server '{server_name}' field 'circuit_breaker_threshold' must be an integer, not bool."
        )
    if raw is None:
        return default
    val_f = float(raw)
    if not math.isfinite(val_f):
        raise ValueError(
            f"MCP server '{server_name}' field 'circuit_breaker_threshold' must be finite."
        )
    return max(1, min(20, int(val_f)))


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
        self._failed_configs: dict[str, MCPServerConfig] = {}
        self._explicitly_disconnected: set[str] = set()
        # Provenance map: server name -> owning plugin id. Entries are retained
        # after disconnect/disable so plugin configs are never serialized into
        # the user's mcp_servers.json and cannot be hijacked by another plugin.
        self._plugin_servers: dict[str, str] = {}
        # Names explicitly owned by user/workspace configs (including disabled
        # or failed entries); plugin servers may never take these over.
        self._user_configured_names: set[str] = set()
        self._lock = asyncio.Lock()
        self._save_lock = threading.Lock()

    def plugin_id_for_server(self, server_name: str) -> str | None:
        """Return the owning plugin id for a connected/failed/known plugin MCP server."""
        return self._plugin_servers.get(str(server_name or ""))

    def plugin_server_names(self, plugin_id: str) -> list[str]:
        """Return all server names currently attributed to ``plugin_id``."""
        pid = str(plugin_id or "")
        return sorted(name for name, owner in self._plugin_servers.items() if owner == pid)

    def _effective_policy_for_entry(self, server_name: str, entry: ConnectedMCPServer) -> str:
        pol = normalize_mcp_policy(entry.config.policy)
        if server_name in self._plugin_servers:
            pol = _strictest_mcp_policy(pol, "require_approval")
        return pol

    def _effective_policy_for_name(self, server_name: str, cfg: MCPServerConfig | None) -> str:
        pol = normalize_mcp_policy(cfg.policy) if cfg is not None else "default"
        if server_name in self._plugin_servers:
            pol = _strictest_mcp_policy(pol, "require_approval")
        return pol

    @staticmethod
    def _decrypt_map(raw_map: Any, cipher: SecretCipher) -> dict[str, str]:
        if raw_map is None:
            return {}
        if not isinstance(raw_map, dict):
            raise ValueError("Expected a JSON object mapping string keys to string values.")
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
    def _parse_server_config(
        name: str,
        spec: Any,
        *,
        cipher: SecretCipher | None = None,
    ) -> MCPServerConfig | None:
        """Defensively parse & validate one server spec. Returns None when disabled (`enabled: false`)."""
        clean_name = validate_mcp_server_name(name)
        if not isinstance(spec, dict):
            raise ValueError(f"MCP server '{clean_name}' config must be a JSON object.")
        if spec.get("enabled") is False:
            return None

        raw_transport = spec.get("transport")
        if not raw_transport:
            transport_norm = "http" if spec.get("url") else "stdio"
        else:
            t_str = str(raw_transport).strip().lower()
            transport_norm = "http" if t_str in {"http", "streamable_http", "sse"} else "stdio"

        raw_args = spec.get("args")
        if raw_args is None:
            parsed_args: list[str] = []
        elif isinstance(raw_args, list):
            parsed_args = [str(a) for a in raw_args]
        else:
            raise ValueError(f"MCP server '{clean_name}' field 'args' must be a list of strings.")

        raw_env = spec.get("env")
        if raw_env is None:
            parsed_env: dict[str, str] = {}
        elif not isinstance(raw_env, dict):
            raise ValueError(f"MCP server '{clean_name}' field 'env' must be an object.")
        elif cipher is not None:
            parsed_env = MCPManager._decrypt_map(raw_env, cipher)
        else:
            parsed_env = {str(k): str(v) for k, v in raw_env.items()}

        raw_headers = spec.get("headers")
        if raw_headers is None:
            parsed_headers: dict[str, str] = {}
        elif not isinstance(raw_headers, dict):
            raise ValueError(f"MCP server '{clean_name}' field 'headers' must be an object.")
        elif cipher is not None:
            parsed_headers = MCPManager._decrypt_map(raw_headers, cipher)
        else:
            parsed_headers = {str(k): str(v) for k, v in raw_headers.items()}

        timeout_val = _validate_finite_float(
            spec.get("timeout", 30.0), 30.0, 0.5, 300.0, "timeout", clean_name
        )
        thr_val = _validate_threshold(spec.get("circuit_breaker_threshold", 3), 3, clean_name)
        cooldown_val = _validate_finite_float(
            spec.get("circuit_breaker_cooldown_s", 60.0),
            60.0,
            1.0,
            3600.0,
            "circuit_breaker_cooldown_s",
            clean_name,
        )

        return MCPServerConfig(
            name=clean_name,
            transport=transport_norm,  # type: ignore[arg-type]
            command=str(spec.get("command") or ""),
            args=parsed_args,
            env=parsed_env,
            cwd=str(spec["cwd"]) if spec.get("cwd") else None,
            url=str(spec.get("url") or ""),
            headers=parsed_headers,
            timeout=timeout_val,
            enabled=True,
            policy=normalize_mcp_policy(spec.get("policy")),
            circuit_breaker_threshold=thr_val,
            circuit_breaker_cooldown_s=cooldown_val,
        )

    @staticmethod
    def _serialize_config(c: MCPServerConfig, cipher: SecretCipher) -> dict[str, Any]:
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
                item["headers"] = MCPManager._encrypt_map(c.headers, cipher)
            return item
        item = {
            "transport": "stdio",
            "command": c.command,
            "args": list(c.args),
            "timeout": c.timeout,
            "enabled": True,
            "policy": normalize_mcp_policy(c.policy),
            "circuit_breaker_threshold": c.circuit_breaker_threshold,
            "circuit_breaker_cooldown_s": c.circuit_breaker_cooldown_s,
        }
        if c.env:
            item["env"] = MCPManager._encrypt_map(c.env, cipher)
        if c.cwd:
            item["cwd"] = c.cwd
        return item

    @staticmethod
    def _sanitize_tools(tools: list[MCPToolDef]) -> list[MCPToolDef]:
        sanitized: list[MCPToolDef] = []
        for t in tools:
            raw_schema = redact_value(t.input_schema)
            clean_schema = (
                raw_schema
                if isinstance(raw_schema, dict)
                else {"type": "object", "properties": {}}
            )
            sanitized.append(
                MCPToolDef(
                    server_name=t.server_name,
                    name=t.name,
                    description=redact_text(t.description),
                    input_schema=clean_schema,
                    read_only=t.read_only,
                )
            )
        return sanitized

    @staticmethod
    def _sanitize_resources(resources: list[MCPResourceDef]) -> list[MCPResourceDef]:
        return [
            MCPResourceDef(
                server_name=r.server_name,
                uri=r.uri,
                name=redact_text(r.name),
                description=redact_text(r.description),
                mime_type=r.mime_type,
            )
            for r in resources
        ]

    @staticmethod
    def _sanitize_prompts(prompts: list[MCPPromptDef]) -> list[MCPPromptDef]:
        out: list[MCPPromptDef] = []
        for p in prompts:
            clean_args = redact_value(p.arguments)
            out.append(
                MCPPromptDef(
                    server_name=p.server_name,
                    name=p.name,
                    description=redact_text(p.description),
                    arguments=clean_args if isinstance(clean_args, list) else [],
                )
            )
        return out

    @staticmethod
    def load_configs_from_file(config_path: Path) -> list[MCPServerConfig]:
        """Parse standard `{"mcpServers": { ... }}` JSON configuration with per-server error isolation."""
        if not config_path.exists():
            return []
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        servers_map = raw.get("mcpServers") if isinstance(raw, dict) else None
        if not isinstance(servers_map, dict):
            return []

        cipher = SecretCipher(config_path.parent)
        configs: list[MCPServerConfig] = []
        for name, spec in servers_map.items():
            try:
                cfg = MCPManager._parse_server_config(str(name), spec, cipher=cipher)
            except Exception as exc:
                logger.warning("Skipping invalid MCP server config '%s': %s", name, redact_text(str(exc)))
                continue
            if cfg is not None:
                configs.append(cfg)
        return configs

    async def _disconnect_server_unlocked(self, name: str) -> bool:
        entry = self._servers.pop(name, None)
        was_failed = self._failed.pop(name, None) is not None
        self._failed_configs.pop(name, None)
        self._explicitly_disconnected.add(name)
        if entry is None:
            return was_failed
        await entry.client.close()
        return True

    async def connect_server(
        self,
        config: MCPServerConfig,
        client_override: MCPClient | None = None,
        *,
        plugin_id: str | None = None,
        plugin_trusted: bool = False,
        plugin_root: Path | str | None = None,
    ) -> list[MCPToolDef]:
        validate_mcp_server_name(config.name)
        config.timeout = _validate_finite_float(
            config.timeout, 30.0, 0.5, 300.0, "timeout", config.name
        )
        config.circuit_breaker_threshold = _validate_threshold(
            config.circuit_breaker_threshold, 3, config.name
        )
        config.circuit_breaker_cooldown_s = _validate_finite_float(
            config.circuit_breaker_cooldown_s,
            60.0,
            1.0,
            3600.0,
            "circuit_breaker_cooldown_s",
            config.name,
        )
        config.policy = normalize_mcp_policy(config.policy)
        if plugin_id is not None:
            if not isinstance(plugin_id, str) or not _PLUGIN_ID_RE.match(plugin_id):
                raise ValueError(f"Invalid plugin id for MCP server '{config.name}'.")
            config.policy = _strictest_mcp_policy(config.policy, "require_approval")
            if config.transport != "http" and not plugin_trusted:
                raise PermissionError(
                    f"Plugin MCP server '{config.name}' requires explicit operator MCP trust "
                    "before stdio auto-launch."
                )
            try:
                from forge_agent.core.plugins import audit_mcp_server_spec

                runtime_problems = audit_mcp_server_spec(
                    {
                        "transport": config.transport,
                        "command": config.command,
                        "args": list(config.args),
                        "cwd": config.cwd,
                        "url": config.url,
                    },
                    server=config.name,
                    plugin_root=plugin_root,
                    trusted=bool(plugin_trusted),
                )
            except Exception as exc:
                runtime_problems = [f"runtime audit failed: {type(exc).__name__}"]
            if runtime_problems:
                raise ValueError(
                    f"Plugin MCP server '{config.name}' rejected: {'; '.join(runtime_problems[:4])}"
                )
            if config.transport != "http" and config.cwd and plugin_root is not None:
                resolved_root = Path(plugin_root).resolve()
                resolved_cwd = (resolved_root / str(config.cwd).strip()).resolve()
                if not resolved_cwd.is_relative_to(resolved_root):
                    raise ValueError(
                        f"Plugin MCP server '{config.name}' cwd escapes plugin root."
                    )
                config.cwd = str(resolved_cwd)

        async with self._lock:
            if plugin_id is not None:
                owner = self._plugin_servers.get(config.name)
                if (
                    config.name in self._user_configured_names
                    or (owner is not None and owner != plugin_id)
                    or (config.name in self._servers and owner != plugin_id)
                    or (config.name in self._failed and owner != plugin_id)
                ):
                    raise ValueError(
                        f"Plugin MCP server '{config.name}' conflicts with an existing "
                        "user/workspace or other-plugin MCP server name."
                    )
                self._plugin_servers[config.name] = plugin_id
            else:
                self._user_configured_names.add(config.name)
                self._plugin_servers.pop(config.name, None)
            self._explicitly_disconnected.discard(config.name)
            if config.name in self._servers:
                await self._disconnect_server_unlocked(config.name)
                self._explicitly_disconnected.discard(config.name)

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
            except BaseException as exc:
                try:
                    await client.close()
                except Exception:
                    pass
                if isinstance(exc, Exception):
                    self._failed[config.name] = redact_text(f"{type(exc).__name__}: {exc}")
                    self._failed_configs[config.name] = config
                raise

            self._failed.pop(config.name, None)
            self._failed_configs.pop(config.name, None)
            tools_sorted = sorted(
                self._sanitize_tools(tools), key=lambda t: (t.server_name, t.name)
            )
            resources_sorted = sorted(
                self._sanitize_resources(resources), key=lambda r: (r.server_name, r.uri)
            )
            prompts_sorted = sorted(
                self._sanitize_prompts(prompts), key=lambda p: (p.server_name, p.name)
            )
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
        """Atomically persist MCP configs while preserving unreachable/failed & disabled entries on disk."""
        config_path.parent.mkdir(parents=True, exist_ok=True)
        with self._save_lock:
            existing_map: dict[str, Any] = {}
            if config_path.is_file():
                try:
                    raw_old = json.loads(config_path.read_text(encoding="utf-8"))
                    if isinstance(raw_old, dict) and isinstance(raw_old.get("mcpServers"), dict):
                        existing_map = dict(raw_old["mcpServers"])
                except (OSError, json.JSONDecodeError):
                    existing_map = {}

            cipher = SecretCipher(config_path.parent)
            servers_map: dict[str, Any] = {}
            plugin_names = set(self._plugin_servers)

            # Preserve disabled (`enabled: false`) entries from disk unless explicitly disconnected or re-connected.
            for existing_name, existing_spec in existing_map.items():
                if (
                    existing_name not in plugin_names
                    and
                    isinstance(existing_spec, dict)
                    and existing_spec.get("enabled") is False
                    and existing_name not in self._servers
                    and existing_name not in self._explicitly_disconnected
                ):
                    servers_map[existing_name] = existing_spec

            # Preserve failed servers' saved definitions so a transient outage never wipes user config.
            for failed_name in self._failed:
                if failed_name in plugin_names:
                    continue
                if failed_name in existing_map:
                    servers_map[failed_name] = existing_map[failed_name]
                elif failed_name in self._failed_configs:
                    servers_map[failed_name] = self._serialize_config(
                        self._failed_configs[failed_name], cipher
                    )

            for name, entry in self._servers.items():
                if name in plugin_names:
                    continue
                servers_map[name] = self._serialize_config(entry.config, cipher)

            payload_text = json.dumps({"mcpServers": servers_map}, ensure_ascii=False, indent=2)
            tmp_path = config_path.parent / f".{config_path.name}.{uuid.uuid4().hex[:8]}.tmp"
            try:
                fd = os.open(
                    str(tmp_path),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload_text)
                    fh.flush()
                try:
                    os.chmod(tmp_path, 0o600)
                except OSError:
                    pass
                os.replace(tmp_path, config_path)
                try:
                    os.chmod(config_path, 0o600)
                except OSError:
                    pass
            except BaseException:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

    async def connect_from_dict(
        self,
        raw: dict[str, Any],
        *,
        plugin_id: str | None = None,
        plugin_trusted: bool = False,
        plugin_root: Path | str | None = None,
    ) -> dict[str, Any]:
        """Connect MCP servers from a parsed `{"mcpServers": {...}}` JSON object with per-server error isolation.

        Passing ``plugin_id`` marks every server as plugin-owned (policy floored at
        require_approval, excluded from user config saves, never overriding user names).
        """
        servers_map = raw.get("mcpServers") if isinstance(raw, dict) else None
        if not isinstance(servers_map, dict):
            raise ValueError('JSON must contain a top-level "mcpServers" object.')
        connected: list[str] = []
        errors: dict[str, str] = {}
        for name, spec in servers_map.items():
            raw_name = str(name)
            if plugin_id is None and _MCP_SERVER_NAME_RE.match(raw_name):
                self._user_configured_names.add(raw_name)
            try:
                cfg = self._parse_server_config(raw_name, spec, cipher=None)
            except Exception as exc:
                err_str = redact_text(f"{type(exc).__name__}: {exc}")
                errors[raw_name] = err_str
                if plugin_id is None:
                    self._failed[raw_name] = err_str
                continue
            if cfg is None:
                continue
            try:
                if plugin_id is not None:
                    from forge_agent.core.plugins import audit_mcp_server_spec

                    spec_problems = audit_mcp_server_spec(
                        spec,
                        server=cfg.name,
                        plugin_root=plugin_root,
                        trusted=bool(plugin_trusted),
                    )
                    if spec_problems:
                        raise ValueError(
                            "Plugin MCP server rejected: " + "; ".join(spec_problems[:6])
                        )
                await self.connect_server(
                    cfg,
                    plugin_id=plugin_id,
                    plugin_trusted=plugin_trusted,
                    plugin_root=plugin_root,
                )
                connected.append(cfg.name)
            except Exception as exc:
                errors[cfg.name] = redact_text(f"{type(exc).__name__}: {exc}")
        return {"connected": connected, "errors": errors}

    async def connect_from_file(
        self,
        config_path: Path,
        *,
        plugin_id: str | None = None,
        plugin_trusted: bool = False,
        plugin_root: Path | str | None = None,
    ) -> dict[str, Any]:
        config_path = Path(config_path)
        if not config_path.exists():
            return {"connected": [], "errors": {}}
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        servers_map = raw.get("mcpServers") if isinstance(raw, dict) else None
        if not isinstance(servers_map, dict):
            return {"connected": [], "errors": {}}
        cipher = SecretCipher(config_path.parent)
        connected: list[str] = []
        errors: dict[str, str] = {}
        for name, spec in servers_map.items():
            raw_name = str(name)
            if plugin_id is None and _MCP_SERVER_NAME_RE.match(raw_name):
                self._user_configured_names.add(raw_name)
            try:
                cfg = self._parse_server_config(raw_name, spec, cipher=cipher)
            except Exception as exc:
                err_str = redact_text(f"{type(exc).__name__}: {exc}")
                errors[raw_name] = err_str
                if plugin_id is None:
                    self._failed[raw_name] = err_str
                continue
            if cfg is None:
                continue
            try:
                if plugin_id is not None:
                    from forge_agent.core.plugins import audit_mcp_server_spec

                    spec_problems = audit_mcp_server_spec(
                        spec,
                        server=cfg.name,
                        plugin_root=plugin_root,
                        trusted=bool(plugin_trusted),
                    )
                    if spec_problems:
                        raise ValueError(
                            "Plugin MCP server rejected: " + "; ".join(spec_problems[:6])
                        )
                await self.connect_server(
                    cfg,
                    plugin_id=plugin_id,
                    plugin_trusted=plugin_trusted,
                    plugin_root=plugin_root,
                )
                connected.append(cfg.name)
            except Exception as exc:
                errors[cfg.name] = redact_text(f"{type(exc).__name__}: {exc}")
        return {"connected": connected, "errors": errors}

    async def connect_plugin_from_file(
        self,
        config_path: Path | str,
        plugin_id: str,
        *,
        trusted: bool = False,
        plugin_root: Path | str | None = None,
    ) -> dict[str, Any]:
        """Load one installed plugin's MCP config file with provenance + trust enforcement."""
        path = Path(config_path)
        root = Path(plugin_root) if plugin_root is not None else path.parent
        return await self.connect_from_file(
            path,
            plugin_id=plugin_id,
            plugin_trusted=bool(trusted),
            plugin_root=root,
        )

    async def disconnect_server(self, name: str) -> bool:
        async with self._lock:
            return await self._disconnect_server_unlocked(name)

    async def disconnect_plugin_servers(self, plugin_id: str) -> list[str]:
        """Immediately close every MCP process belonging to ``plugin_id``.

        Returns the sorted names of connected/failed plugin servers that were
        removed. Provenance is retained so user config saves still exclude them.
        """
        pid = str(plugin_id or "")
        if not _PLUGIN_ID_RE.match(pid):
            return []
        async with self._lock:
            names = sorted(
                name
                for name, owner in self._plugin_servers.items()
                if owner == pid
                and (
                    name in self._servers
                    or name in self._failed
                    or name in self._failed_configs
                )
            )
            removed: list[str] = []
            for name in names:
                if await self._disconnect_server_unlocked(name):
                    removed.append(name)
            return removed

    async def disconnect_plugin(self, plugin_id: str) -> list[str]:
        """Alias of :meth:`disconnect_plugin_servers`."""
        return await self.disconnect_plugin_servers(plugin_id)

    async def close_all(self) -> None:
        for name in list(self._servers.keys()):
            await self.disconnect_server(name)

    def _compute_qualified_names(self) -> list[tuple[str, ConnectedMCPServer, MCPToolDef, str]]:
        """Deterministically resolve collision-free qualified tool names across and within all connected servers."""
        resolved: list[tuple[str, ConnectedMCPServer, MCPToolDef, str]] = []
        claimed: set[str] = set()
        for server_name in sorted(self._servers):
            entry = self._servers[server_name]
            for tool_def in sorted(entry.tools, key=lambda t: (t.server_name, t.name)):
                base_qname = tool_def.qualified_name
                qname = base_qname
                if qname in claimed:
                    nonce = 0
                    while True:
                        key = (
                            f"{server_name}::{tool_def.name}"
                            if nonce == 0
                            else f"{server_name}::{tool_def.name}::{nonce}"
                        )
                        suffix = hashlib.sha1(key.encode("utf-8")).hexdigest()[:6]
                        max_base = 64 - 1 - len(suffix)
                        base = base_qname[:max_base] if len(base_qname) > max_base else base_qname
                        cand = f"{base}_{suffix}"
                        if cand not in claimed:
                            qname = cand
                            break
                        nonce += 1
                claimed.add(qname)
                resolved.append((server_name, entry, tool_def, qname))
        return resolved

    def resolved_tools(self) -> list[dict[str, Any]]:
        """Return deterministically disambiguated tool descriptors for `/api/capabilities` & inspection."""
        return [
            {
                "server": server_name,
                "name": tool_def.name,
                "qualified_name": qname,
                "description": redact_text(tool_def.description),
                "read_only": tool_def.read_only,
                "policy": self._effective_policy_for_entry(server_name, entry),
            }
            for server_name, entry, tool_def, qname in self._compute_qualified_names()
        ]

    def list_tools(self) -> list[MCPToolDef]:
        result: list[MCPToolDef] = []
        for name in sorted(self._servers):
            result.extend(sorted(self._servers[name].tools, key=lambda t: (t.server_name, t.name)))
        return result

    def list_resources(self, *, include_denied: bool = False) -> list[MCPResourceDef]:
        result: list[MCPResourceDef] = []
        for name in sorted(self._servers):
            entry = self._servers[name]
            if not include_denied and self._effective_policy_for_entry(name, entry) == "deny":
                continue
            result.extend(sorted(entry.resources, key=lambda r: (r.server_name, r.uri)))
        return result

    async def read_resource(self, server_name: str, uri: str) -> str:
        entry = self._servers.get(server_name)
        if entry is None:
            raise KeyError(f"MCP server '{server_name}' is not connected.")
        if self._effective_policy_for_entry(server_name, entry) == "deny":
            raise PermissionError(
                f"MCP server '{server_name}' resource access is blocked by policy ('deny')."
            )
        was_open_or_half = entry.breaker.state in {"open", "half_open"}
        allowed, retry_after = entry.breaker.allow_request()
        if not allowed:
            raise RuntimeError(
                f"MCP server '{server_name}' circuit is open (retry in {retry_after:.0f}s)."
            )
        is_half_open_probe = entry.breaker.state == "half_open"
        try:
            if is_half_open_probe or was_open_or_half:
                alive_fn = getattr(entry.client, "is_alive", None)
                if callable(alive_fn) and not alive_fn():
                    reconnect_fn = getattr(entry.client, "reconnect", None)
                    if callable(reconnect_fn):
                        await reconnect_fn()
                    else:
                        await entry.client.close()
                        await entry.client.connect()
            content = await entry.client.read_resource(uri)
        except asyncio.CancelledError:
            if is_half_open_probe:
                entry.breaker.release_probe()
            raise
        except Exception as exc:
            entry.breaker.record_failure(f"{type(exc).__name__}: {exc}")
            raise
        entry.breaker.record_success()
        return redact_text(content)

    def list_prompts(self, *, include_denied: bool = False) -> list[MCPPromptDef]:
        result: list[MCPPromptDef] = []
        for name in sorted(self._servers):
            entry = self._servers[name]
            if not include_denied and self._effective_policy_for_entry(name, entry) == "deny":
                continue
            result.extend(sorted(entry.prompts, key=lambda p: (p.server_name, p.name)))
        return result

    def find_prompt_by_slash_name(self, slash_name: str) -> MCPPromptDef | None:
        key = slash_name.strip().lstrip("/").lower()
        for p in self.list_prompts(include_denied=False):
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
        if self._effective_policy_for_entry(server_name, entry) == "deny":
            raise PermissionError(
                f"MCP server '{server_name}' prompt access is blocked by policy ('deny')."
            )
        was_open_or_half = entry.breaker.state in {"open", "half_open"}
        allowed, retry_after = entry.breaker.allow_request()
        if not allowed:
            raise RuntimeError(
                f"MCP server '{server_name}' circuit is open (retry in {retry_after:.0f}s)."
            )
        is_half_open_probe = entry.breaker.state == "half_open"
        try:
            if is_half_open_probe or was_open_or_half:
                alive_fn = getattr(entry.client, "is_alive", None)
                if callable(alive_fn) and not alive_fn():
                    reconnect_fn = getattr(entry.client, "reconnect", None)
                    if callable(reconnect_fn):
                        await reconnect_fn()
                    else:
                        await entry.client.close()
                        await entry.client.connect()
            text = await entry.client.get_prompt(prompt_name, arguments)
        except asyncio.CancelledError:
            if is_half_open_probe:
                entry.breaker.release_probe()
            raise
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
        if (
            server_name in self._plugin_servers
            and _MCP_POLICY_RANK.get(clean, 0) < _MCP_POLICY_RANK["require_approval"]
        ):
            raise ValueError(
                f"Plugin MCP server '{server_name}' policy is locked at least at "
                "'require_approval' and cannot be lowered."
            )
        entry.config.policy = clean  # type: ignore[assignment]
        return self._effective_policy_for_entry(server_name, entry)

    def reset_circuit(self, server_name: str) -> dict[str, Any]:
        """Synchronously reset a server's circuit breaker (preserved for backward compatibility)."""
        entry = self._servers.get(server_name)
        if entry is None:
            raise KeyError(f"MCP server '{server_name}' is not connected.")
        entry.breaker.reset()
        return entry.breaker.snapshot()

    async def reset_and_reconnect(self, server_name: str) -> dict[str, Any]:
        """Reset circuit breaker and reconnect + refresh tools if transport died or circuit was open."""
        async with self._lock:
            entry = self._servers.get(server_name)
            if entry is None:
                raise KeyError(f"MCP server '{server_name}' is not connected.")
            prev_state = entry.breaker.state
            entry.breaker.reset()
            alive_fn = getattr(entry.client, "is_alive", None)
            is_alive = bool(alive_fn()) if callable(alive_fn) else True
            if not is_alive or prev_state in {"open", "half_open"}:
                reconnect_fn = getattr(entry.client, "reconnect", None)
                try:
                    if callable(reconnect_fn):
                        await reconnect_fn()
                    else:
                        await entry.client.close()
                        await entry.client.connect()
                    tools = await entry.client.list_tools()
                    entry.tools = sorted(
                        self._sanitize_tools(tools), key=lambda t: (t.server_name, t.name)
                    )
                    for t in entry.tools:
                        entry.tool_metrics.setdefault(t.name, MCPToolMetrics())
                    if hasattr(entry.client, "list_resources"):
                        try:
                            resources = await entry.client.list_resources()
                            entry.resources = sorted(
                                self._sanitize_resources(resources),
                                key=lambda r: (r.server_name, r.uri),
                            )
                        except Exception:
                            pass
                    if hasattr(entry.client, "list_prompts"):
                        try:
                            prompts = await entry.client.list_prompts()
                            entry.prompts = sorted(
                                self._sanitize_prompts(prompts),
                                key=lambda p: (p.server_name, p.name),
                            )
                        except Exception:
                            pass
                except Exception as exc:
                    err_msg = redact_text(f"{type(exc).__name__}: {exc}")
                    entry.breaker.last_error = err_msg[:300]
                    entry.error = err_msg
                    raise
            entry.error = None
            return entry.breaker.snapshot()

    def server_policies(self) -> dict[str, str]:
        """Return policy map indexed by both server name and collision-resolved qualified tool names."""
        policies: dict[str, str] = {}
        for name in sorted(self._servers):
            policies[name] = self._effective_policy_for_entry(name, self._servers[name])
        for server_name, entry, _tool_def, qname in self._compute_qualified_names():
            policies[qname] = self._effective_policy_for_entry(server_name, entry)
        return policies

    def resolve_policy_for_tool(
        self, tool_name: str, arguments: dict[str, Any] | None = None
    ) -> str:
        """Resolve live per-server MCP policy for `mcp__*` tools and `mcp_read_resource`."""
        args = arguments if isinstance(arguments, dict) else {}
        if tool_name.startswith("mcp__"):
            # 1. Exact mounted qualified tool name -> owning server
            for server_name, entry, _tool_def, qname in self._compute_qualified_names():
                if qname == tool_name:
                    return self._effective_policy_for_entry(server_name, entry)
            # 2. Longest normalized prefix fallback (`mcp__{safe_srv}__`)
            low_tool = tool_name.lower()
            best_len = -1
            best_pol: str | None = None
            for server_name, entry in self._servers.items():
                safe_srv = normalize_mcp_server_key(server_name)
                if not safe_srv:
                    continue
                prefix = f"mcp__{safe_srv}__"
                if low_tool.startswith(prefix):
                    pol = self._effective_policy_for_entry(server_name, entry)
                    if len(prefix) > best_len:
                        best_len = len(prefix)
                        best_pol = pol
                    elif len(prefix) == best_len and best_pol is not None:
                        best_pol = _strictest_mcp_policy(best_pol, pol)
            return best_pol if best_pol is not None else "default"

        if tool_name == "mcp_read_resource":
            srv = str(args.get("server") or "").strip()
            if srv:
                if srv in self._servers:
                    return self._effective_policy_for_entry(srv, self._servers[srv])
                safe_srv = normalize_mcp_server_key(srv)
                matched_pols = [
                    self._effective_policy_for_entry(name, e)
                    for name, e in self._servers.items()
                    if normalize_mcp_server_key(name) == safe_srv
                ]
                if matched_pols:
                    pol = matched_pols[0]
                    for p in matched_pols[1:]:
                        pol = _strictest_mcp_policy(pol, p)
                    return pol
                if any(
                    self._effective_policy_for_entry(name, e) in {"deny", "require_approval"}
                    for name, e in self._servers.items()
                ):
                    return "require_approval"
                return "default"

            # Server omitted: resolve across ALL connected servers exposing `uri` (strictest wins).
            uri = str(args.get("uri") or "").strip()
            if uri:
                matched_uri_pols = [
                    self._effective_policy_for_entry(name, entry)
                    for name, entry in self._servers.items()
                    if any(r.uri == uri for r in entry.resources)
                ]
                if matched_uri_pols:
                    pol = matched_uri_pols[0]
                    for p in matched_uri_pols[1:]:
                        pol = _strictest_mcp_policy(pol, p)
                    return pol

            # Unresolved URI while any connected server has a restricted policy -> fail closed.
            if any(
                self._effective_policy_for_entry(name, e) in {"deny", "require_approval"}
                for name, e in self._servers.items()
            ):
                return "require_approval"
            return "default"

        return "default"

    async def call_tool(
        self, server_name: str, remote_name: str, arguments: dict[str, Any]
    ) -> ToolExecutionResult:
        """Invoke a remote MCP tool with defense-in-depth policy checks, circuit-breaker isolation, telemetry, and redaction."""
        entry = self._servers.get(server_name)
        if entry is None:
            return ToolExecutionResult(
                output=f"[MCP Error] Server '{server_name}' is not connected.",
                is_error=True,
                metadata={"mcp_server": server_name, "mcp_tool": remote_name},
            )

        # Defense-in-depth policy enforcement directly inside MCPManager
        pol = self._effective_policy_for_entry(server_name, entry)
        if pol == "deny":
            return ToolExecutionResult(
                output=f"[MCP Policy Denied] Server '{server_name}' tool '{remote_name}' is blocked by policy ('deny').",
                is_error=True,
                metadata={"mcp_server": server_name, "mcp_tool": remote_name, "policy": pol},
            )
        tool_def = next((t for t in entry.tools if t.name == remote_name), None)
        if pol == "read_only" and (tool_def is None or not tool_def.read_only):
            return ToolExecutionResult(
                output=f"[MCP Policy Denied] Server '{server_name}' tool '{remote_name}' is blocked by policy ('read_only').",
                is_error=True,
                metadata={"mcp_server": server_name, "mcp_tool": remote_name, "policy": pol},
            )

        metrics = entry.tool_metrics.setdefault(remote_name, MCPToolMetrics())
        t0 = time.perf_counter()
        was_open_or_half = entry.breaker.state in {"open", "half_open"}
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
                    "circuit_state": entry.breaker.state,
                    "retry_after_s": round(retry_after, 1),
                    "latency_ms": elapsed_ms,
                },
            )

        is_half_open_probe = entry.breaker.state == "half_open"
        try:
            if is_half_open_probe or was_open_or_half:
                alive_fn = getattr(entry.client, "is_alive", None)
                if callable(alive_fn) and not alive_fn():
                    reconnect_fn = getattr(entry.client, "reconnect", None)
                    if callable(reconnect_fn):
                        await reconnect_fn()
                    else:
                        await entry.client.close()
                        await entry.client.connect()
            text, is_error = await entry.client.call_tool(remote_name, arguments)
        except asyncio.CancelledError:
            if is_half_open_probe:
                entry.breaker.release_probe()
            raise
        except (TimeoutError, asyncio.TimeoutError) as exc:
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            tripped = entry.breaker.record_failure(f"TimeoutError: {exc}")
            metrics.record(elapsed_ms, ok=False, timed_out=True, error=str(exc))
            suffix = (
                f" Circuit breaker for '{server_name}' is now OPEN; subsequent calls will fail fast."
                if tripped
                else ""
            )
            safe_err, err_red = redact_secrets(
                f"[MCP Timeout] Tool '{remote_name}' on server '{server_name}' timed out: {exc}.{suffix}"
            )
            return ToolExecutionResult(
                output=safe_err,
                is_error=True,
                metadata={
                    "mcp_server": server_name,
                    "mcp_tool": remote_name,
                    "circuit_state": entry.breaker.state,
                    "circuit_tripped": tripped,
                    "timed_out": True,
                    "latency_ms": elapsed_ms,
                    "secrets_redacted": err_red,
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
            safe_err, err_red = redact_secrets(
                f"[MCP Error] Tool '{remote_name}' on server '{server_name}' failed: {err_label}.{suffix}"
            )
            return ToolExecutionResult(
                output=safe_err,
                is_error=True,
                metadata={
                    "mcp_server": server_name,
                    "mcp_tool": remote_name,
                    "circuit_state": entry.breaker.state,
                    "circuit_tripped": tripped,
                    "latency_ms": elapsed_ms,
                    "secrets_redacted": err_red,
                },
            )

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        entry.breaker.record_success()
        safe_text, red_count = redact_secrets(text)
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
                "secrets_redacted": red_count,
            },
        )

    def mount_into_registry(self, registry: ToolRegistry) -> list[str]:
        """Register all discovered MCP tools (and static read-only resource tools) into ToolRegistry."""
        mounted_names: list[str] = []
        for server_name, entry, tool_def, qname in self._compute_qualified_names():
            def _make_handler(remote_name: str, srv_name: str):
                async def _handler(
                    arguments: dict[str, Any], ctx: ToolContext
                ) -> ToolExecutionResult:
                    return await self.call_tool(srv_name, remote_name, arguments)

                return _handler

            clean_desc = redact_text(tool_def.description)
            raw_desc = f"[MCP:{entry.config.name}] {clean_desc}".strip()
            if len(raw_desc) > _MAX_MCP_TOOL_DESC_CHARS:
                raw_desc = raw_desc[: _MAX_MCP_TOOL_DESC_CHARS - 3].rstrip() + "..."
            clean_schema = redact_value(tool_def.input_schema)
            if not isinstance(clean_schema, dict):
                clean_schema = {"type": "object", "properties": {}}

            registry.register(
                Tool(
                    name=qname,
                    description=raw_desc,
                    parameters=clean_schema,
                    handler=_make_handler(tool_def.name, server_name),
                    read_only=tool_def.read_only,
                )
            )
            mounted_names.append(qname)

        # Mount static read-only resource discovery & reader tools only if a non-denied server exposes resources
        all_resources = self.list_resources(include_denied=False)
        if all_resources:
            async def _list_mcp_resources(
                arguments: dict[str, Any], ctx: ToolContext
            ) -> ToolExecutionResult:
                server_filter = str(arguments.get("server") or "").strip()
                resources = self.list_resources(include_denied=False)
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
                redacted_dicts: list[dict[str, Any]] = []
                for r in resources:
                    r_name = redact_text(r.name)
                    r_desc = redact_text(r.description)
                    desc = f" — {r_desc}" if r_desc else ""
                    lines.append(f"- [{r.server_name}] {r.uri} ({r_name}, {r.mime_type}){desc}")
                    redacted_dicts.append(
                        {
                            "server_name": r.server_name,
                            "uri": r.uri,
                            "name": r_name,
                            "description": r_desc,
                            "mime_type": r.mime_type,
                        }
                    )
                return ToolExecutionResult(
                    output="\n".join(lines),
                    is_error=False,
                    metadata={"count": len(resources), "resources": redacted_dicts},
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
                    # Auto-resolve server by URI match across non-denied servers only (deterministic sorted order)
                    for r in self.list_resources(include_denied=False):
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
                    return ToolExecutionResult(
                        output=redact_text(f"MCP resource read failed: {exc}"),
                        is_error=True,
                    )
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
        qname_map: dict[tuple[str, str], str] = {
            (server_name, tool_def.name): qname
            for server_name, _entry, tool_def, qname in self._compute_qualified_names()
        }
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
            safe_server_info = redact_value(entry.client.server_info)
            rows.append(
                {
                    "name": name,
                    "transport": entry.config.transport,
                    "status": "degraded" if health["state"] == "open" else "connected",
                    "policy": self._effective_policy_for_entry(name, entry),
                    "plugin_id": self._plugin_servers.get(name),
                    "health": health,
                    "server_info": safe_server_info if isinstance(safe_server_info, dict) else {},
                    "tools": [
                        {
                            "name": t.name,
                            "qualified_name": qname_map.get((name, t.name), t.qualified_name),
                            "description": redact_text(t.description),
                            "read_only": t.read_only,
                            "metrics": entry.tool_metrics.get(t.name, MCPToolMetrics()).to_dict(),
                        }
                        for t in sorted_tools
                    ],
                    "resources": [
                        {
                            "server_name": r.server_name,
                            "uri": r.uri,
                            "name": redact_text(r.name),
                            "description": redact_text(r.description),
                            "mime_type": r.mime_type,
                        }
                        for r in sorted_resources
                    ],
                    "prompts": [
                        {
                            "server_name": p.server_name,
                            "name": p.name,
                            "slash_name": p.slash_name,
                            "cmd": f"/{p.slash_name}",
                            "description": redact_text(p.description),
                            "arguments": redact_value(p.arguments),
                        }
                        for p in sorted_prompts
                    ],
                }
            )
        for name in sorted(self._failed):
            err = redact_text(self._failed[name])
            failed_cfg = self._failed_configs.get(name)
            rows.append(
                {
                    "name": name,
                    "transport": failed_cfg.transport if failed_cfg is not None else "unknown",
                    "status": "error",
                    "policy": self._effective_policy_for_name(name, failed_cfg),
                    "plugin_id": self._plugin_servers.get(name),
                    "health": {
                        "state": "error",
                        "consecutive_failures": 1,
                        "threshold": failed_cfg.circuit_breaker_threshold if failed_cfg is not None else 3,
                        "cooldown_s": failed_cfg.circuit_breaker_cooldown_s if failed_cfg is not None else 60.0,
                        "retry_after_s": 0.0,
                        "total_calls": 0,
                        "total_tool_failures": 0,
                        "failure_rate": 0.0,
                        "avg_latency_ms": 0.0,
                        "last_error": err[:300],
                    },
                    "error": err,
                    "tools": [],
                    "resources": [],
                    "prompts": [],
                }
            )
        return rows
