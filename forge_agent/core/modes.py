"""Multi-Mode Agent Profiles (Code / Plan / Debug / Ask + custom `.forge/modes.json`).

Inspired by Roo Code / OpenCode / Claude Code: each mode defines a focused system prompt,
optional read-only guardrail, tool allow/deny filters, and recommended permission tier.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.sandbox.base import resolve_safe_path

_MODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def _plugin_component_paths(
    kind: str, extra_plugin_dirs: list[Path] | list[str] | None = None
) -> list[Path]:
    """Resolve enabled plugin component paths (lazy import; missing plugin module => [])."""
    try:
        from forge_agent.core.plugins import plugin_component_paths
    except ImportError:
        return []
    try:
        raw_paths = plugin_component_paths(kind, extra_plugin_dirs=extra_plugin_dirs)
    except Exception:
        return []
    out: list[Path] = []
    for raw in raw_paths or []:
        try:
            path = Path(raw)
        except TypeError:
            continue
        if path not in out:
            out.append(path)
    return out


@dataclass(frozen=True, slots=True)
class AgentMode:
    id: str
    label: str
    description: str
    system_prompt: str
    read_only: bool = False
    denied_tools: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] = ()  # empty => allow all non-denied tools
    default_permission_mode: str | None = None
    source: str = "builtin"  # builtin | plugin | workspace

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "description": self.description,
            "system_prompt": self.system_prompt,
            "read_only": self.read_only,
            "denied_tools": list(self.denied_tools),
            "allowed_tools": list(self.allowed_tools),
            "default_permission_mode": self.default_permission_mode,
            "source": self.source,
            "editable": self.source == "workspace",
        }


BUILTIN_MODES: dict[str, AgentMode] = {
    "code": AgentMode(
        id="code",
        label="Code",
        description="全能研发模式：读写代码、运行测试、诊断并完成端到端实现与验证。",
        system_prompt="",
        read_only=False,
        source="builtin",
    ),
    "plan": AgentMode(
        id="plan",
        label="Plan",
        description="只读规划模式：禁止修改文件与高危命令，深入分析代码并输出可执行实施方案。",
        system_prompt=(
            "[Execution Mode: PLAN ONLY (Read-Only)]\n"
            "File editing and mutating shell commands are disabled. Inspect the codebase, diagnose root causes, "
            "and present a concise, actionable step-by-step implementation plan with exact file paths without attempting edits."
        ),
        read_only=True,
        source="builtin",
    ),
    "debug": AgentMode(
        id="debug",
        label="Debug",
        description="根因排障模式：优先复现报错、调用静态诊断与日志追踪，先定位根因再最小化修复。",
        system_prompt=(
            "[Execution Mode: DEBUG (Root-Cause First)]\n"
            "Follow strict debugging discipline:\n"
            "1. Reproduce the failure first via `run_bash` or inspect diagnostics via `lsp_diagnostics`.\n"
            "2. Form an explicit hypothesis backed by observed stack traces, line numbers, and code paths—never guess.\n"
            "3. Apply the minimal root-cause fix and re-run verification tests to confirm zero regressions."
        ),
        read_only=False,
        source="builtin",
    ),
    "ask": AgentMode(
        id="ask",
        label="Ask",
        description="只读问答模式：专注代码解释、架构问答与方案评审，绝不改动工作区文件。",
        system_prompt=(
            "[Execution Mode: ASK (Read-Only Q&A)]\n"
            "You are in read-only Q&A mode. Answer the user's question clearly using verified facts from "
            "`read_file`, `grep_search`, `repo_map`, and `lsp_diagnostics`. Cite exact `file:line` references "
            "and do NOT attempt to edit files or run mutating shell commands."
        ),
        read_only=True,
        source="builtin",
    ),
}


class ModeRegistry:
    """Loads built-in -> enabled plugin modes -> workspace `.forge/modes.json` custom modes."""

    def __init__(
        self,
        workspace_root: Path | None = None,
        *,
        extra_plugin_dirs: list[Path] | list[str] | None = None,
    ) -> None:
        self.workspace_root = workspace_root.resolve() if workspace_root is not None else None
        self.modes_path = (self.workspace_root / ".forge" / "modes.json") if self.workspace_root else None
        self.extra_plugin_dirs = extra_plugin_dirs

    def _safe_modes_path(self) -> Path | None:
        if self.workspace_root is None or self.modes_path is None:
            return None
        return resolve_safe_path(self.workspace_root, ".forge/modes.json")

    def _load_workspace_modes(self, *, strict: bool = False) -> dict[str, AgentMode]:
        try:
            safe_path = self._safe_modes_path()
        except PermissionError:
            if strict:
                raise
            return {}
        if safe_path is None or not safe_path.is_file():
            return {}
        try:
            raw = json.loads(safe_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            if strict:
                raise ValueError(f"Existing '{safe_path.name}' contains invalid JSON; refusing to overwrite.") from exc
            return {}
        except OSError:
            if strict:
                raise
            return {}
        entries = raw.get("modes") if isinstance(raw, dict) else raw
        if not isinstance(entries, list):
            if strict:
                raise ValueError("Existing modes.json must contain a 'modes' list.")
            return {}
        return self._parse_mode_entries(entries, source="workspace")

    @staticmethod
    def _parse_mode_entries(entries: list[Any], *, source: str) -> dict[str, AgentMode]:
        """Parse mode dicts; untrusted sources may never override builtins or escalate permission mode."""
        out: dict[str, AgentMode] = {}
        for item in entries:
            if not isinstance(item, dict):
                continue
            mid = str(item.get("id") or "").strip().lower()
            if not _MODE_ID_RE.match(mid) or mid in BUILTIN_MODES:
                continue
            perm = item.get("default_permission_mode")
            # Untrusted workspace files cannot escalate default permission mode to 'auto' or 'turbo'
            if perm not in {"strict", "default"}:
                perm = None
            raw_denied = item.get("denied_tools")
            raw_allowed = item.get("allowed_tools")
            denied_tools = (
                tuple(str(t).strip() for t in raw_denied if isinstance(t, str) and t.strip())
                if isinstance(raw_denied, list)
                else ()
            )
            allowed_tools = (
                tuple(str(t).strip() for t in raw_allowed if isinstance(t, str) and t.strip())
                if isinstance(raw_allowed, list)
                else ()
            )
            out[mid] = AgentMode(
                id=mid,
                label=str(item.get("label") or mid.title()).strip()[:32],
                description=str(item.get("description") or f"自定义模式 {mid}").strip(),
                system_prompt=str(item.get("system_prompt") or "").strip(),
                read_only=bool(item.get("read_only", False)),
                denied_tools=denied_tools,
                allowed_tools=allowed_tools,
                default_permission_mode=perm,
                source=source,
            )
        return out

    def _load_plugin_modes(self) -> dict[str, AgentMode]:
        out: dict[str, AgentMode] = {}
        for modes_path in _plugin_component_paths("modes", self.extra_plugin_dirs):
            try:
                if modes_path.is_dir():
                    # Tolerate manifests that declare the component as a directory.
                    modes_path = modes_path / "modes.json"
                if not modes_path.is_file():
                    continue
                raw = json.loads(modes_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                continue
            entries = raw.get("modes") if isinstance(raw, dict) else raw
            if not isinstance(entries, list):
                continue
            out.update(self._parse_mode_entries(entries, source="plugin"))
        return out

    def _merged_modes(self) -> dict[str, AgentMode]:
        merged = dict(BUILTIN_MODES)
        merged.update(self._load_plugin_modes())
        merged.update(self._load_workspace_modes())
        return merged

    def list_modes(self) -> list[AgentMode]:
        merged = self._merged_modes()
        order = {"code": 0, "plan": 1, "debug": 2, "ask": 3}
        return sorted(merged.values(), key=lambda m: (order.get(m.id, 10), m.id))

    def get(self, mode_id: str | None) -> AgentMode:
        raw_key = (mode_id or "").strip().lower()
        if not raw_key or raw_key == "code":
            return BUILTIN_MODES["code"]
        merged = self._merged_modes()
        # Fail closed to read-only `plan` if a requested custom mode is missing or modes.json is corrupted
        return merged.get(raw_key, BUILTIN_MODES["plan"])

    def save_custom_mode(
        self,
        *,
        mode_id: str,
        label: str,
        description: str,
        system_prompt: str,
        read_only: bool = False,
        denied_tools: list[str] | None = None,
        allowed_tools: list[str] | None = None,
        default_permission_mode: str | None = None,
    ) -> AgentMode:
        safe_path = self._safe_modes_path()
        if safe_path is None:
            raise ValueError("Workspace root is required to save custom modes.")
        mid = mode_id.strip().lower()
        if not _MODE_ID_RE.match(mid):
            raise ValueError("Mode id must be lowercase alphanumeric/hyphen/underscore (e.g. 'reviewer').")
        if mid in BUILTIN_MODES:
            raise ValueError(f"Cannot overwrite built-in mode '{mid}'.")
        existing = self._load_workspace_modes(strict=True)
        perm = default_permission_mode if default_permission_mode in {"strict", "default"} else None
        mode = AgentMode(
            id=mid,
            label=(label.strip() or mid.title())[:32],
            description=description.strip() or f"自定义模式 {mid}",
            system_prompt=system_prompt.strip(),
            read_only=bool(read_only),
            denied_tools=tuple(t.strip() for t in (denied_tools or []) if isinstance(t, str) and t.strip()),
            allowed_tools=tuple(t.strip() for t in (allowed_tools or []) if isinstance(t, str) and t.strip()),
            default_permission_mode=perm,
            source="workspace",
        )
        existing[mid] = mode
        safe_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"modes": [m.to_dict() for m in existing.values()]}
        safe_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return mode

    def delete_custom_mode(self, mode_id: str) -> bool:
        safe_path = self._safe_modes_path()
        if safe_path is None:
            return False
        mid = mode_id.strip().lower()
        existing = self._load_workspace_modes(strict=True)
        if mid not in existing:
            return False
        del existing[mid]
        safe_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"modes": [m.to_dict() for m in existing.values()]}
        safe_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return True
