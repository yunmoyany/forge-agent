"""Claude Code / Aider-inspired PostToolUse Verification & Custom Hook Engine.

Runs automatically right after mutating file tools (`write_file`, `edit_file`, `multi_edit`):
1. Built-in zero-cost syntax validators for `.py` (ast), `.json` (json.loads), and `.toml` (tomllib).
2. Optional user-defined workspace shell hooks persisted in `.forge/hooks.json`
   (e.g., auto-run `ruff check`, `pytest -q`, or `tsc --noEmit` after edits).

Verification feedback is appended directly to the tool output so the LLM self-corrects
immediately on the very next step without wasting extra discovery turns.
"""

from __future__ import annotations

import ast
import json
import re
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.sandbox.base import SandboxBackend, resolve_safe_path


@dataclass(slots=True)
class PostHookResult:
    name: str
    passed: bool
    message: str
    latency_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "message": self.message,
            "latency_ms": self.latency_ms,
        }


@dataclass(slots=True)
class CustomPostHook:
    id: str
    name: str
    matcher: str  # regex or pipe-separated tool names, e.g. "edit_file|write_file|multi_edit"
    command: str
    timeout: int = 15
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "matcher": self.matcher,
            "command": self.command,
            "timeout": self.timeout,
            "enabled": self.enabled,
        }

    def matches(self, tool_name: str) -> bool:
        if not self.enabled or not self.matcher.strip():
            return False
        try:
            return re.fullmatch(self.matcher.strip(), tool_name) is not None
        except re.error:
            return tool_name in {p.strip() for p in self.matcher.split("|")}


class PostHookStore:
    """Persists user-configured PostToolUse shell hooks in `.forge/hooks.json`."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def load(self) -> list[CustomPostHook]:
        if not self.path.exists():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        items = raw.get("post_tool_use") if isinstance(raw, dict) else []
        out: list[CustomPostHook] = []
        for idx, item in enumerate(items or [], start=1):
            if not isinstance(item, dict):
                continue
            cmd = str(item.get("command", "")).strip()
            if not cmd:
                continue
            out.append(
                CustomPostHook(
                    id=str(item.get("id") or f"hook_{idx}"),
                    name=str(item.get("name") or cmd[:28]).strip(),
                    matcher=str(item.get("matcher") or "edit_file|write_file|multi_edit").strip(),
                    command=cmd,
                    timeout=min(60, max(2, int(item.get("timeout", 15)))),
                    enabled=bool(item.get("enabled", True)),
                )
            )
        return out

    def save(self, hooks: list[CustomPostHook]) -> list[CustomPostHook]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"post_tool_use": [h.to_dict() for h in hooks]}
        self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return hooks

    def add_hook(
        self,
        *,
        name: str,
        command: str,
        matcher: str = "edit_file|write_file|multi_edit",
        timeout: int = 15,
    ) -> list[CustomPostHook]:
        cmd = command.strip()
        if not cmd:
            raise ValueError("Hook command cannot be empty.")
        hooks = self.load()
        hook_id = f"hook_{int(time.time() * 1000) % 1000000}"
        hooks.append(
            CustomPostHook(
                id=hook_id,
                name=(name.strip() or cmd[:32]),
                matcher=(matcher.strip() or "edit_file|write_file|multi_edit"),
                command=cmd,
                timeout=min(60, max(2, int(timeout))),
                enabled=True,
            )
        )
        return self.save(hooks)

    def remove_hook(self, hook_id: str) -> list[CustomPostHook]:
        hooks = [h for h in self.load() if h.id != hook_id]
        return self.save(hooks)

    def toggle_hook(self, hook_id: str, enabled: bool) -> list[CustomPostHook]:
        hooks = self.load()
        for h in hooks:
            if h.id == hook_id:
                h.enabled = enabled
        return self.save(hooks)


def validate_file_syntax(workspace_root: Path, rel_path: str) -> PostHookResult | None:
    """Zero-cost built-in syntax validator for Python, JSON, and TOML files after edits."""
    if not rel_path:
        return None
    ext = Path(rel_path).suffix.lower()
    if ext not in {".py", ".json", ".toml"}:
        return None
    try:
        target = resolve_safe_path(workspace_root, rel_path)
    except PermissionError:
        return None
    if not target.is_file():
        return None

    t0 = time.perf_counter()
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return PostHookResult(
            name=f"syntax:{ext}",
            passed=False,
            message=f"Could not read '{rel_path}' for syntax check: {exc}",
            latency_ms=int((time.perf_counter() - t0) * 1000),
        )

    if ext == ".py":
        try:
            ast.parse(content, filename=rel_path)
            return PostHookResult(
                name="syntax:python",
                passed=True,
                message=f"Python AST syntax OK ({rel_path})",
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
        except SyntaxError as exc:
            return PostHookResult(
                name="syntax:python",
                passed=False,
                message=f"Python SyntaxError in '{rel_path}' line {exc.lineno}: {exc.msg}",
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )

    if ext == ".json":
        try:
            json.loads(content)
            return PostHookResult(
                name="syntax:json",
                passed=True,
                message=f"JSON syntax OK ({rel_path})",
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
        except json.JSONDecodeError as exc:
            return PostHookResult(
                name="syntax:json",
                passed=False,
                message=f"JSONDecodeError in '{rel_path}' line {exc.lineno} col {exc.colno}: {exc.msg}",
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )

    if ext == ".toml":
        try:
            tomllib.loads(content)
            return PostHookResult(
                name="syntax:toml",
                passed=True,
                message=f"TOML syntax OK ({rel_path})",
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
        except tomllib.TOMLDecodeError as exc:
            return PostHookResult(
                name="syntax:toml",
                passed=False,
                message=f"TOMLDecodeError in '{rel_path}': {exc}",
                latency_ms=int((time.perf_counter() - t0) * 1000),
            )
    return None


@dataclass
class PostToolHookRunner:
    """Executes built-in syntax verification + user-defined PostToolUse shell hooks."""

    hook_store: PostHookStore | None = None
    enable_builtin_syntax: bool = True

    async def run(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        is_error: bool,
        workspace_root: Path,
        sandbox: SandboxBackend,
    ) -> list[PostHookResult]:
        if is_error:
            return []

        results: list[PostHookResult] = []
        # 1. Built-in instant syntax check after file mutations
        if self.enable_builtin_syntax and tool_name in {"write_file", "edit_file", "multi_edit"}:
            rel_path = str(arguments.get("path", "")).strip()
            syn = validate_file_syntax(workspace_root, rel_path)
            if syn is not None:
                results.append(syn)

        # 2. Custom persisted PostToolUse shell hooks
        if self.hook_store is not None:
            for hook in self.hook_store.load():
                if not hook.matches(tool_name):
                    continue
                t0 = time.perf_counter()
                cmd = hook.command.replace("{path}", str(arguments.get("path", "")))
                res = await sandbox.run_command(cmd, timeout=hook.timeout)
                ms = int((time.perf_counter() - t0) * 1000)
                combined = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
                snippet = combined[:600] + ("..." if len(combined) > 600 else "")
                passed = res.exit_code == 0 and not res.timed_out
                msg = (
                    f"{hook.name}: OK ({ms}ms)"
                    if passed
                    else f"{hook.name}: FAILED (exit={res.exit_code})\n{snippet}"
                )
                results.append(
                    PostHookResult(
                        name=f"hook:{hook.name}",
                        passed=passed,
                        message=msg,
                        latency_ms=ms,
                    )
                )

        return results


def format_post_hook_feedback(results: list[PostHookResult]) -> str:
    """Format concise PostToolUse verification feedback appended to tool output."""
    if not results:
        return ""
    failed = [r for r in results if not r.passed]
    if not failed:
        ok_names = ", ".join(r.name for r in results)
        return f"\n[PostToolUse Verify: OK ({ok_names})]"
    lines = ["\n[PostToolUse Verify: WARNING / FAILED]"]
    for r in failed:
        lines.append(f"- {r.message}")
    return "\n".join(lines)
