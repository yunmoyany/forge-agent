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
import shlex
import sys
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.diagnostics import run_diagnostics
from forge_agent.core.redaction import redact_text
from forge_agent.core.verification import workspace_revision
from forge_agent.sandbox.base import SandboxBackend, resolve_safe_path


def _clip_hook_output(text: str, max_chars: int = 4000) -> str:
    """Head+tail clipping preserving 1,000 chars head + 2,800 chars tail (pytest tracebacks)."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars < 200:
        return text[:max_chars]
    if max_chars == 4000:
        head_len = 1000
        tail_len = 2800
    else:
        head_len = max(40, int(max_chars * 0.25))
        tail_len = max(80, int(max_chars * 0.70))
    omitted = len(text) - head_len - tail_len
    if omitted <= 0:
        return text
    marker = f"\n... [{omitted} chars omitted] ...\n"
    if head_len + tail_len + len(marker) > max_chars:
        excess = head_len + tail_len + len(marker) - max_chars
        head_len = max(20, head_len - excess // 2)
        tail_len = max(40, tail_len - (excess - excess // 2))
        omitted = max(0, len(text) - head_len - tail_len)
        marker = f"\n... [{omitted} chars omitted] ...\n"
    return text[:head_len] + marker + text[-tail_len:]


def _quote_shell_path(raw_path: str) -> str:
    clean = str(raw_path or "").strip()
    if not clean:
        return ""
    if sys.platform == "win32":
        escaped = clean.replace('"', "")
        return f'"{escaped}"' if any(c in escaped for c in " \t&|^<>()") else escaped
    return shlex.quote(clean)


@dataclass(slots=True)
class PostHookResult:
    name: str
    passed: bool
    message: str
    latency_ms: int = 0
    revision: str = ""
    command: str = ""
    exit_code: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "message": self.message,
            "latency_ms": self.latency_ms,
            "revision": self.revision,
            "command": self.command,
            "exit_code": self.exit_code,
        }


@dataclass(slots=True)
class CustomPostHook:
    id: str
    name: str
    matcher: str  # regex or pipe-separated tool names, e.g. "edit_file|write_file|multi_edit"
    command: str
    timeout: int = 15
    enabled: bool = True
    event: str = "PostToolUse"  # "PostToolUse" | "Stop"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "matcher": self.matcher,
            "command": self.command,
            "timeout": self.timeout,
            "enabled": self.enabled,
            "event": self.event,
        }

    def matches(self, tool_name: str) -> bool:
        if not self.enabled or self.event != "PostToolUse" or not self.matcher.strip():
            return False
        try:
            return re.fullmatch(self.matcher.strip(), tool_name) is not None
        except re.error:
            return tool_name in {p.strip() for p in self.matcher.split("|")}

    def matches_stop(self) -> bool:
        return self.enabled and self.event == "Stop"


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
            ev_kind = str(item.get("event") or "PostToolUse").strip()
            if ev_kind not in {"PostToolUse", "Stop"}:
                ev_kind = "PostToolUse"
            out.append(
                CustomPostHook(
                    id=str(item.get("id") or f"hook_{idx}"),
                    name=str(item.get("name") or cmd[:28]).strip(),
                    matcher=str(item.get("matcher") or ("*" if ev_kind == "Stop" else "edit_file|write_file|multi_edit")).strip(),
                    command=cmd,
                    timeout=min(60, max(2, int(item.get("timeout", 15)))),
                    enabled=bool(item.get("enabled", True)),
                    event=ev_kind,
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
        event: str = "PostToolUse",
    ) -> list[CustomPostHook]:
        cmd = command.strip()
        if not cmd:
            raise ValueError("Hook command cannot be empty.")
        ev_kind = event if event in {"PostToolUse", "Stop"} else "PostToolUse"
        hooks = self.load()
        hook_id = f"hook_{int(time.time() * 1000) % 1000000}"
        hooks.append(
            CustomPostHook(
                id=hook_id,
                name=(name.strip() or cmd[:32]),
                matcher=(matcher.strip() or ("*" if ev_kind == "Stop" else "edit_file|write_file|multi_edit")),
                command=cmd,
                timeout=min(60, max(2, int(timeout))),
                enabled=True,
                event=ev_kind,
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
    enable_static_diagnostics: bool = True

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
        # 1. Built-in instant syntax check + lightweight LSP/static diagnostics after file mutations
        if self.enable_builtin_syntax and tool_name in {"write_file", "edit_file", "multi_edit", "apply_patch"}:
            rel_paths: list[str] = []
            if tool_name == "apply_patch":
                for line in str(arguments.get("patch", "")).splitlines():
                    if line.startswith("+++ "):
                        cand = line[4:].strip().split("\t", 1)[0].strip()
                        if cand.startswith("b/"):
                            cand = cand[2:]
                        if cand and cand != "/dev/null" and cand not in rel_paths:
                            rel_paths.append(cand)
            else:
                rp = str(arguments.get("path", "")).strip()
                if rp:
                    rel_paths.append(rp)
            for rel_path in rel_paths:
                syn = validate_file_syntax(workspace_root, rel_path)
                if syn is not None:
                    results.append(syn)
                if (
                    self.enable_static_diagnostics
                    and Path(rel_path).suffix.lower() in {".py", ".ts", ".tsx", ".js", ".jsx"}
                    and (syn is None or syn.passed)
                ):
                    diag = await run_diagnostics(workspace_root, rel_path=rel_path, timeout=5.0)
                    if diag.error_count > 0:
                        top_lines = "\n".join(d.format_line() for d in diag.items[:20])
                        if len(diag.items) > 20:
                            top_lines += f"\n... (+{len(diag.items) - 20} more)"
                        results.append(
                            PostHookResult(
                                name=f"diagnostics:{','.join(diag.providers_used)}",
                                passed=False,
                                message=f"Static diagnostics found {diag.error_count} error(s) in '{rel_path}':\n{top_lines}",
                                latency_ms=diag.latency_ms,
                            )
                        )

        # 2. Custom persisted PostToolUse shell hooks
        if self.hook_store is not None:
            for hook in self.hook_store.load():
                if not hook.matches(tool_name):
                    continue
                t0 = time.perf_counter()
                cmd = hook.command.replace("{path}", _quote_shell_path(str(arguments.get("path", ""))))
                res = await sandbox.run_command(cmd, timeout=hook.timeout)
                ms = int((time.perf_counter() - t0) * 1000)
                combined = redact_text(((res.stdout or "") + "\n" + (res.stderr or "")).strip())
                snippet = _clip_hook_output(combined, max_chars=4000)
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

    async def run_stop_hooks(
        self,
        *,
        workspace_root: Path,
        sandbox: SandboxBackend,
    ) -> list[PostHookResult]:
        """Run deterministic `Stop` completion-gate hooks before letting the agent conclude."""
        if self.hook_store is None:
            return []
        stop_hooks = [h for h in self.hook_store.load() if h.matches_stop()]
        if not stop_hooks:
            return []
        results: list[PostHookResult] = []
        before = await workspace_revision(workspace_root)
        for hook in stop_hooks:
            t0 = time.perf_counter()
            res = await sandbox.run_command(hook.command, timeout=hook.timeout)
            ms = int((time.perf_counter() - t0) * 1000)
            combined = redact_text(((res.stdout or "") + "\n" + (res.stderr or "")).strip())
            snippet = _clip_hook_output(combined, max_chars=4000)
            passed = res.exit_code == 0 and not res.timed_out
            msg = (
                f"{hook.name}: OK ({ms}ms)"
                if passed
                else f"{hook.name}: FAILED (exit={res.exit_code})\n{snippet}"
            )
            results.append(
                PostHookResult(
                    name=f"stop:{hook.name}",
                    command=redact_text(hook.command),
                    exit_code=res.exit_code,
                    passed=passed,
                    message=msg,
                    latency_ms=ms,
                )
            )
        if not before or before != await workspace_revision(workspace_root):
            results.append(PostHookResult("revision", False, "Workspace changed or could not be fingerprinted"))
        else:
            for result in results:
                result.revision = before
        return results


def format_stop_gate_feedback(results: list[PostHookResult]) -> str:
    """Format deterministic Stop-hook failure feedback to instruct the agent to self-heal."""
    failed = [r for r in results if not r.passed]
    if not failed:
        return ""
    lines = ["[Stop Completion Gate Blocked — fix these verification failures before concluding]"]
    for r in failed:
        lines.append(f"- {r.message}")
    return "\n".join(lines)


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
