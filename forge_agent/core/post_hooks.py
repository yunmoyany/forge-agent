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
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from forge_agent.core.diagnostics import run_diagnostics
from forge_agent.core.redaction import redact_text
from forge_agent.core.verification import workspace_revision
from forge_agent.sandbox.base import SandboxBackend, resolve_safe_path

_MAX_MATCHER_LENGTH = 512
_MAX_MATCHER_REPEAT = 512
_MAX_MATCHER_DEPTH = 20
_MAX_MATCHER_REPEAT_NODES = 8
_MAX_MATCHER_BRANCH_NODES = 8
_MAX_MATCHER_BRANCH_TOTAL = 16
_WRITE_TOOL_NAMES = frozenset({"write_file", "edit_file", "multi_edit", "apply_patch"})


def _analyze_regex_subpattern(
    subpattern: Any,
    *,
    repeated_context: bool = False,
    depth: int = 0,
    _stats: dict[str, int] | None = None,
) -> tuple[str | None, bool, bool]:
    """Static ReDoS screen over Python's regex parse tree.

    Returns ``(error, has_repeat, has_alternation)``. Rejects nested/ambiguous
    quantifiers, backreferences, lookarounds, excessive repeat/alternation
    density and excessively large repeat bounds.
    """
    if depth > _MAX_MATCHER_DEPTH:
        return "regex nesting is too deep", False, False
    if _stats is None:
        _stats = {"repeat_nodes": 0, "branch_nodes": 0, "branches": 0}
    try:
        from re import _constants as re_constants
    except Exception:
        re_constants = None  # type: ignore[assignment]
    has_repeat = False
    has_alternation = False
    try:
        items = list(subpattern)
    except TypeError:
        return "invalid regex parse tree", False, False
    for op, arg in items:
        name = str(op)
        if name in {"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"}:
            _stats["repeat_nodes"] += 1
            if _stats["repeat_nodes"] > _MAX_MATCHER_REPEAT_NODES:
                return "too many repeat quantifiers can cause catastrophic backtracking", False, False
            try:
                _min_repeat, max_repeat, child = arg
            except Exception:
                return "invalid repeat expression", False, False
            max_is_unbounded = bool(
                re_constants is not None and max_repeat == getattr(re_constants, "MAXREPEAT", None)
            )
            if not max_is_unbounded:
                try:
                    if int(max_repeat) > _MAX_MATCHER_REPEAT:
                        return "regex quantifier bound is too large", False, False
                except (TypeError, ValueError):
                    return "invalid repeat bound", False, False
            err, child_repeat, child_alt = _analyze_regex_subpattern(
                child, repeated_context=True, depth=depth + 1, _stats=_stats
            )
            if err:
                return err, False, False
            if child_repeat:
                return "nested quantifiers can cause catastrophic backtracking", False, False
            if child_alt:
                return "alternation inside a quantified group can cause catastrophic backtracking", False, False
            has_repeat = True
        elif name == "SUBPATTERN":
            try:
                child = arg[3]
            except Exception:
                return "invalid regex group", False, False
            err, child_repeat, child_alt = _analyze_regex_subpattern(
                child, repeated_context=repeated_context, depth=depth + 1, _stats=_stats
            )
            if err:
                return err, False, False
            has_repeat = has_repeat or child_repeat
            has_alternation = has_alternation or child_alt
        elif name == "BRANCH":
            if repeated_context:
                return "alternation inside a quantified group can cause catastrophic backtracking", False, False
            try:
                branches = arg[1]
            except Exception:
                return "invalid regex alternation", False, False
            _stats["branch_nodes"] += 1
            _stats["branches"] += len(branches)
            if _stats["branch_nodes"] > _MAX_MATCHER_BRANCH_NODES:
                return "too many alternation groups in hook matcher", False, False
            if _stats["branches"] > _MAX_MATCHER_BRANCH_TOTAL:
                return "too many alternation branches in hook matcher", False, False
            for branch in branches:
                err, child_repeat, _child_alt = _analyze_regex_subpattern(
                    branch, repeated_context=False, depth=depth + 1, _stats=_stats
                )
                if err:
                    return err, False, False
                has_repeat = has_repeat or child_repeat
            has_alternation = True
        elif name == "ATOMIC_GROUP":
            err, child_repeat, child_alt = _analyze_regex_subpattern(
                arg, repeated_context=repeated_context, depth=depth + 1, _stats=_stats
            )
            if err:
                return err, False, False
            has_repeat = has_repeat or child_repeat
            has_alternation = has_alternation or child_alt
        elif name in {"ASSERT", "ASSERT_NOT"}:
            return "lookaround assertions are not allowed in hook matchers", False, False
        elif name in {"GROUPREF", "GROUPREF_EXISTS"}:
            return "backreferences are not allowed in hook matchers", False, False
    return None, has_repeat, has_alternation


@lru_cache(maxsize=512)
def matcher_validation_error(matcher: str) -> str | None:
    """Return a sanitized reason when ``matcher`` is unsafe/invalid, else ``None``.

    Invalid regex syntax and valid-but-ReDoS-prone patterns are both rejected;
    matching never falls back to fnmatch.
    """
    if not isinstance(matcher, str):
        return "matcher must be a string"
    m = matcher.strip()
    if not m:
        return "matcher must not be empty"
    if len(m) > _MAX_MATCHER_LENGTH:
        return f"matcher exceeds maximum length ({_MAX_MATCHER_LENGTH})"
    if "\x00" in m or any(ord(ch) < 32 and ch not in "\t" for ch in m):
        return "matcher contains control characters"
    if m == "*":
        return None
    try:
        re.compile(m)
    except Exception as exc:
        return f"invalid regex syntax: {redact_text(str(exc))[:160]}"
    try:
        from re import _parser as re_parser

        parsed = re_parser.parse(m, 0)
    except Exception:
        return "matcher could not be safely analyzed"
    err, _has_repeat, _has_alt = _analyze_regex_subpattern(parsed, repeated_context=False, depth=0)
    return err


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


def _plugin_id_for_hook_path(hook_file: Path) -> str:
    """Resolve the owning plugin id from the nearest ancestor `forge-plugin.json`."""
    try:
        start = hook_file.resolve()
    except OSError:
        start = hook_file
    for parent in start.parents:
        manifest = parent / "forge-plugin.json"
        try:
            if not manifest.is_file():
                continue
            raw = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(raw, dict):
            pid = str(raw.get("id") or "").strip()
            if pid:
                return pid
    return start.parent.name or "plugin"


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


_PATH_PLACEHOLDER_RE = re.compile(r'(["\']?)\{path\}\1')
_WIN_UNSAFE_CMD_CHARS_RE = re.compile(r'["\r\n\x00&|^<>%!]')


def _quote_shell_path(raw_path: str, *, is_windows: bool | None = None) -> str:
    clean = str(raw_path or "").strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\x00")):
        return ""
    win_dialect = (sys.platform == "win32") if is_windows is None else bool(is_windows)
    if win_dialect:
        # Reject cmd.exe metacharacters / `%VAR%` / `!VAR!` expansion that could escape double quotes
        if _WIN_UNSAFE_CMD_CHARS_RE.search(clean):
            raise ValueError(f"Unsafe shell metacharacter in hook path '{clean}'")
        return f'"{clean}"' if any(c in clean for c in " \t()") else clean
    return shlex.quote(clean)


def _substitute_hook_path(command: str, rel_path: str, *, is_windows: bool) -> str:
    """Safely substitute `{path}` (including `"{path}"` / `'{path}'`) without double-quote shell injection."""
    if "{path}" not in command:
        return command
    quoted = _quote_shell_path(rel_path, is_windows=is_windows)
    return _PATH_PLACEHOLDER_RE.sub(lambda _m: quoted, command)


def _extract_tool_paths(tool_name: str, arguments: dict[str, Any]) -> list[str]:
    """Extract all touched relative file paths across `write_file`/`edit_file`/`multi_edit`/`apply_patch`."""
    rel_paths: list[str] = []
    if tool_name == "apply_patch":
        for line in str(arguments.get("patch", "")).splitlines():
            cand = ""
            if line.startswith("+++ "):
                cand = line[4:].strip().split("\t", 1)[0].strip()
                if cand.startswith(("a/", "b/")):
                    cand = cand[2:]
            elif line.startswith(("*** Update File:", "*** Add File:", "*** Move to:")):
                cand = line.split(":", 1)[1].strip()
                if cand.startswith(("a/", "b/")):
                    cand = cand[2:]
            if cand and cand not in {"/dev/null", "dev/null"} and cand not in rel_paths:
                rel_paths.append(cand)
    else:
        rp = str(arguments.get("path", "")).strip()
        if rp:
            rel_paths.append(rp)
    return rel_paths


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
    source: str = "workspace"  # "workspace" | "plugin"
    plugin_id: str = ""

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
        if not self.enabled or self.event != "PostToolUse":
            return False
        is_plugin_hook = self.source == "plugin" or str(self.id).startswith("plugin:")
        # Plugin PostToolUse hooks are confined to write tools: a wildcard or
        # broad regex can never attach them to run_bash/read_file/etc.
        if is_plugin_hook and tool_name not in _WRITE_TOOL_NAMES:
            return False
        m = self.matcher.strip()
        if not m:
            return False
        if m == "*":
            return True
        if matcher_validation_error(m) is not None:
            return False
        try:
            return re.fullmatch(m, tool_name) is not None
        except Exception:
            return False

    def matches_stop(self) -> bool:
        return self.enabled and self.event == "Stop"


class PostHookStore:
    """Persists user-configured PostToolUse shell hooks in `.forge/hooks.json`.

    `load()` merges workspace hooks with hooks contributed by enabled plugins
    (plugin hook ids are prefixed with `plugin:<plugin_id>:` to avoid clashes).
    All mutating helpers only ever read/write the workspace file.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        extra_plugin_dirs: list[Path] | list[str] | None = None,
    ) -> None:
        self.path = Path(path)
        self.extra_plugin_dirs = extra_plugin_dirs

    def _parse_hooks_file(
        self, path: Path, *, source: str = "workspace", plugin_id: str = ""
    ) -> list[CustomPostHook]:
        if not path.exists():
            return []
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        items = raw.get("post_tool_use") if isinstance(raw, dict) else []
        out: list[CustomPostHook] = []
        for idx, item in enumerate(items or [], start=1):
            if not isinstance(item, dict):
                continue
            cmd = str(item.get("command") or "").strip()
            if not cmd:
                continue
            ev_kind = str(item.get("event") or "PostToolUse").strip()
            if ev_kind not in {"PostToolUse", "Stop"}:
                ev_kind = "PostToolUse"
            raw_timeout = item.get("timeout", 15)
            try:
                timeout_val = (
                    int(raw_timeout)
                    if raw_timeout is not None and not isinstance(raw_timeout, bool)
                    else 15
                )
            except (TypeError, ValueError):
                timeout_val = 15
            raw_enabled = item.get("enabled", True)
            enabled_val = raw_enabled if isinstance(raw_enabled, bool) else str(raw_enabled).strip().lower() not in {"false", "0", "no"}
            raw_id = str(item.get("id") or f"hook_{idx}")
            if source == "plugin":
                prefix = f"plugin:{plugin_id}:"
                hook_id = raw_id if raw_id.startswith(prefix) else f"{prefix}{raw_id}"
            else:
                hook_id = raw_id
            matcher_val = str(item.get("matcher") or ("*" if ev_kind == "Stop" else "edit_file|write_file|multi_edit|apply_patch")).strip()
            try:
                invalid_matcher = matcher_validation_error(matcher_val) is not None
            except Exception:
                invalid_matcher = True
            if invalid_matcher:
                # Reject ReDoS-prone/invalid matchers at load time for every
                # source; runtime `matches()` enforces the same screen as
                # defense in depth and never falls back to fnmatch.
                continue
            out.append(
                CustomPostHook(
                    id=hook_id,
                    name=str(item.get("name") or cmd[:28]).strip(),
                    matcher=matcher_val,
                    command=cmd,
                    timeout=min(60, max(2, timeout_val)),
                    enabled=enabled_val,
                    event=ev_kind,
                    source=source,
                    plugin_id=plugin_id if source == "plugin" else "",
                )
            )
        return out

    def _load_workspace_hooks(self) -> list[CustomPostHook]:
        return self._parse_hooks_file(self.path, source="workspace")

    def _load_plugin_hooks(self) -> list[CustomPostHook]:
        out: list[CustomPostHook] = []
        for component in _plugin_component_paths("post_hooks", self.extra_plugin_dirs):
            try:
                if component.is_dir():
                    hook_path = component / "hooks.json"
                else:
                    hook_path = component
                if not hook_path.is_file():
                    continue
            except OSError:
                continue
            plugin_id = _plugin_id_for_hook_path(hook_path)
            out.extend(
                self._parse_hooks_file(hook_path, source="plugin", plugin_id=plugin_id)
            )
        return out

    def load(self) -> list[CustomPostHook]:
        return self._load_workspace_hooks() + self._load_plugin_hooks()

    @staticmethod
    def _workspace_only(hooks: list[CustomPostHook]) -> list[CustomPostHook]:
        return [
            h for h in hooks if not str(getattr(h, "id", "")).startswith("plugin:")
        ]

    def save(self, hooks: list[CustomPostHook]) -> list[CustomPostHook]:
        workspace_hooks = self._workspace_only(list(hooks))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"post_tool_use": [h.to_dict() for h in workspace_hooks]}
        self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return workspace_hooks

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
        hooks = self._load_workspace_hooks()
        existing_ids = {h.id for h in hooks}
        hook_id = f"hook_{uuid.uuid4().hex[:8]}"
        while hook_id in existing_ids:
            hook_id = f"hook_{uuid.uuid4().hex[:8]}"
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
        hooks = [h for h in self._load_workspace_hooks() if h.id != hook_id]
        return self.save(hooks)

    def toggle_hook(self, hook_id: str, enabled: bool) -> list[CustomPostHook]:
        hooks = self._load_workspace_hooks()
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
    security_hook: Any = None
    plan_only: bool = False
    lsp_manager: Any = None
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None

    def __post_init__(self) -> None:
        # Directly-constructed runners default to the safer "default" policy
        # mode; production factory wiring injects the real session hook.
        if self.security_hook is None:
            try:
                from forge_agent.core.hooks import SecurityPolicyHook

                self.security_hook = SecurityPolicyHook(permission_mode="default")
            except Exception:
                self.security_hook = None

    @staticmethod
    def _is_workspace_trusted_hook(hook: Any) -> bool:
        """True only for hooks explicitly loaded from the user's workspace store.

        Fail-closed provenance check: plugin hooks carry ``source='plugin'``,
        a non-empty ``plugin_id`` and/or the ``plugin:`` id namespace. The hooks
        JSON itself cannot override ``source`` (the loader sets it from the
        provenance of the file, never from file content), so a plugin manifest
        or plugin directory cannot masquerade as a workspace hook.
        """
        if hook is None:
            return False
        if getattr(hook, "source", None) != "workspace":
            return False
        if str(getattr(hook, "plugin_id", "") or ""):
            return False
        if str(getattr(hook, "id", "") or "").startswith("plugin:"):
            return False
        return True

    def _policy_block_reason(
        self,
        command: str,
        *,
        plan_only: bool | None = None,
        hook: Any = None,
    ) -> str | None:
        if self.plan_only or plan_only:
            return "Plan Mode is active (read-only): shell hooks are skipped."
        if self.security_hook is None:
            return "security policy is unavailable"
        try:
            decision = self.security_hook.evaluate("run_bash", {"command": command})
            # Defense in depth: also evaluate a quote-collapsed variant (e.g. c'u'rl -> curl)
            # and combine with the stricter outcome for permission purposes. Execution still
            # uses the original command string.
            norm_cmd = command.replace('"', "").replace("'", "")
            norm_action_val = ""
            if norm_cmd != command:
                norm_decision = self.security_hook.evaluate("run_bash", {"command": norm_cmd})
                norm_action_val = str(
                    getattr(getattr(norm_decision, "action", None), "value", getattr(norm_decision, "action", None)) or ""
                ).lower()
        except Exception as exc:
            return f"security policy evaluation failed ({type(exc).__name__})"
        action = getattr(decision, "action", None)
        action_val = str(getattr(action, "value", action) or "").lower()
        effective = action_val
        rank = {"allow": 0, "require_approval": 1, "deny": 2}
        if norm_action_val in rank and rank.get(effective, 0) < rank[norm_action_val]:
            effective = norm_action_val
        if effective == "allow":
            return None
        # Explicitly user-configured workspace hooks are already trusted local
        # configuration. In non-strict modes, SecurityPolicyHook returning
        # REQUIRE_APPROVAL (e.g. `python -c` verification commands in auto mode)
        # may run unattended; DENY/unknown/errors still block. Plugin hooks and
        # strict mode remain ALLOW-only.
        # A quote-collapsed variant escalating an apparent ALLOW is never auto-trusted.
        norm_escalated_from_allow = action_val == "allow" and effective != "allow"
        if (
            effective == "require_approval"
            and not norm_escalated_from_allow
            and self._is_workspace_trusted_hook(hook)
        ):
            mode = str(getattr(self.security_hook, "permission_mode", "") or "").strip().lower()
            if mode in {"auto", "default"}:
                return None
        reason = str(getattr(decision, "reason", "") or f"policy decision '{action_val}'")
        return f"blocked by SecurityPolicyHook ({action_val}): {redact_text(reason)[:240]}"

    def _diagnostics_context(self) -> tuple[Any, Any]:
        lsp_manager = self.lsp_manager
        if lsp_manager is None and self.security_hook is not None:
            lsp_manager = getattr(self.security_hook, "lsp_manager", None)
        deny_data_dirs = self.deny_data_dirs
        if not deny_data_dirs and self.security_hook is not None:
            deny_data_dirs = getattr(self.security_hook, "deny_data_dirs", None)
        return lsp_manager, deny_data_dirs

    async def run(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        is_error: bool,
        workspace_root: Path,
        sandbox: SandboxBackend,
        plan_only: bool | None = None,
        lsp_manager: Any = None,
        deny_data_dirs: Any = None,
    ) -> list[PostHookResult]:
        if is_error:
            return []
        effective_plan_only = bool(self.plan_only or plan_only)

        results: list[PostHookResult] = []
        rel_paths = _extract_tool_paths(tool_name, arguments)
        is_remote_fs = bool(getattr(sandbox, "remote_filesystem", False))
        # 1. Built-in instant syntax check + lightweight LSP/static diagnostics after file mutations
        # Skip host-filesystem checks when the sandbox operates on a detached remote/container filesystem.
        if (
            not is_remote_fs
            and self.enable_builtin_syntax
            and tool_name in {"write_file", "edit_file", "multi_edit", "apply_patch"}
        ):
            for rel_path in rel_paths:
                syn = validate_file_syntax(workspace_root, rel_path)
                if syn is not None:
                    results.append(syn)
                if (
                    self.enable_static_diagnostics
                    and Path(rel_path).suffix.lower() in {".py", ".ts", ".tsx", ".js", ".jsx"}
                    and (syn is None or syn.passed)
                ):
                    diag_lsp_manager, diag_deny_data_dirs = self._diagnostics_context()
                    if diag_lsp_manager is None:
                        diag_lsp_manager = lsp_manager
                    if not diag_deny_data_dirs and deny_data_dirs:
                        diag_deny_data_dirs = deny_data_dirs
                    diag = await run_diagnostics(
                        workspace_root,
                        rel_path=rel_path,
                        timeout=5.0,
                        lsp_manager=diag_lsp_manager,
                        deny_data_dirs=diag_deny_data_dirs,
                    )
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
        if self.hook_store is not None and not effective_plan_only:
            is_win_shell = bool(getattr(sandbox, "mode", "local") == "local" and sys.platform == "win32")
            for hook in self.hook_store.load():
                if not hook.matches(tool_name):
                    continue
                target_paths = rel_paths if ("{path}" in hook.command and rel_paths) else [rel_paths[0] if rel_paths else ""]
                for hp in target_paths:
                    t0 = time.perf_counter()
                    try:
                        cmd = _substitute_hook_path(hook.command, hp, is_windows=is_win_shell)
                    except ValueError as exc:
                        results.append(
                            PostHookResult(
                                name=f"hook:{hook.name}",
                                passed=False,
                                message=f"{hook.name}: SKIPPED ({exc})",
                                latency_ms=0,
                            )
                        )
                        continue
                    block_reason = self._policy_block_reason(
                        cmd, plan_only=effective_plan_only, hook=hook
                    )
                    if block_reason:
                        results.append(
                            PostHookResult(
                                name=f"hook:{hook.name}",
                                passed=False,
                                message=f"{hook.name}: SKIPPED ({block_reason})",
                                latency_ms=0,
                                command=redact_text(cmd),
                            )
                        )
                        continue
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
        plan_only: bool | None = None,
    ) -> list[PostHookResult]:
        """Run deterministic `Stop` completion-gate hooks before letting the agent conclude."""
        effective_plan_only = bool(self.plan_only or plan_only)
        if self.hook_store is None or effective_plan_only:
            return []
        stop_hooks = [h for h in self.hook_store.load() if h.matches_stop()]
        if not stop_hooks:
            return []
        results: list[PostHookResult] = []
        before = await workspace_revision(workspace_root)
        for hook in stop_hooks:
            block_reason = self._policy_block_reason(
                hook.command, plan_only=effective_plan_only, hook=hook
            )
            if block_reason:
                results.append(
                    PostHookResult(
                        name=f"stop:{hook.name}",
                        command=redact_text(hook.command),
                        exit_code=None,
                        passed=False,
                        message=f"{hook.name}: SKIPPED ({block_reason})",
                        latency_ms=0,
                    )
                )
                continue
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
