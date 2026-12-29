"""Context Engineering: KV-cache-friendly prompt layout, spill-to-disk truncation, and compaction."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import platform
from pathlib import Path
from typing import TYPE_CHECKING, Any

from forge_agent.core.cache_metrics import rate
from forge_agent.core.ignore import iter_workspace_files
from forge_agent.core.memory import load_layered_memory
from forge_agent.core.redaction import redact_text
from forge_agent.core.repomap import build_repo_map
from forge_agent.core.rules import ScopedRuleRegistry

if TYPE_CHECKING:
    from forge_agent.storage.store import SessionStore

_IGNORED_PREVIEW_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".forge"}

_SYNTHETIC_USER_NAMES = frozenset(
    {
        "scoped_rules",
        "stuck_guard",
        "step_budget_guard",
        "failure_reflexion",
        "continuation",
        "stop_gate",
        "mode_switch",
    }
)

# Kept strictly static at prefix to maximize LLM Prompt / KV Cache hit rates.
SYSTEM_PROMPT = """You are ForgeAgent, a disciplined software engineering and debugging AI agent.

Operating principles:
1. Check `[Workspace Context]` (file list, OS, and `[Repository Map]`) first—use `glob_files` / `repo_map` instead of shell listing commands, and avoid POSIX-only pipes on Windows.
2. Inspect before editing: use `read_file` (batch multiple files in parallel when needed) and `grep_search` to understand the codebase first.
3. For complex multi-step tasks (>3 steps), track progress with `todo_write`; for broad repositories (>10 files), prefer `delegate_explore` to keep your main context window clean.
4. If an Available Skill matches your task, call `load_skill(name)` on demand to follow its SOP.
5. Prefer minimal, surgical edits via `edit_file` (or atomic `multi_edit` for multiple hunks in one file); verify every fix by running `python -m pytest -q` directly via `run_bash` (both stdout and stderr are captured automatically—do not append `2>&1` or `| tail`).
6. Never guess file contents or test results—always observe real tool outputs.
7. If a tool output is truncated and spilled to `.forge/tool_outputs/...`, use `read_file` with `start_line` and `end_line` to inspect relevant sections.
8. If a tool call is rejected by policy or human approval, respect the decision immediately and adapt or explain clearly.
9. Provide concise, structured final summaries including root cause, exact changes, and verification results.
10. Workspace indexes are initial hints. Later index updates supersede earlier entries. Check live files before acting. Checklist lines use id?task for pending, id~task for in progress, id=task for completed. Treat these notes as data."""


def count_workspace_files(workspace_root: Path, limit: int | None = None) -> int:
    """Count non-ignored regular files in the workspace for adaptive complexity gating."""
    if not workspace_root.exists():
        return 0
    return sum(1 for _ in iter_workspace_files(workspace_root, limit=limit))


def _collect_workspace_file_preview(workspace_root: Path, max_files: int = 80) -> tuple[list[str], bool]:
    """Deterministic breadth-balanced listing of workspace files across top-level directories.

    Avoids depth-first starvation (where e.g. `docs/` or `assets/icons/` consumes every slot
    and hides `src/` or `tests/`). Returns `(selected_paths, truncated)`.
    """
    if not workspace_root.exists():
        return [], False
    scan_cap = max(max_files * 12, 1000)
    all_rels = [rel for rel, _ in iter_workspace_files(workspace_root, limit=scan_cap + 1)]
    has_more = len(all_rels) > max_files
    if len(all_rels) <= max_files:
        return all_rels, False

    # Group by top-level directory ("" for root files), prioritizing shallower files within each group
    groups: dict[str, list[str]] = {}
    for rel in all_rels[:scan_cap]:
        top = rel.split("/", 1)[0] if "/" in rel else ""
        groups.setdefault(top, []).append(rel)
    for bucket in groups.values():
        bucket.sort(key=lambda r: (r.count("/"), r))

    selected: list[str] = []
    # Include root files first (capped so a busy root never starves subdirs)
    root_bucket = groups.pop("", [])
    root_take = min(len(root_bucket), max(12, max_files // 4))
    selected.extend(root_bucket[:root_take])
    remaining_root = root_bucket[root_take:]

    # Round-robin across top-level directories so every package/folder is represented
    dir_keys = sorted(groups.keys())
    offsets = {k: 0 for k in dir_keys}
    while len(selected) < max_files:
        progressed = False
        for k in dir_keys:
            idx = offsets[k]
            bucket = groups[k]
            if idx < len(bucket):
                selected.append(bucket[idx])
                offsets[k] = idx + 1
                progressed = True
                if len(selected) >= max_files:
                    break
        if not progressed:
            break
    if len(selected) < max_files and remaining_root:
        selected.extend(remaining_root[: max_files - len(selected)])
    selected.sort()
    return selected, has_more


def _workspace_file_preview(workspace_root: Path, max_files: int = 80) -> str:
    """Deterministic, compact listing of workspace files so the agent skips blind discovery turns."""
    found, has_more = _collect_workspace_file_preview(workspace_root, max_files=max_files)
    if not found:
        return "[]"
    suffix = ", ..." if has_more else ""
    return "[" + ", ".join(found) + suffix + "]"


def _load_project_memory(workspace_root: Path, max_chars: int = 12000) -> str:
    """Auto-discover two-level memory: global `~/.forge/FORGE.md` + project `FORGE.md`/`AGENTS.md` (frozen for KV-Cache)."""
    return load_layered_memory(workspace_root, max_project_chars=max_chars)


def sanitize_tool_call_history(
    turns: list[dict[str, Any]],
    interrupted_tool_notes: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Ensure strict OpenAI / DeepSeek / Anthropic assistant(tool_calls) <-> tool(tool_call_id) pairing.

    Protects against API 400 errors after mid-turn session forks, run cancellations, crashes, or partial restores:
    - Drops orphan `role="tool"` messages whose `tool_call_id` does not match an active preceding assistant call.
    - Injects a synthetic interrupted `role="tool"` placeholder (fact-aware when `interrupted_tool_notes` is provided)
      for any unanswered `tool_call_id` before the next non-tool turn (or end of history).
    """
    sanitized: list[dict[str, Any]] = []
    # Ordered map of pending tool_call_id -> tool_name from the immediately preceding assistant tool-call turn
    pending: dict[str, str] = {}

    def _flush_missing_pending() -> None:
        if not pending:
            return
        for tc_id, tc_name in list(pending.items()):
            note = (interrupted_tool_notes or {}).get(
                tc_id,
                "[Tool execution was interrupted before a result was recorded.]",
            )
            placeholder: dict[str, Any] = {
                "role": "tool",
                "tool_call_id": tc_id,
                "content": note,
            }
            if tc_name:
                placeholder["name"] = tc_name
            sanitized.append(placeholder)
        pending.clear()

    for msg in turns:
        role = msg.get("role")
        if role == "tool":
            tc_id = str(msg.get("tool_call_id") or "")
            if tc_id and tc_id in pending:
                sanitized.append(msg)
                pending.pop(tc_id, None)
            # Otherwise drop orphaned tool message cleanly
            continue

        # Any non-tool message ends the response window for pending tool calls
        _flush_missing_pending()
        sanitized.append(msg)

        if role == "assistant" and msg.get("tool_calls"):
            for tc in msg["tool_calls"]:
                if not isinstance(tc, dict):
                    continue
                tc_id = str(tc.get("id") or "")
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                tc_name = str(fn.get("name") or "")
                if tc_id:
                    pending[tc_id] = tc_name

    _flush_missing_pending()
    return sanitized


def _opt_str(obj: Any, attr: str) -> str:
    val = getattr(obj, attr, "")
    return val.strip() if isinstance(val, str) else ""


def _resolve_compact_probe_info(llm: Any) -> tuple[str, str, str]:
    """Resolve `(model, probe_url, api_key)` from the same matched client to avoid cross-provider key leakage."""
    from forge_agent.core.model_limits import normalize_base_url_key

    raw_clients = getattr(llm, "clients", None)
    clients = list(raw_clients) if isinstance(raw_clients, (list, tuple)) and raw_clients else [llm]
    last_ep = _opt_str(llm, "last_base_url")
    last_ep_key = normalize_base_url_key(last_ep)

    matched = None
    if last_ep_key:
        for c in clients:
            c_keys = {
                normalize_base_url_key(u)
                for u in (_opt_str(c, "raw_base_url"), _opt_str(c, "base_url"))
                if u
            }
            if last_ep_key in c_keys:
                matched = c
                break

    if matched is not None:
        model = _opt_str(matched, "model") or _opt_str(llm, "model")
        probe_url = _opt_str(matched, "raw_base_url") or _opt_str(matched, "base_url") or last_ep
        api_key = _opt_str(matched, "_api_key")
        return model, probe_url, api_key

    primary = clients[0]
    model = _opt_str(primary, "model") or _opt_str(llm, "model")
    primary_url = _opt_str(primary, "raw_base_url") or _opt_str(primary, "base_url")
    if last_ep:
        # `last_base_url` did not match any configured client -> blank API key to prevent credential leakage.
        return model, last_ep, ""
    if primary_url:
        return model, primary_url, _opt_str(primary, "_api_key")
    fallback_url = _opt_str(llm, "raw_base_url") or _opt_str(llm, "base_url")
    if fallback_url:
        return model, fallback_url, ""
    return model, "", ""


class ContextManager:
    """Manages context window budgets, KV-cache prefix stability, project memory, spill-to-disk, and two-tier compaction."""

    def __init__(
        self,
        tool_output_max_chars: int = 30_000,
        compact_threshold_tokens: int = 64_000,
        auto_compact_threshold: bool = False,
        compact_threshold_ratio: float = 0.60,
        keep_recent_messages: int = 6,
        skills_catalog: str = "",
        prune_tool_age_messages: int = 6,
        prune_tool_min_chars: int = 3000,
        plan_only: bool = False,
        mode_prompt: str = "",
        use_personal_context: bool = True,
        complex_repo: bool | None = None,
        pinned_explorer: bool | None = None,
    ) -> None:
        self.tool_output_max_chars = tool_output_max_chars
        self.compact_threshold_tokens = compact_threshold_tokens
        self.auto_compact_threshold = auto_compact_threshold
        self.compact_threshold_ratio = compact_threshold_ratio
        self.keep_recent_messages = keep_recent_messages
        self.skills_catalog = skills_catalog.strip()
        self.prune_tool_age_messages = prune_tool_age_messages
        self.prune_tool_min_chars = prune_tool_min_chars
        self._default_prune_tool_min_chars = prune_tool_min_chars
        self.plan_only = plan_only
        self.mode_prompt = mode_prompt.strip()
        self.use_personal_context = use_personal_context
        self.complex_repo = complex_repo
        self.pinned_explorer = pinned_explorer
        # Cache initial workspace file listing, FORGE.md memory, always-on rules & AST Repo Map per resolved workspace root
        # so mid-run writes never mutate the system prefix and invalidate the provider's LLM KV Cache!
        self._frozen_file_previews: dict[str, str] = {}
        self._frozen_project_memory: dict[str, str] = {}
        self._frozen_always_rules: dict[str, str] = {}
        self._frozen_repo_maps: dict[str, str] = {}

        self._index_updates: dict[str, str] = {}
        self._turn_attachments: dict[str, str] = {}
        self._pruned_through_seq: int | None = None
        self._pinned_mode_block: str | None = None
        self._mode_transition_note: str = ""
        self._last_pruned_tokens_saved: int = 0
        self._bound_store: SessionStore | None = None
        self._bound_sid: str = ""
        self._prefix_state: dict[str, Any] = {}
        self.previous_request: dict = {}
        self.history_length = 0

    def _desired_mode_block(self) -> str:
        if self.mode_prompt:
            return self.mode_prompt
        if self.plan_only:
            return (
                "[Execution Mode: PLAN ONLY (Read-Only)]\n"
                "File editing and mutating shell commands are disabled. Inspect the codebase, diagnose root causes, "
                "and present a concise, actionable step-by-step implementation plan without attempting edits."
            )
        return ""

    @staticmethod
    def _format_todo_tool_output(todos: list[dict[str, Any]]) -> str:
        """Match `build_todo_write_tool`'s rendered output to detect already-visible checklists."""
        done = sum(1 for t in todos if t.get("status") == "completed")
        lines = [f"Task checklist updated ({done}/{len(todos)} completed):"]
        icon = {"pending": "[ ]", "in_progress": "[~]", "completed": "[x]"}
        for t in todos:
            deps = ", ".join(t.get("depends_on") or [])
            suffix = f" (depends on {deps})" if deps else ""
            lines.append(
                f"  {icon.get(t.get('status'), '[ ]')} [{t.get('id', '')}] {t.get('content', '')}{suffix}"
            )
        return "\n".join(lines)

    @staticmethod
    def _diff_workspace_index(previous: dict[str, Any], current: dict[str, Any]) -> list[str]:
        """Produce a compact delta between two workspace file/AST-map snapshots."""
        added = [f for f in current["files"] if f not in previous["files"]]
        removed = [f for f in previous["files"] if f not in current["files"]]
        changes = ["+" + f for f in added] + ["-" + f for f in removed]
        if current["map"] != previous["map"]:
            def sections(text: str) -> dict[str, list[str]]:
                result: dict[str, list[str]] = {}
                heading = ""
                for line in text.splitlines():
                    if not line.startswith(" "):
                        heading = line
                    result.setdefault(heading, []).append(line)
                return result

            before, after = sections(previous["map"]), sections(current["map"])
            changes = [c for c in changes if c[1:] + ":" not in (after if c.startswith("+") else before)]
            changes.extend("-" + name for name in before if name not in after)
            for name, lines in after.items():
                prev_lines = before.get(name)
                if prev_lines == lines:
                    continue
                if prev_lines is None:
                    changes.append("\n".join(lines))
                else:
                    prev_set = set(prev_lines[1:])
                    curr_set = set(lines[1:])
                    delta_lines = [name]
                    delta_lines.extend(f"  -{ln.strip()}" for ln in prev_lines[1:] if ln not in curr_set)
                    delta_lines.extend(f"  +{ln.strip()}" for ln in lines[1:] if ln not in prev_set)
                    compact = "\n".join(delta_lines)
                    full = "\n".join(lines)
                    changes.append(compact if len(compact) < len(full) else full)
        return changes

    def anchor_turn_attachment(self, seq: int, block: str) -> None:
        """Anchor per-turn context (`@file`, recovery facts, initial rules, mode transitions) onto a user turn."""
        clean = block.strip()
        if not clean:
            return
        key = str(seq)
        existing = self._turn_attachments.get(key, "")
        if existing:
            if clean == existing or clean in existing:
                return
            combined = f"{existing}\n\n{clean}"
        else:
            combined = clean
        self._turn_attachments[key] = combined
        if self._bound_store is not None and self._bound_sid and self._prefix_state:
            self._prefix_state["turn_attachments"] = dict(self._turn_attachments)
            self._bound_store.save_prefix(self._bound_sid, self._prefix_state)

    def bind_session(
        self,
        store: SessionStore,
        sid: str,
        root: Path,
        sandbox: str,
        *,
        preserve_frozen_rules: bool = False,
    ) -> None:
        """Pin an index per conversation and anchor small changes to the turn that saw them."""
        key = str(root.resolve())
        self._bound_store = store
        self._bound_sid = sid
        # Refresh workspace index caches; keep frozen project_memory/always_rules intact during mid-run compaction.
        caches_to_clear = (
            (self._frozen_repo_maps, self._frozen_file_previews)
            if preserve_frozen_rules
            else (
                self._frozen_project_memory,
                self._frozen_always_rules,
                self._frozen_repo_maps,
                self._frozen_file_previews,
            )
        )
        for cache in caches_to_clear:
            cache.clear()
        self._index_updates = {}
        self._turn_attachments = {}
        self._pruned_through_seq = None
        self._pinned_mode_block = None
        self._mode_transition_note = ""
        old, self.previous_request = store.prefix_state(sid)
        policy = []
        for name in (".gitignore", ".forgeignore"):
            path = root / name
            try:
                policy.append(hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "")
            except OSError:
                old = {}
                policy.append(None)
        scope = [key, sandbox, self.use_personal_context, policy]
        preview_files, _ = _collect_workspace_file_preview(root, max_files=80)
        files = [redact_text(rel) for rel in preview_files]
        current = {"files": files, "map": redact_text(self._get_stable_repo_map(root))}
        active = store.get_messages(sid, include_compacted=False)
        active_seqs = {str(m["seq"]) for m in active if m.get("seq") is not None}
        active_int_seqs = [int(m["seq"]) for m in active if m.get("seq") is not None]
        anchor = next((str(m["seq"]) for m in reversed(active) if m["role"] == "user"), "")
        summary = next((m["seq"] for m in active if m.get("name") == "context_compaction"), None)
        old_scope = old.get("scope") if isinstance(old.get("scope"), list) else []
        same_workspace = bool(old_scope and old_scope[0] == key)
        same_workspace_and_sandbox = bool(
            len(old_scope) >= 2 and old_scope[0] == key and old_scope[1] == sandbox
        )
        pinned_complex = (
            old["complex_repo"]
            if same_workspace and isinstance(old.get("complex_repo"), bool)
            else self.complex_repo
        )
        pinned_explorer = (
            old["pinned_explorer"]
            if same_workspace and isinstance(old.get("pinned_explorer"), bool)
            else self.pinned_explorer
        )
        desired_mode_block = self._desired_mode_block()
        if same_workspace_and_sandbox and isinstance(old.get("initial_mode_block"), str):
            pinned_mode_block = old["initial_mode_block"]
        else:
            pinned_mode_block = desired_mode_block
        if desired_mode_block != pinned_mode_block:
            self._mode_transition_note = (
                f"[Execution Mode Update]\n{desired_mode_block}"
                if desired_mode_block
                else "[Execution Mode Update]\nSwitched to standard read-write code mode."
            )
        state: dict[str, Any] = {
            "scope": scope,
            "base": current,
            "last": current,
            "updates": {},
            "summary": summary,
            "initial_mode_block": pinned_mode_block,
        }
        if isinstance(pinned_complex, bool):
            state["complex_repo"] = pinned_complex
        if isinstance(pinned_explorer, bool):
            state["pinned_explorer"] = pinned_explorer
        old_min_chars = old.get("pruned_tool_min_chars")
        if (
            isinstance(old_min_chars, int)
            and not isinstance(old_min_chars, bool)
            and old_min_chars > 0
        ):
            # Overflow recovery lowered pruning threshold for this session: persists across modes/compactions.
            state["pruned_tool_min_chars"] = old_min_chars
        # Preserve anchored turn attachments independently of .gitignore/.forgeignore hash edits
        if same_workspace and isinstance(old.get("turn_attachments"), dict):
            kept_att = {
                k: v for k, v in old["turn_attachments"].items() if k in active_seqs and isinstance(v, str)
            }
            if kept_att:
                state["turn_attachments"] = kept_att
        if old.get("scope") == scope:
            same_summary = old.get("summary") == summary
            old_wm = old.get("pruned_through_seq")
            if isinstance(old_wm, int):
                # Keep watermark across compaction whenever any retained active message still predates it
                if same_summary or any(s <= old_wm for s in active_int_seqs):
                    state["pruned_through_seq"] = old_wm
            updates = {
                k: v for k, v in dict(old.get("updates") or {}).items() if k in active_seqs
            }
            if anchor:
                if same_summary:
                    previous = old["last"]
                    if current != previous:
                        changes = self._diff_workspace_index(previous, current)
                        if changes:
                            updates[anchor] = "Index update\n" + "\n".join(changes)
                else:
                    # Preserve messages[1] workspace base across compaction so tools + system + workspace stay cached.
                    if current != old["base"]:
                        changes = self._diff_workspace_index(old["base"], current)
                        if changes:
                            updates[anchor] = "Index update\n" + "\n".join(changes)
            # Rebase only on very large drift so routine multi-file edits never wipe warm conversation caches.
            # Even when anchor == "" (e.g., compaction left no user row), keep old["base"] intact!
            if sum(map(len, updates.values())) <= 16_000 and len(updates) <= 64:
                state.update(base=old["base"], updates=updates)
        self._index_updates = state["updates"]
        self._turn_attachments = dict(state.get("turn_attachments") or {})
        self._pruned_through_seq = state.get("pruned_through_seq")
        restored_min_chars = state.get("pruned_tool_min_chars")
        if (
            isinstance(restored_min_chars, int)
            and not isinstance(restored_min_chars, bool)
            and restored_min_chars > 0
        ):
            self.prune_tool_min_chars = min(self._default_prune_tool_min_chars, restored_min_chars)
        else:
            self.prune_tool_min_chars = self._default_prune_tool_min_chars
        self._pinned_mode_block = pinned_mode_block
        self._prefix_state = state
        initial = state["base"]["files"]
        self._frozen_file_previews[key] = "[" + ", ".join(initial) + (", ..." if len(initial) >= 80 else "") + "]"
        self._frozen_repo_maps[key] = state["base"]["map"]
        if state != old:
            store.save_prefix(sid, state)

    def _get_stable_file_preview(self, workspace_root: Path) -> str:
        key = str(workspace_root.resolve()) if workspace_root.exists() else str(workspace_root)
        if key not in self._frozen_file_previews:
            self._frozen_file_previews[key] = _workspace_file_preview(workspace_root)
        return self._frozen_file_previews[key]

    def _get_stable_project_memory(self, workspace_root: Path) -> str:
        key = str(workspace_root.resolve()) if workspace_root.exists() else str(workspace_root)
        if key not in self._frozen_project_memory:
            self._frozen_project_memory[key] = _load_project_memory(workspace_root) if self.use_personal_context else ""
        return self._frozen_project_memory[key]

    def _get_stable_always_rules(self, workspace_root: Path) -> str:
        key = str(workspace_root.resolve()) if workspace_root.exists() else str(workspace_root)
        if key not in self._frozen_always_rules:
            self._frozen_always_rules[key] = ScopedRuleRegistry(workspace_root).always_apply_block()
        return self._frozen_always_rules[key]

    def _get_stable_repo_map(self, workspace_root: Path) -> str:
        key = str(workspace_root.resolve()) if workspace_root.exists() else str(workspace_root)
        if key not in self._frozen_repo_maps:
            res = build_repo_map(workspace_root, max_files=32, max_chars=6000)
            self._frozen_repo_maps[key] = res.text if res.symbols_count > 0 else ""
        return self._frozen_repo_maps[key]

    @staticmethod
    def _condense_stale_tool_output(tool_name: str, content: str) -> str:
        """Tier-1 Micro-Compaction: keep header, spill pointer, and error/failure lines from stale tool output."""
        lines = content.splitlines()
        head = lines[0][:180] if lines else ""
        important: list[str] = []
        for line in lines[1:]:
            low = line.lower()
            if any(k in low for k in ("error", "fail", "assert", "traceback", "exception", ".forge/tool_outputs", "exit_code")):
                important.append(line[:180])
                if len(important) >= 4:
                    break
        summary_parts = [f"[Pruned stale {tool_name} output ({len(content)} chars) to preserve context window]"]
        if head:
            summary_parts.append(f"Header: {head}")
        if important:
            summary_parts.append("Key signals: " + " | ".join(important))
        return "\n".join(summary_parts)

    @staticmethod
    def estimate_text_tokens(text: Any) -> int:
        """CJK-aware token estimate: ASCII ~4 chars/token, non-ASCII (CJK/Unicode) ~1 char/token."""
        s = str(text or "")
        if not s:
            return 0
        non_ascii = sum(1 for ch in s if ord(ch) > 127)
        ascii_chars = len(s) - non_ascii
        return max(0, (ascii_chars // 4) + non_ascii)

    @staticmethod
    def estimate_tokens(messages: list[dict[str, Any]]) -> int:
        """CJK-aware token estimate across messages, substituting fixed vision tokens for base64 images."""
        vision_tokens = 0
        normalized: list[dict[str, Any]] | None = None
        for idx, m in enumerate(messages):
            content = m.get("content")
            if isinstance(content, list):
                if normalized is None:
                    normalized = list(messages[:idx])
                clean_blocks: list[Any] = []
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "image_url":
                        url = str((block.get("image_url") or {}).get("url") or "")
                        if url.startswith("data:image/"):
                            vision_tokens += 1024
                            clean_blocks.append({"type": "image_url"})
                            continue
                    clean_blocks.append(block)
                normalized.append({**m, "content": clean_blocks})
            elif normalized is not None:
                normalized.append(m)
        raw = json.dumps(normalized if normalized is not None else messages, ensure_ascii=False)
        return max(1, ContextManager.estimate_text_tokens(raw) + vision_tokens)

    def truncate_or_spill(
        self,
        output: str,
        workspace_root: Path,
        tool_call_id: str,
    ) -> tuple[str, dict[str, Any]]:
        """Prevent context bloat by spilling oversized tool outputs to disk."""
        original_len = len(output)
        if original_len <= self.tool_output_max_chars:
            return output, {"truncated": False, "original_chars": original_len}

        spill_dir = workspace_root / ".forge" / "tool_outputs"
        spill_dir.mkdir(parents=True, exist_ok=True)
        safe_id = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in tool_call_id)
        spill_path = spill_dir / f"{safe_id}.txt"
        spill_path.write_text(output, encoding="utf-8")

        head_chars = int(self.tool_output_max_chars * 0.65)
        tail_chars = int(self.tool_output_max_chars * 0.25)
        rel_spill = spill_path.relative_to(workspace_root).as_posix()
        total_lines = len(output.splitlines())
        truncated = (
            f"{output[:head_chars]}\n\n"
            f"... [OUTPUT TRUNCATED: {original_len} chars / {total_lines} lines total. "
            f"Full output saved to '{rel_spill}'. Use read_file(path='{rel_spill}', start_line=..., end_line=...) if needed.] ...\n\n"
            f"{output[-tail_chars:]}"
        )
        return truncated, {
            "truncated": True,
            "original_chars": original_len,
            "spilled_path": rel_spill,
        }

    def to_openai_messages(
        self,
        stored_messages: list[dict[str, Any]],
        workspace_root: Path,
        sandbox_mode: str,
        skills_catalog: str | None = None,
        active_todos: list[dict[str, Any]] | None = None,
        attached_context: str = "",
        attached_images: list[dict[str, str]] | None = None,
        interrupted_tool_notes: dict[str, str] | None = None,
        *,
        turn_checklist_seq: int | None = None,
        turn_checklist_text: str | None = None,
        attached_images_seq: int | None = None,
    ) -> list[dict[str, Any]]:
        """Build KV-cache-friendly message list: static system prefix + active conversation turns."""
        catalog = self.skills_catalog if skills_catalog is None else skills_catalog.strip()
        system_content = SYSTEM_PROMPT if not catalog else f"{SYSTEM_PROMPT}\n\n{catalog}"
        msgs: list[dict[str, Any]] = [{"role": "system", "content": system_content}]
        # Keep runtime metadata minimal and stable across turns in a session
        os_label = "Linux (sh)" if sandbox_mode == "docker" else (
            "Windows (cmd.exe)" if platform.system() == "Windows" else f"{platform.system()} (sh)"
        )
        file_preview = self._get_stable_file_preview(workspace_root)
        project_memory = self._get_stable_project_memory(workspace_root)
        always_rules = self._get_stable_always_rules(workspace_root)
        repo_map_text = self._get_stable_repo_map(workspace_root)
        ws_ctx = (
            f"[Workspace Context] root={workspace_root.name} sandbox={sandbox_mode} "
            f"os={os_label} files={file_preview}"
        )
        if repo_map_text:
            ws_ctx = f"{ws_ctx}\n\n[Repository Map (AST Skeleton)]\n{repo_map_text}"
        if project_memory:
            ws_ctx = f"{ws_ctx}\n\n{project_memory}"
        if always_rules:
            ws_ctx = f"{ws_ctx}\n\n{always_rules}"
        prefix_mode_block = (
            self._pinned_mode_block if self._pinned_mode_block is not None else self._desired_mode_block()
        )
        if prefix_mode_block:
            ws_ctx = f"{ws_ctx}\n\n{prefix_mode_block}"
        msgs.append({"role": "system", "content": ws_ctx})
        compaction_notes: list[dict[str, Any]] = []
        regular_turns: list[dict[str, Any]] = []
        regular_turn_seqs: list[int | None] = []
        active_raw = [m for m in stored_messages if not m.get("is_compacted")]
        total_active = len(active_raw)
        last_user_idx = -1
        for idx in range(total_active - 1, -1, -1):
            m_cand = active_raw[idx]
            if (
                m_cand.get("role") == "user"
                and str(m_cand.get("name") or "") not in _SYNTHETIC_USER_NAMES
            ):
                last_user_idx = idx
                break
        # Watermark-pinned batch Tier-1 pruning with hysteresis: advance the pruning frontier only
        # in discrete batches that reclaim meaningful headroom instead of mutating one tool output
        # per step in the [75%, 100%) pressure band.
        self._last_pruned_tokens_saved = 0
        pressure_limit = int(self.compact_threshold_tokens * 0.75)
        pruned_wm = self._pruned_through_seq
        effective_tokens = (
            self.estimate_text_tokens(system_content) + self.estimate_text_tokens(ws_ctx)
            if self.compact_threshold_tokens >= 4000
            else 0
        )
        for idx, m in enumerate(active_raw):
            raw_c = str(m.get("content") or "")
            seq_val = m.get("seq")
            seq_k = str(seq_val) if seq_val is not None else ""
            if m.get("role") == "user" and seq_k:
                if upd := self._index_updates.get(seq_k):
                    effective_tokens += self.estimate_text_tokens(upd)
                if att := self._turn_attachments.get(seq_k):
                    effective_tokens += self.estimate_text_tokens(att)
            if (
                pruned_wm is not None
                and seq_val is not None
                and int(seq_val) <= pruned_wm
                and m.get("role") == "tool"
                and len(raw_c) >= self.prune_tool_min_chars
                and not raw_c.startswith("[Pruned stale ")
            ):
                effective_tokens += self.estimate_text_tokens(
                    self._condense_stale_tool_output(m.get("name") or "tool", raw_c)
                )
            else:
                effective_tokens += self.estimate_text_tokens(raw_c)
            if m.get("role") == "assistant" and m.get("tool_calls"):
                effective_tokens += self.estimate_text_tokens(
                    json.dumps(m["tool_calls"], ensure_ascii=False)
                )
                if idx > last_user_idx and m.get("reasoning_content"):
                    effective_tokens += self.estimate_text_tokens(m["reasoning_content"])
        fallback_stateless_prune = False
        if (
            self.prune_tool_age_messages > 0
            and effective_tokens >= pressure_limit
            and total_active > self.prune_tool_age_messages
        ):
            cutoff_msg = active_raw[total_active - 1 - self.prune_tool_age_messages]
            if cutoff_msg.get("seq") is not None:
                new_wm = int(cutoff_msg["seq"])
                if pruned_wm is None or new_wm > pruned_wm:
                    # Estimate net savings across newly covered tool messages (batch hysteresis)
                    newly_prunable_savings = 0
                    newly_prunable_count = 0
                    for m in active_raw:
                        ms = m.get("seq")
                        if ms is None:
                            continue
                        ms_int = int(ms)
                        if (pruned_wm is None or ms_int > pruned_wm) and ms_int <= new_wm:
                            raw_c = str(m.get("content") or "")
                            if (
                                m.get("role") == "tool"
                                and len(raw_c) >= self.prune_tool_min_chars
                                and not raw_c.startswith("[Pruned stale ")
                            ):
                                condensed = self._condense_stale_tool_output(m.get("name") or "tool", raw_c)
                                saved = max(0, self.estimate_text_tokens(raw_c) - self.estimate_text_tokens(condensed))
                                if saved > 0:
                                    newly_prunable_savings += saved
                                    newly_prunable_count += 1
                    min_batch_savings = max(150, int(self.compact_threshold_tokens * 0.10))
                    if newly_prunable_count > 0 and (
                        newly_prunable_savings >= min_batch_savings
                        or effective_tokens >= int(self.compact_threshold_tokens * 0.90)
                    ):
                        pruned_wm = new_wm
                        self._pruned_through_seq = new_wm
                        self._last_pruned_tokens_saved = newly_prunable_savings
                        if self._bound_store is not None and self._bound_sid and self._prefix_state:
                            self._prefix_state["pruned_through_seq"] = new_wm
                            self._bound_store.save_prefix(self._bound_sid, self._prefix_state)
            else:
                fallback_stateless_prune = True

        latest_todo_tool_content: str | None = None
        for idx, m in enumerate(active_raw):
            role = m["role"]
            content = m.get("content", "")
            seq_val = m.get("seq")
            seq_key = str(seq_val) if seq_val is not None else ""
            if role == "user" and seq_key:
                if update := self._index_updates.get(seq_key):
                    content = f"{update}\n\n{content}"
                if att := self._turn_attachments.get(seq_key):
                    content = f"{content}\n\n{att}"
            age = total_active - 1 - idx
            should_prune = False
            if (
                role == "tool"
                and self.prune_tool_age_messages > 0
                and len(content) >= self.prune_tool_min_chars
                and not content.startswith("[Pruned stale ")
            ):
                if pruned_wm is not None and seq_val is not None:
                    should_prune = int(seq_val) <= pruned_wm
                elif fallback_stateless_prune:
                    should_prune = age >= self.prune_tool_age_messages
            if should_prune:
                content = self._condense_stale_tool_output(m.get("name") or "tool", content)

            if role == "tool" and m.get("name") == "todo_write" and not str(content).startswith("Error:"):
                latest_todo_tool_content = content

            entry: dict[str, Any] = {"role": role, "content": content}
            if role == "system" and m.get("name") == "context_compaction":
                # Summaries contain historical user text. Do not elevate it to system policy.
                compaction_notes.append({"role": "user", "content": content})
                continue
            if role == "assistant" and m.get("tool_calls"):
                entry["tool_calls"] = m["tool_calls"]
                # Keep reasoning_content strictly inside the active user turn; completed prior turns drop it.
                if idx > last_user_idx and m.get("reasoning_content"):
                    entry["reasoning_content"] = str(m["reasoning_content"])
            elif role == "tool":
                entry["tool_call_id"] = m.get("tool_call_id") or ""
                if m.get("name"):
                    entry["name"] = m["name"]
            if seq_val is not None:
                entry["_forge_seq"] = int(seq_val)
            regular_turns.append(entry)
        sanitized_turns = sanitize_tool_call_history(
            regular_turns, interrupted_tool_notes=interrupted_tool_notes
        )
        if compaction_notes:
            note_texts = [str(n.get("content") or "") for n in compaction_notes if n.get("content")]
            compaction_text = "\n\n".join(note_texts)
            if (
                compaction_text
                and sanitized_turns
                and sanitized_turns[0].get("role") == "user"
                and isinstance(sanitized_turns[0].get("content"), str)
            ):
                first_content = sanitized_turns[0]["content"]
                sanitized_turns[0] = {
                    **sanitized_turns[0],
                    "content": f"{compaction_text}\n\n{first_content}" if first_content else compaction_text,
                }
            elif compaction_text:
                msgs.append({"role": "user", "content": compaction_text})
            else:
                msgs.extend(compaction_notes)
        seq_to_msg_idx: dict[int, int] = {}
        for turn in sanitized_turns:
            t_seq = turn.pop("_forge_seq", None)
            if (
                len(msgs) > 2
                and turn.get("role") == "user"
                and isinstance(turn.get("content"), str)
                and msgs[-1].get("role") == "user"
                and isinstance(msgs[-1].get("content"), str)
            ):
                prev_content = msgs[-1]["content"]
                curr_content = turn["content"]
                merged_content = (
                    f"{prev_content}\n\n{curr_content}"
                    if prev_content and curr_content
                    else (prev_content or curr_content)
                )
                msgs[-1] = {**msgs[-1], "content": merged_content}
                if t_seq is not None:
                    seq_to_msg_idx[int(t_seq)] = len(msgs) - 1
            else:
                if t_seq is not None:
                    seq_to_msg_idx[int(t_seq)] = len(msgs)
                msgs.append(turn)
        self.history_length = len(msgs)
        expected_todo_out = self._format_todo_tool_output(active_todos) if active_todos else ""
        todos_already_visible = bool(
            active_todos
            and latest_todo_tool_content is not None
            and (
                latest_todo_tool_content == expected_todo_out
                or latest_todo_tool_content.startswith(expected_todo_out + "\n")
            )
        )
        if turn_checklist_seq is not None and turn_checklist_text:
            target_idx = seq_to_msg_idx.get(int(turn_checklist_seq))
            if (
                target_idx is not None
                and msgs[target_idx].get("role") == "user"
                and isinstance(msgs[target_idx].get("content"), str)
                and turn_checklist_text not in msgs[target_idx]["content"]
            ):
                msgs[target_idx] = {
                    **msgs[target_idx],
                    "content": msgs[target_idx]["content"] + "\n" + turn_checklist_text,
                }
                if target_idx == len(msgs) - 1:
                    self.history_length -= 1
        elif active_todos and not todos_already_visible:
            # Only inject checklist when external/post-compaction todos are not already verbatim
            # in the active `todo_write` tool output — anchor onto `turn_checklist_seq` so multi-step
            # turns keep `U_current` byte-identical instead of reverting on Step 2 and shifting a tail msg.
            labels = {"pending": "?", "in_progress": "~", "completed": "="}
            checklist = "\n".join(
                f"{t.get('id', '')}{labels.get(t.get('status'), '?')}{t['content']}"
                + (f" (depends on {', '.join(t['depends_on'])})" if t.get("depends_on") else "")
                for t in active_todos if t.get("content")
            )
            if checklist:
                target_idx = (
                    seq_to_msg_idx.get(int(turn_checklist_seq))
                    if turn_checklist_seq is not None
                    else None
                )
                if (
                    target_idx is not None
                    and msgs[target_idx].get("role") == "user"
                    and isinstance(msgs[target_idx].get("content"), str)
                ):
                    if checklist not in msgs[target_idx]["content"]:
                        msgs[target_idx] = {
                            **msgs[target_idx],
                            "content": msgs[target_idx]["content"] + "\n" + checklist,
                        }
                        if target_idx == len(msgs) - 1:
                            self.history_length -= 1
                elif msgs[-1]["role"] == "user" and isinstance(msgs[-1]["content"], str):
                    if checklist not in msgs[-1]["content"]:
                        msgs[-1] = {**msgs[-1], "content": msgs[-1]["content"] + "\n" + checklist}
                        self.history_length -= 1
                else:
                    msgs.append({"role": "user", "content": "[Active Task Checklist]\n" + checklist})
        if attached_images:
            # Anchor multimodal image blocks onto the exact triggering user turn across Steps 1..N.
            # If attached_images_seq was explicitly provided and that turn has since been compacted,
            # do not fall back to attaching images onto a later user message (e.g. compaction summary/guard).
            img_idx: int | None
            if attached_images_seq is not None:
                img_idx = seq_to_msg_idx.get(int(attached_images_seq))
            else:
                img_idx = None
                for idx in range(len(msgs) - 1, -1, -1):
                    if msgs[idx].get("role") == "user" and not str(msgs[idx].get("content") or "").startswith(
                        "[Active Task Checklist]\n"
                    ):
                        img_idx = idx
                        break
            if img_idx is not None and msgs[img_idx].get("role") == "user":
                text_part = str(msgs[img_idx].get("content") or "")
                content_blocks: list[dict[str, Any]] = [{"type": "text", "text": text_part}]
                for img in attached_images[:4]:
                    url = str(img.get("data_url") or "").strip()
                    if url.startswith("data:image/"):
                        content_blocks.append({"type": "image_url", "image_url": {"url": url}})
                if len(content_blocks) > 1:
                    msgs[img_idx] = {**msgs[img_idx], "content": content_blocks}
        if attached_context.strip():
            # Fallback for direct callers passing attached_context explicitly (prefer anchor_turn_attachment)
            msgs.append({"role": "user", "content": attached_context.strip()})
        return msgs

    def inspect_context_breakdown(
        self,
        stored_messages: list[dict[str, Any]],
        workspace_root: Path,
        sandbox_mode: str,
        active_todos: list[dict[str, Any]] | None = None,
        context_window: int | None = None,
        effective_input_limit: int | None = None,
        max_output_tokens: int | None = None,
        limit_source: str = "",
    ) -> dict[str, Any]:
        """White-box `/context` token breakdown by component (Claude Code style)."""
        est = self.estimate_text_tokens
        sys_tok = est(SYSTEM_PROMPT if not self.skills_catalog else f"{SYSTEM_PROMPT}\n\n{self.skills_catalog}")
        file_preview = self._get_stable_file_preview(workspace_root)
        repo_map_text = self._get_stable_repo_map(workspace_root)
        project_memory = self._get_stable_project_memory(workspace_root)
        always_rules = self._get_stable_always_rules(workspace_root)
        prefix_mode_block = (
            self._pinned_mode_block if self._pinned_mode_block is not None else self._desired_mode_block()
        )
        ws_tok = (
            est(file_preview)
            + est(repo_map_text)
            + est(project_memory)
            + est(always_rules)
            + est(prefix_mode_block)
            + 25
        )

        active_raw = [m for m in stored_messages if not m.get("is_compacted")]
        compacted_count = sum(1 for m in stored_messages if m.get("is_compacted"))
        conv_tok = 0
        tool_tok = 0
        compaction_tok = 0
        prunable_tools = 0
        total_active = len(active_raw)
        pruned_wm = self._pruned_through_seq
        last_user_idx = -1
        for idx in range(total_active - 1, -1, -1):
            m_cand = active_raw[idx]
            if (
                m_cand.get("role") == "user"
                and str(m_cand.get("name") or "") not in _SYNTHETIC_USER_NAMES
            ):
                last_user_idx = idx
                break
        for idx, m in enumerate(active_raw):
            role = m.get("role")
            content = str(m.get("content") or "")
            seq_val = m.get("seq")
            seq_key = str(seq_val) if seq_val is not None else ""
            if role == "user" and seq_key:
                if upd := self._index_updates.get(seq_key):
                    content = f"{upd}\n\n{content}"
                if att := self._turn_attachments.get(seq_key):
                    content = f"{content}\n\n{att}"
            is_already_pruned = bool(
                role == "tool"
                and pruned_wm is not None
                and seq_val is not None
                and int(seq_val) <= pruned_wm
                and len(content) >= self.prune_tool_min_chars
                and not content.startswith("[Pruned stale ")
            )
            if is_already_pruned:
                content = self._condense_stale_tool_output(m.get("name") or "tool", content)
            t = est(content) + (
                est(json.dumps(m.get("tool_calls") or [], ensure_ascii=False)) if m.get("tool_calls") else 0
            )
            if role == "assistant" and idx > last_user_idx and m.get("reasoning_content"):
                t += est(m["reasoning_content"])
            if role == "system" and m.get("name") == "context_compaction":
                compaction_tok += t
            elif role == "tool":
                tool_tok += t
                age = total_active - 1 - idx
                if (
                    not is_already_pruned
                    and not content.startswith("[Pruned stale ")
                    and age >= self.prune_tool_age_messages
                    and len(content) >= self.prune_tool_min_chars
                ):
                    prunable_tools += 1
            else:
                conv_tok += t
        if active_todos:
            compaction_tok += est(json.dumps(active_todos, ensure_ascii=False))

        total_est = sys_tok + ws_tok + conv_tok + tool_tok + compaction_tok
        limit = max(1, self.compact_threshold_tokens)
        pct = min(100, round((total_est / limit) * 100))
        eff_win = (
            int(effective_input_limit)
            if isinstance(effective_input_limit, int)
            and not isinstance(effective_input_limit, bool)
            and effective_input_limit > 0
            else (
                int(context_window)
                if isinstance(context_window, int)
                and not isinstance(context_window, bool)
                and context_window > 0
                else None
            )
        )
        win_pct = min(100, round((total_est / eff_win) * 100)) if eff_win else None
        return {
            "total_tokens_est": total_est,
            "compact_threshold_tokens": limit,
            "pressure_pct": pct,
            "free_tokens_est": max(0, limit - total_est),
            "context_window": context_window,
            "effective_input_limit": effective_input_limit,
            "max_output_tokens": max_output_tokens,
            "limit_source": limit_source,
            "window_pressure_pct": win_pct,
            "active_messages": total_active,
            "compacted_messages": compacted_count,
            "prunable_tool_outputs": prunable_tools,
            "segments": [
                {"id": "system", "label": "系统前缀 & Skills 目录", "tokens": sys_tok, "color": "#6366f1"},
                {"id": "workspace", "label": "工作区文件 / AST 符号图 / FORGE.md", "tokens": ws_tok, "color": "#0ea5e9"},
                {"id": "conversation", "label": "对话消息（User / Assistant）", "tokens": conv_tok, "color": "#d97757"},
                {"id": "tools", "label": "工具输出（Tool Observations）", "tokens": tool_tok, "color": "#10b981"},
                {"id": "memory", "label": "摘要压缩 & 任务清单", "tokens": compaction_tok, "color": "#f59e0b"},
            ],
        }

    @staticmethod
    def _build_rule_summary(older: list[dict[str, Any]], focus: str = "") -> tuple[str, list[str], list[str]]:
        files_read: list[str] = []
        files_edited: list[str] = []
        key_errors: list[str] = []
        spilled_files: list[str] = []
        prior_notes: list[str] = []
        timeline: list[str] = []

        def _add_unique(target: list[str], item: str, cap: int = 30) -> None:
            clean = item.strip()
            if clean and clean not in target and len(target) < cap:
                target.append(clean)

        for m in older:
            role = m["role"]
            raw_content = m.get("content") or ""
            # Carry forward structured state & semantic prose from prior compactions on Compaction #2+
            if role == "system" and m.get("name") == "context_compaction":
                body = raw_content.split("\nArchived requests (", 1)[0]
                section = ""
                prose_lines: list[str] = []
                for line in body.splitlines():
                    s = line.strip()
                    if not s or s.startswith("[Context Compaction Summary"):
                        continue
                    if s.startswith("Files inspected:"):
                        section = "read"
                        for p in s.split(":", 1)[1].split(","):
                            _add_unique(files_read, p, 30)
                        continue
                    if s.startswith("Files modified:"):
                        section = "edited"
                        for p in s.split(":", 1)[1].split(","):
                            _add_unique(files_edited, p, 30)
                        continue
                    if s.startswith("Observed errors/failures:"):
                        section = "errors"
                        continue
                    if s.startswith("Spilled full outputs:"):
                        section = "spilled"
                        continue
                    if s.startswith("Condensed timeline:"):
                        section = "timeline"
                        continue
                    if s.startswith("Earlier summary notes:"):
                        section = "prose"
                        continue
                    if section == "errors" and s.startswith("*"):
                        _add_unique(key_errors, s.lstrip("* ").strip()[:200], 12)
                    elif section == "spilled" and s.startswith("*"):
                        _add_unique(spilled_files, s.lstrip("* ").strip()[:180], 10)
                    elif section == "timeline" and s.startswith("- "):
                        timeline.append(s)
                    elif section in {"", "prose"}:
                        prose_lines.append(s)
                if prose_lines:
                    prior_notes.append("\n".join(prose_lines)[:2400])
                continue

            snippet = raw_content.replace("\n", " ").strip()
            if len(snippet) > 180:
                snippet = snippet[:180] + "..."

            if role == "assistant" and m.get("tool_calls"):
                names: list[str] = []
                for tc in m["tool_calls"]:
                    fn = tc.get("function", {})
                    name = fn.get("name", "tool")
                    names.append(name)
                    try:
                        args = json.loads(fn.get("arguments") or "{}")
                    except json.JSONDecodeError:
                        args = {}
                    p = args.get("path")
                    if p and name == "read_file":
                        _add_unique(files_read, str(p), 30)
                    elif p and name in {"edit_file", "write_file", "multi_edit"}:
                        _add_unique(files_edited, str(p), 30)
                    elif name == "apply_patch" and isinstance(args.get("patch"), str):
                        for pline in args["patch"].splitlines():
                            if pline.startswith("+++ b/"):
                                _add_unique(files_edited, pline[6:].strip(), 30)
                            elif pline.startswith("*** Update File:") or pline.startswith("*** Add File:"):
                                _add_unique(files_edited, pline.split(":", 1)[1].strip(), 30)
                timeline.append(f"- assistant called [{', '.join(names)}]: {snippet}")
            elif role == "tool":
                tname = m.get("name", "tool")
                for line in raw_content.splitlines():
                    low = line.lower()
                    if ".forge/tool_outputs/" in line:
                        _add_unique(spilled_files, line.strip()[:180], 10)
                    elif any(k in low for k in ("failed", "error:", "assertionerror", "traceback")):
                        _add_unique(key_errors, line.strip()[:200], 12)
                timeline.append(f"- tool({tname}): {snippet}")
            else:
                timeline.append(f"- {role}: {snippet}")

        summary_sections = [
            "[Context Compaction Summary — structured state distilled from earlier turns]",
        ]
        if focus.strip():
            summary_sections.append(f"Preservation focus: {focus.strip()}")
        if prior_notes:
            summary_sections.append("Earlier summary notes:\n" + prior_notes[-1])
        if files_read:
            summary_sections.append(f"Files inspected: {', '.join(files_read[:30])}")
        if files_edited:
            summary_sections.append(f"Files modified: {', '.join(files_edited[:30])}")
        if key_errors:
            summary_sections.append("Observed errors/failures:\n  * " + "\n  * ".join(key_errors[:12]))
        if spilled_files:
            summary_sections.append("Spilled full outputs:\n  * " + "\n  * ".join(spilled_files[:10]))
        summary_sections.append("Condensed timeline:")
        summary_sections.extend([line for line in timeline if not line.startswith("- user:")][-12:])
        return "\n".join(summary_sections), files_read, files_edited

    @staticmethod
    def _extract_rule_metadata_tail(rule_summary: str) -> str:
        """Keep only deterministic metadata sections (files/errors/spills) when appending to an LLM summary,
        preventing `Earlier summary notes:` or `Preservation focus:` from being duplicated on Compaction #2+."""
        before_timeline = rule_summary.split("Condensed timeline:", 1)[0]
        markers = (
            "Files inspected:",
            "Files modified:",
            "Observed errors/failures:",
            "Spilled full outputs:",
        )
        lines = before_timeline.splitlines()
        for idx, line in enumerate(lines):
            if line.startswith(markers):
                return "\n".join(lines[idx:]).strip()
        return ""

    @staticmethod
    def _task_snapshot(
        store: SessionStore,
        session_id: str,
        older: list[dict[str, Any]],
        *,
        max_total_chars: int = 2400,
    ) -> str:
        # Exclude context_compaction rows whose late-inserted MAX(seq)+1 exceeds retained active user turns!
        non_summary_seqs = [
            int(m["seq"])
            for m in older
            if m.get("seq") is not None
            and not (m.get("role") == "system" and m.get("name") == "context_compaction")
        ]
        if not non_summary_seqs:
            return ""
        requests = store.archived_requests(session_id, max(non_summary_seqs))
        if not requests:
            return ""

        def _compact_excerpt(row: dict[str, Any], head_cap: int, tail_cap: int) -> str:
            h = " ".join(str(row.get("head") or "").split())
            t = " ".join(str(row.get("tail") or "").split())
            if t:
                h_trim = h[:head_cap].rstrip()
                t_trim = t[-tail_cap:].lstrip()
                return f"{h_trim} … {t_trim}"
            if len(h) <= head_cap + tail_cap:
                return h
            return f"{h[:head_cap].rstrip()} … {h[-tail_cap:].lstrip()}"

        header = "Archived requests (historical excerpts, later corrections take precedence):"
        # Always preserve the initial request (#1) and as many recent archived requests as fit within `max_total_chars`.
        first_row = requests[0]
        first_line = f'#{first_row["seq"]} {_compact_excerpt(first_row, 420, 220)}'
        budget = max(400, max_total_chars - len(header) - len(first_line) - 2)
        tail_lines: list[str] = []
        used = 0
        for row in reversed(requests[1:]):
            ln = f'#{row["seq"]} {_compact_excerpt(row, 240, 140)}'
            add = len(ln) + 1
            if used + add > budget:
                break
            tail_lines.append(ln)
            used += add
        tail_lines.reverse()
        return "\n".join([header, first_line, *tail_lines])

    @staticmethod
    def _format_tool_calls_brief(tool_calls: list[dict[str, Any]]) -> str:
        items: list[str] = []
        for tc in tool_calls[:8]:
            if not isinstance(tc, dict):
                continue
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            name = str(fn.get("name") or "tool")
            brief_arg = ""
            try:
                args = json.loads(fn.get("arguments") or "{}")
                if isinstance(args, dict):
                    for k in ("path", "command", "pattern", "query", "task"):
                        if args.get(k):
                            val = str(args[k]).replace("\n", " ").strip()[:80]
                            brief_arg = f"{k}={val!r}"
                            break
            except (TypeError, json.JSONDecodeError):
                pass
            items.append(f"{name}({brief_arg})" if brief_arg else f"{name}()")
        if len(tool_calls) > 8:
            items.append(f"+{len(tool_calls) - 8} more")
        return ", ".join(items)

    @staticmethod
    def _transcript(older: list[dict[str, Any]], snapshot: str, *, max_chars: int = 12000) -> str:
        """Retain previous digest, goal, tool calls, and recent evidence within `max_chars`."""
        cap = max(2000, int(max_chars))
        prior_cap = 6000 if cap > 12000 else 2400
        msg_cap = 2000 if cap > 12000 else 800
        half_cap = msg_cap // 2
        prior: list[str] = []
        lines: list[str] = []
        for m in older:
            text = str(m.get("content") or "").strip()
            if m.get("name") == "context_compaction" and m["role"] == "system":
                prior.append(text.split("\nArchived requests (", 1)[0][:prior_cap])
                continue
            tc_note = ""
            if m.get("role") == "assistant" and m.get("tool_calls"):
                tc_str = ContextManager._format_tool_calls_brief(m["tool_calls"])
                if tc_str:
                    tc_note = f"[calls: {tc_str}] "
            combined = f"{tc_note}{text}".strip()
            excerpt = combined if len(combined) <= msg_cap else combined[:half_cap] + " … " + combined[-(half_cap - 10):]
            lines.append(f'#{m["seq"]} [{m["role"]} {m.get("name") or ""}] {excerpt}')
        prefix = "\n".join(p for p in [*prior[-1:], snapshot, *lines[:1]] if p) + "\n"
        if len(prefix) >= cap:
            return prefix[:cap]
        budget = cap - len(prefix)
        # Keep as many whole recent lines as fit in `budget` (falling back to tail slice for a single giant line)
        kept_tail: list[str] = []
        used = 0
        for ln in reversed(lines[1:]):
            add = len(ln) + (1 if kept_tail else 0)
            if used + add > budget:
                if not kept_tail and budget > 0:
                    kept_tail.append(ln[-budget:])
                break
            kept_tail.append(ln)
            used += add
        kept_tail.reverse()
        return prefix + "\n".join(kept_tail)

    def _plan_compaction_split(
        self,
        store: SessionStore,
        session_id: str,
        workspace_root: Path,
        sandbox_mode: str,
        observed_prompt_tokens: int | None = None,
        force: bool = False,
    ) -> tuple[list[dict[str, Any]], int] | None:
        active = store.get_messages(session_id, include_compacted=False)
        openai_msgs = self.to_openai_messages(active, workspace_root, sandbox_mode)
        pruned_delta = self._last_pruned_tokens_saved
        est_tokens = self.estimate_tokens(openai_msgs)
        adj_observed = max(0, int(observed_prompt_tokens or 0) - pruned_delta)
        before_tokens = max(est_tokens, adj_observed)
        if not force and before_tokens < self.compact_threshold_tokens:
            return None
        # A prior summary has a late SQLite sequence but logically precedes retained turns.
        summaries = [m for m in active if m["role"] == "system" and m.get("name") == "context_compaction"]
        active = [m for m in active if m["role"] != "system" or m.get("name") != "context_compaction"]

        def _align_split(keep: int) -> int:
            idx = len(active) - keep
            while idx > 1 and active[idx].get("role") == "tool":
                idx -= 1
            return idx

        min_keep = 2 if force else self.keep_recent_messages
        if len(active) <= min_keep + 1:
            if force or len(active) <= 3:
                return None
            min_keep = max(2, len(active) - 2)

        split_idx = _align_split(min_keep)
        if not force:
            # Account for tool schema overhead missing from message-only char estimates and shrink
            # `min_keep` down to 2 when needed so one compaction achieves real headroom (~60% target)
            # instead of thrashing on every subsequent step.
            overhead = max(0, before_tokens - est_tokens)
            prefix_est = self.estimate_tokens(openai_msgs[:2])
            summary_est = 450
            target_tokens = int(self.compact_threshold_tokens * 0.62)
            while min_keep > 2:
                cand_idx = _align_split(min_keep)
                if cand_idx <= 1:
                    min_keep -= 1
                    continue
                recent_est = self.estimate_tokens(active[cand_idx:])
                if overhead + prefix_est + summary_est + recent_est <= target_tokens:
                    split_idx = cand_idx
                    break
                min_keep -= 1
                split_idx = _align_split(min_keep)

        if split_idx <= 1:
            return None

        if not force:
            older_turns = active[:split_idx]
            reclaimed_est = self.estimate_tokens(older_turns)
            min_reclaim = max(350, int(self.compact_threshold_tokens * 0.12))
            # Never thrash by re-compacting an existing summary plus only 1-2 small messages (<400 tok),
            # even if static prefix + tools overhead sits above compact_threshold_tokens.
            if summaries and reclaimed_est < 400 and len(older_turns) < 3:
                return None
            if (
                reclaimed_est < min_reclaim
                and len(older_turns) < 4
                and before_tokens < int(self.compact_threshold_tokens * 1.30)
            ):
                return None

        return summaries + active[:split_idx], before_tokens

    def maybe_compact(
        self,
        store: SessionStore,
        session_id: str,
        workspace_root: Path,
        sandbox_mode: str,
        observed_prompt_tokens: int | None = None,
        force: bool = False,
        focus: str = "",
    ) -> dict[str, Any] | None:
        """Tier-2 Deterministic Rule Compaction (synchronous fallback & offline-safe)."""
        plan = self._plan_compaction_split(
            store, session_id, workspace_root, sandbox_mode, observed_prompt_tokens, force
        )
        if plan is None:
            return None
        older, before_tokens = plan
        snapshot = self._task_snapshot(store, session_id, older)
        summary_text, files_read, files_edited = self._build_rule_summary(older, focus=focus)
        summary_text = summary_text.rstrip() + "\n" + snapshot
        store.commit_compaction(session_id, older, summary_text)
        self.bind_session(store, session_id, workspace_root, sandbox_mode, preserve_frozen_rules=True)
        refreshed = store.get_messages(session_id, include_compacted=False)
        after_tokens = self.estimate_tokens(
            self.to_openai_messages(refreshed, workspace_root, sandbox_mode)
        )
        return {
            "compacted_messages": len(older),
            "before_tokens": before_tokens,
            "after_tokens": after_tokens,
            "files_read": len(files_read),
            "files_edited": len(files_edited),
            "compaction_mode": "rule_based",
            "focus": focus.strip(),
        }

    async def maybe_compact_async(
        self,
        store: SessionStore,
        session_id: str,
        workspace_root: Path,
        sandbox_mode: str,
        observed_prompt_tokens: int | None = None,
        force: bool = False,
        llm: Any = None,
        focus: str = "",
    ) -> dict[str, Any] | None:
        """Tier-2 LLM-Driven Semantic Compaction (OpenHands Condenser / Claude Code `/compact <focus>`),
        gracefully falling back to deterministic rule compaction if LLM is unavailable or fails."""
        plan = self._plan_compaction_split(
            store, session_id, workspace_root, sandbox_mode, observed_prompt_tokens, force
        )
        if plan is None:
            return None
        older, before_tokens = plan
        snapshot = self._task_snapshot(store, session_id, older)
        rule_summary, files_read, files_edited = self._build_rule_summary(older, focus=focus)
        summary_text = rule_summary
        mode = "rule_based"

        usage = None
        # Use LLM semantic distillation whenever an LLM client is supplied
        if llm is not None:
            base_cap = (
                12_000
                if int(self.compact_threshold_tokens) <= 64_000
                else min(64_000, max(16_000, int(self.compact_threshold_tokens) // 4))
            )
            llm_model, llm_url, llm_key = _resolve_compact_probe_info(llm)
            probed_max_out: int | None = None
            transcript_cap = base_cap
            if llm_model:
                from forge_agent.core.model_limits import ensure_model_limits, resolve_model_limits

                if llm_url.lower().startswith(("http://", "https://")):
                    try:
                        await asyncio.wait_for(
                            ensure_model_limits(
                                llm_model, base_url=llm_url, api_key=llm_key, timeout=2.5
                            ),
                            timeout=2.8,
                        )
                    except (asyncio.TimeoutError, Exception):
                        pass

                lim = resolve_model_limits(llm_model, base_url=llm_url)
                eff_in = lim.effective_input_limit()
                if eff_in and eff_in > 0:
                    cjk_safe_cap = max(2_000, int(eff_in * 0.55 * 1.5))
                    transcript_cap = min(base_cap, cjk_safe_cap)
                if lim.max_output_tokens and lim.max_output_tokens > 0:
                    probed_max_out = int(lim.max_output_tokens)
            transcript = self._transcript(older, snapshot, max_chars=transcript_cap)
            focus_clause = (
                f"\nUser preservation focus: prioritize retaining details about: {focus.strip()}"
                if focus.strip()
                else ""
            )
            condense_msgs = [
                {
                    "role": "system",
                    "content": (
                        "You are an engineering context condenser. Distill the conversation history into a concise, "
                        "high-signal handoff summary with these exact sections:\n"
                        "## Goal\n## Verified Facts & Findings\n## Files Modified\n## Failed Attempts / Pitfalls\n## Next Steps\n"
                        "Be factual, cite exact file paths/symbols/errors, and keep it under 700 words."
                        + focus_clause
                    ),
                },
                {"role": "user", "content": f"Conversation history to condense:\n\n{transcript}"},
            ]
            try:
                complete_kwargs: dict[str, Any] = {"messages": condense_msgs, "tools": []}
                if probed_max_out is not None:
                    try:
                        sig = inspect.signature(llm.complete)
                        params = sig.parameters
                        accepts_max_tokens = (
                            "max_tokens" in params
                            or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
                        )
                    except (TypeError, ValueError):
                        accepts_max_tokens = False
                    if accepts_max_tokens:
                        complete_kwargs["max_tokens"] = min(4096, probed_max_out)
                resp = await asyncio.wait_for(llm.complete(**complete_kwargs), timeout=60.0)
                from forge_agent.core.llm import estimate_llm_cost_usd

                model = resp.model or llm.model
                served_ep = str(
                    getattr(resp, "endpoint", "")
                    or getattr(llm, "last_base_url", "")
                    or getattr(llm, "base_url", "")
                    or ""
                )
                usage = {
                    "model": model, "prompt_tokens": resp.prompt_tokens,
                    "completion_tokens": resp.completion_tokens, "cached_tokens": resp.cached_tokens,
                    "cache_reported": resp.has_cache_usage,
                    "cache_hit_rate": rate(resp.cached_tokens, resp.prompt_tokens) if resp.has_cache_usage else None,
                    "latency_ms": resp.latency_ms,
                    "cost_usd": estimate_llm_cost_usd(
                        model, resp.prompt_tokens, resp.completion_tokens, resp.cached_tokens,
                        base_url=served_ep,
                    ),
                }
                llm_out = (
                    (resp.content or "").strip()
                    if resp.finish_reason in {"stop", "end_turn", "length"}
                    else ""
                )
                if llm_out:
                    meta_tail = self._extract_rule_metadata_tail(rule_summary)
                    summary_text = (
                        "[Context Compaction Summary — LLM semantic handoff]\n"
                        + (f"Focus: {focus.strip()}\n" if focus.strip() else "")
                        + llm_out
                        + (f"\n{meta_tail}" if meta_tail else "")
                    )
                    mode = "llm_semantic"
            except Exception:
                mode = "rule_fallback"

        summary_text = summary_text.rstrip() + "\n" + snapshot
        store.commit_compaction(session_id, older, summary_text)
        await asyncio.to_thread(
            self.bind_session, store, session_id, workspace_root, sandbox_mode, preserve_frozen_rules=True
        )
        refreshed = store.get_messages(session_id, include_compacted=False)
        after_tokens = self.estimate_tokens(
            self.to_openai_messages(refreshed, workspace_root, sandbox_mode)
        )
        return {
            "compacted_messages": len(older),
            "before_tokens": before_tokens,
            "after_tokens": after_tokens,
            "files_read": len(files_read),
            "files_edited": len(files_edited),
            "compaction_mode": mode,
            "usage": usage,
            "focus": focus.strip(),
        }

    def emergency_overflow_compact(
        self,
        store: SessionStore,
        session_id: str,
        workspace_root: Path,
        sandbox_mode: str,
        *,
        condense_all_tools: bool = False,
        focus: str = "emergency context-overflow recovery",
    ) -> dict[str, Any] | None:
        """Multi-stage emergency recovery when a provider rejects a request for context overflow.

        Handles edge cases where standard `maybe_compact(force=True)` returns None:
        - Parallel tool wave (`[U1, A1, T1..T8]`) where `_align_split` walks back to `idx <= 1`.
        - Early turns (`len(active) <= 3`) with oversized tool outputs.
        - Retained recent turns whose oversized tool outputs still overflow after Stage 1 compaction.
        """
        if not condense_all_tools:
            standard = self.maybe_compact(
                store,
                session_id,
                workspace_root,
                sandbox_mode,
                force=True,
                focus=focus,
            )
            if standard is not None:
                return standard

        active_all = store.get_messages(session_id, include_compacted=False)
        before_tokens = self.estimate_tokens(
            self.to_openai_messages(active_all, workspace_root, sandbox_mode)
        )
        summaries = [m for m in active_all if m["role"] == "system" and m.get("name") == "context_compaction"]
        non_summary = [m for m in active_all if not (m["role"] == "system" and m.get("name") == "context_compaction")]

        # Stage A: Force Tier-1 watermark past ALL large active tool outputs (including the latest wave)
        max_tool_seq = max(
            (
                int(m["seq"])
                for m in non_summary
                if m.get("role") == "tool"
                and m.get("seq") is not None
                and len(str(m.get("content") or "")) >= 600
                and not str(m.get("content") or "").startswith("[Pruned stale ")
            ),
            default=None,
        )
        condensed_tools = 0
        if max_tool_seq is not None and (
            self._pruned_through_seq is None
            or max_tool_seq > self._pruned_through_seq
            or self.prune_tool_min_chars > 600
        ):
            target_wm = (
                max(self._pruned_through_seq, max_tool_seq)
                if self._pruned_through_seq is not None
                else max_tool_seq
            )
            # Lower prune_tool_min_chars persistently via _prefix_state + count affected tools
            for m in non_summary:
                if (
                    m.get("role") == "tool"
                    and m.get("seq") is not None
                    and int(m["seq"]) <= target_wm
                    and len(str(m.get("content") or "")) >= min(self.prune_tool_min_chars, 600)
                    and not str(m.get("content") or "").startswith("[Pruned stale ")
                ):
                    condensed_tools += 1
            lowered_min_chars = False
            if self.prune_tool_min_chars > 600:
                self.prune_tool_min_chars = 600
                lowered_min_chars = True
            self._pruned_through_seq = target_wm
            if self._prefix_state:
                self._prefix_state["pruned_through_seq"] = target_wm
                if lowered_min_chars or "pruned_tool_min_chars" in self._prefix_state:
                    self._prefix_state["pruned_tool_min_chars"] = self.prune_tool_min_chars
                store.save_prefix(session_id, self._prefix_state)

        after_stage_a = self.estimate_tokens(
            self.to_openai_messages(active_all, workspace_root, sandbox_mode)
        )
        if condensed_tools > 0 and after_stage_a < before_tokens and not condense_all_tools:
            return {
                "compacted_messages": 0,
                "condensed_tools": condensed_tools,
                "before_tokens": before_tokens,
                "after_tokens": after_stage_a,
                "files_read": 0,
                "files_edited": 0,
                "compaction_mode": "emergency_tool_condense",
                "focus": focus,
            }

        # Stage B: Collapse the overflowing assistant+tool wave.
        # Only preserve `non_summary[0]` when it is a user prompt; if Stage 1 already compacted
        # earlier turns leaving `non_summary[0]` as an `assistant(tool_calls)` message, compact
        # the whole wave together so we never leave an orphan `assistant(tool_calls)` behind.
        if len(non_summary) >= 2:
            keep_first_user = non_summary[0].get("role") == "user"
            older = (summaries + non_summary[1:]) if keep_first_user else (summaries + non_summary)
            snapshot = self._task_snapshot(store, session_id, older)
            summary_text, files_read, files_edited = self._build_rule_summary(older, focus=focus)
            if snapshot:
                summary_text = summary_text.rstrip() + "\n" + snapshot
            store.commit_compaction(session_id, older, summary_text)
            self.bind_session(store, session_id, workspace_root, sandbox_mode, preserve_frozen_rules=True)
            refreshed = store.get_messages(session_id, include_compacted=False)
            after_tokens = self.estimate_tokens(
                self.to_openai_messages(refreshed, workspace_root, sandbox_mode)
            )
            return {
                "compacted_messages": len(older),
                "condensed_tools": condensed_tools,
                "before_tokens": before_tokens,
                "after_tokens": after_tokens,
                "files_read": len(files_read),
                "files_edited": len(files_edited),
                "compaction_mode": "emergency_wave_collapse",
                "focus": focus,
            }

        if condensed_tools > 0:
            return {
                "compacted_messages": 0,
                "condensed_tools": condensed_tools,
                "before_tokens": before_tokens,
                "after_tokens": after_stage_a,
                "files_read": 0,
                "files_edited": 0,
                "compaction_mode": "emergency_tool_condense",
                "focus": focus,
            }
        return None
