"""Read-Only Explorer Subagent for context-isolated codebase search and summarization."""

from __future__ import annotations

import asyncio
import inspect
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.cache_metrics import rate
from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMClient,
    LLMResponse,
    estimate_llm_cost_usd,
    is_context_overflow_error,
    resolve_compact_threshold,
)
from forge_agent.core.model_limits import (
    calibrate_limits_from_error,
    ensure_model_limits,
    normalize_base_url_key,
    resolve_model_limits,
)
from forge_agent.core.post_hooks import PostToolHookRunner
from forge_agent.core.redaction import format_redaction_notice, redact_secrets, redact_text
from forge_agent.core.stuck import StuckDetector
from forge_agent.core.worker_handoff import capture_worker_handoff
from forge_agent.storage.store import SessionStore
from forge_agent.storage.tasks import check_delegation
from forge_agent.sandbox import create_sandbox
from forge_agent.sandbox.base import SandboxBackend
from forge_agent.sandbox.worktree import create_worktree
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry

WORKER_SYSTEM_PROMPT = """You are a General-Purpose Worker Subagent of ForgeAgent running in an isolated context window.

Rules:
1. You own a focused, bounded coding, testing, or refactoring subtask delegated by the parent agent.
2. Inspect relevant files first (`read_file`, `grep_search`, `repo_map`, `lsp_diagnostics`), apply minimal surgical edits (`edit_file`, `multi_edit`, `apply_patch`), and verify via `run_bash`.
3. Do NOT ask follow-up questions; execute autonomously within your step budget.
4. Return a crisp final report listing exact modified files, verification commands run, and outcomes."""

EXPLORER_SYSTEM_PROMPT = """You are the Explorer Subagent of ForgeAgent — a strictly read-only codebase researcher.

Rules:
1. You operate inside an isolated context window so the parent agent's context stays clean and compact.
2. You ONLY have read-only tools (`read_file`, `grep_search`, `glob_files`, `repo_map`, `code_symbols`, `codebase_search`). Never claim to edit files or run tests. Prefer `codebase_search` for concept questions and cross-file symbol discovery before reading full files.
3. Call multiple read-only tools in parallel when inspecting several files—they execute concurrently.
4. Locate relevant files, symbols, call paths, and root-cause clues quickly in as few steps as possible.
5. Return a concise, high-signal report with exact file paths, line numbers, and key code observations."""


def _resolve_served_endpoint(client: LLMClient, response: LLMResponse) -> str:
    """Resolve the actual serving endpoint (`response.endpoint` -> `client.last_base_url` -> `client.base_url`)."""
    for candidate in (
        getattr(response, "endpoint", ""),
        getattr(client, "last_base_url", ""),
        getattr(client, "base_url", ""),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return ""


def _opt_str(obj: Any, attr: str) -> str:
    val = getattr(obj, attr, "")
    return val.strip() if isinstance(val, str) else ""


def _resolve_subagent_probe_info(
    llm: Any,
    *,
    target_model: str = "",
    target_endpoint: str = "",
) -> tuple[str, str, str]:
    """Extract `(model, probe_url, api_key)` from a primary or matching failover LLM client."""
    raw_clients = getattr(llm, "clients", None)
    clients = list(raw_clients) if isinstance(raw_clients, (list, tuple)) and raw_clients else [llm]
    matched = clients[0]

    if target_model or target_endpoint:
        t_model = target_model.strip().lower()
        t_ep_key = normalize_base_url_key(target_endpoint)
        exact = None
        ep_match = None
        model_match = None
        for c in clients:
            c_model = _opt_str(c, "model").lower()
            c_raw = _opt_str(c, "raw_base_url")
            c_base = _opt_str(c, "base_url")
            c_ep_keys = {normalize_base_url_key(u) for u in (c_raw, c_base) if u}
            ep_ok = bool(t_ep_key and t_ep_key in c_ep_keys)
            model_ok = bool(t_model and c_model == t_model)
            if ep_ok and model_ok:
                exact = c
                break
            if ep_ok and ep_match is None:
                ep_match = c
            if model_ok and model_match is None:
                model_match = c
        matched = exact or ep_match or model_match or clients[0]

    model = target_model.strip() or _opt_str(matched, "model") or _opt_str(llm, "model")
    matched_raw = _opt_str(matched, "raw_base_url")
    matched_base = _opt_str(matched, "base_url")
    probe_url = matched_raw or matched_base or target_endpoint.strip() or _opt_str(llm, "base_url")
    t_ep_clean = target_endpoint.strip()
    matched_keys = {normalize_base_url_key(u) for u in (matched_raw, matched_base) if u}
    if t_ep_clean and matched_keys and normalize_base_url_key(t_ep_clean) not in matched_keys:
        probe_url = t_ep_clean
        api_key = ""
    else:
        api_key = _opt_str(matched, "_api_key")
    return model, probe_url, api_key


def _record_call(parent: ToolContext | None, sub_id: str, purpose: str,
                 client: LLMClient, response: LLMResponse) -> float:
    """Charge the caller immediately, even if a later request fails or is cancelled."""
    model = response.model or client.model
    served_endpoint = _resolve_served_endpoint(client, response)
    cost = estimate_llm_cost_usd(
        model, response.prompt_tokens, response.completion_tokens,
        response.cached_tokens, base_url=served_endpoint,
    )
    if parent and parent.record_usage:
        parent.record_usage({
            "subagent_id": sub_id, "purpose": purpose, "model": model,
            "prompt_tokens": response.prompt_tokens, "completion_tokens": response.completion_tokens,
            "cache_reported": response.has_cache_usage,
            "cache_hit_rate": rate(response.cached_tokens, response.prompt_tokens) if response.has_cache_usage else None,
            "cached_tokens": response.cached_tokens, "cost_usd": cost, "latency_ms": response.latency_ms,
        })
    return cost


def _exhausted(parent: ToolContext | None, used: int, limit: int | None) -> bool:
    if limit is not None and used >= limit:
        return True
    return bool(parent and parent.budget_exhausted and parent.budget_exhausted())


_SUBAGENT_DIGEST_PREFIX = "[Subagent Compaction Digest]"
_SUBAGENT_CONTINUE_PROMPT = (
    "Continue the delegated task from the digest and recent observations above."
)
_PRIOR_SUMMARY_MARKERS = (
    _SUBAGENT_DIGEST_PREFIX,
    "[Context Compaction Summary",
    "[Subagent Context Summary",
)
_MAX_CARRIED_DIGEST_CHARS = 2400


def _is_prior_summary_message(message: dict[str, Any]) -> bool:
    content = str(message.get("content") or "").strip()
    return any(content.startswith(marker) for marker in _PRIOR_SUMMARY_MARKERS)


def _extract_prior_digest(
    prior_digests: list[str],
    max_chars: int = _MAX_CARRIED_DIGEST_CHARS,
) -> str:
    """Extract and deduplicate structured facts and key bullets from prior digests within `max_chars`."""
    files_inspected: list[str] = []
    files_modified: list[str] = []
    errors: list[str] = []
    spilled: list[str] = []
    other_lines: list[str] = []
    timeline_lines: list[str] = []
    seen_other: set[str] = set()
    seen_timeline: set[str] = set()

    for digest in prior_digests:
        section = ""
        for raw_line in digest.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if any(line.startswith(marker) for marker in _PRIOR_SUMMARY_MARKERS):
                if "]" in line:
                    remainder = line.split("]", 1)[1].strip(" :-—")
                    if remainder:
                        line = remainder
                    else:
                        section = ""
                        continue
                else:
                    section = ""
                    continue
            if line in {
                "Prior summary (carried forward):",
                "Latest compacted turns:",
                "Condensed timeline:",
            }:
                section = ""
                continue
            if line.startswith("Files inspected:"):
                section = ""
                for item in line.split(":", 1)[1].split(","):
                    p = item.strip()
                    if p and p not in files_inspected:
                        files_inspected.append(p)
                continue
            if line.startswith("Files modified:"):
                section = ""
                for item in line.split(":", 1)[1].split(","):
                    p = item.strip()
                    if p and p not in files_modified:
                        files_modified.append(p)
                continue
            if line == "Observed errors/failures:":
                section = "errors"
                continue
            if line == "Spilled full outputs:":
                section = "spilled"
                continue
            if line.startswith("* ") and section == "errors":
                item = line[2:].strip()
                if item and item not in errors:
                    errors.append(item)
                continue
            if line.startswith("* ") and section == "spilled":
                item = line[2:].strip()
                if item and item not in spilled:
                    spilled.append(item)
                continue
            section = ""
            if line.startswith("- "):
                if line not in seen_timeline:
                    seen_timeline.add(line)
                    timeline_lines.append(line)
            else:
                formatted = f"  {line}" if line.startswith("* ") else line
                if formatted not in seen_other:
                    seen_other.add(formatted)
                    other_lines.append(formatted)

    header_lines: list[str] = []
    if files_inspected:
        header_lines.append(f"Files inspected: {', '.join(files_inspected[:30])}")
    if files_modified:
        header_lines.append(f"Files modified: {', '.join(files_modified[:30])}")
    if errors:
        header_lines.append("Observed errors/failures:")
        header_lines.extend(f"  * {e}" for e in errors[:8])
    if spilled:
        header_lines.append("Spilled full outputs:")
        header_lines.extend(f"  * {s}" for s in spilled[:6])
    header_lines.extend(other_lines)

    base = "\n".join(header_lines)
    if len(base) >= max_chars:
        return base[:max_chars]

    kept_timeline: list[str] = []
    budget = max_chars - len(base) - (1 if base else 0)
    for tl in reversed(timeline_lines):
        cost = len(tl) + (1 if kept_timeline else 0)
        if cost > budget:
            break
        kept_timeline.append(tl)
        budget -= cost
    kept_timeline.reverse()

    parts = [p for p in (base, "\n".join(kept_timeline)) if p]
    return "\n".join(parts)[:max_chars]


def _truncate_emergency_tool_output(tool_name: str, raw: str, max_chars: int = 2000) -> str:
    """Hard head+tail truncation for context-overflow recovery when turns cannot be split further."""
    if len(raw) <= max_chars:
        return raw
    notice = (
        f"\n... [Truncated {tool_name} output ({len(raw)} chars) "
        f"for context-overflow recovery] ...\n"
    )
    budget = max(200, max_chars - len(notice))
    head = int(budget * 0.6)
    tail = budget - head
    return f"{raw[:head]}{notice}{raw[-tail:]}"


def _prune_ephemeral_messages(
    messages: list[dict[str, Any]],
    context: ContextManager,
    keep_recent: int = 6,
    *,
    state: dict[str, Any] | None = None,
    observed_prompt_tokens: int | None = None,
    force: bool = False,
) -> bool:
    """Keep long-running subagent contexts inside the model's dynamic threshold.

    - Tier 1 (>=75% of threshold): watermark-pinned batch condensation of stale tool outputs
      older than `keep_recent` messages, avoiding per-step KV-cache prefix invalidation.
    - Tier 2 (>=95% of threshold): adaptive anti-thrashing collapse of older middle turns into
      a strict-alternation assistant digest + user continuation pair, carrying forward prior
      digests while preserving system prompts, the initial delegated task, and recent turns.
    - Emergency (`force=True`): bypasses thresholds and anti-thrashing skips, condenses stale
      tool outputs down to `keep_recent=2`, collapses older turns into the digest pair, and
      head+tail truncates oversized tool contents in `messages[3:]` (~2000 chars) if needed so
      overflow recovery always shrinks the prompt.
    """
    threshold = max(4_000, int(context.compact_threshold_tokens))
    min_keep = min(max(1, keep_recent), 2)
    if len(messages) <= 3:
        return False
    if not force and len(messages) <= 3 + min_keep:
        return False

    obs_raw = max(0, int(observed_prompt_tokens or 0))
    if state is not None:
        state.setdefault("pruned_until", 3)
        state.setdefault("pruned_delta", 0)
        if "_last_observed_tokens" in state and state["_last_observed_tokens"] != obs_raw:
            state["pruned_delta"] = 0
        state["_last_observed_tokens"] = obs_raw
        pruned_delta = max(0, int(state.get("pruned_delta") or 0))
    else:
        pruned_delta = 0
    pruned_delta_start = pruned_delta

    def _effective_tokens(current_est: int) -> int:
        if obs_raw <= 0:
            return current_est
        return max(current_est, max(0, obs_raw - pruned_delta))

    est_initial = context.estimate_tokens(messages)
    est = est_initial
    effective = _effective_tokens(est)
    if not force and effective < int(threshold * 0.75):
        return False

    mutated = False
    tier1_keep = min_keep if force else keep_recent
    prune_end = len(messages) - tier1_keep
    watermark = (
        3
        if force
        else (max(3, min(int(state["pruned_until"]), len(messages))) if state is not None else 3)
    )

    if prune_end > watermark:
        eligible_indices: list[int] = []
        min_tool_chars = 600 if force else 1200
        for idx in range(watermark, prune_end):
            m = messages[idx]
            if m.get("role") != "tool":
                continue
            raw = str(m.get("content") or "")
            if len(raw) >= min_tool_chars and not raw.startswith("[Pruned stale "):
                eligible_indices.append(idx)

        should_tier1 = (
            bool(eligible_indices)
            if (force or state is None)
            else (
                bool(eligible_indices)
                and (len(eligible_indices) >= 2 or effective >= int(threshold * 0.90))
            )
        )
        if should_tier1:
            t1_changed = False
            for idx in eligible_indices:
                m = messages[idx]
                raw = str(m.get("content") or "")
                condensed = context._condense_stale_tool_output(m.get("name") or "tool", raw)
                if not force or len(condensed) < len(raw):
                    messages[idx] = {**m, "content": condensed}
                    t1_changed = True
            if t1_changed:
                mutated = True
                est = context.estimate_tokens(messages)
                pruned_delta = pruned_delta_start + max(0, est_initial - est)
                if state is not None:
                    state["pruned_until"] = max(int(state.get("pruned_until", 3)), prune_end)
                    state["pruned_delta"] = pruned_delta

    effective = _effective_tokens(est)
    if not force and effective < int(threshold * 0.95):
        return mutated

    # Tier 2: adaptive anti-thrashing collapse aligned so we never orphan a tool response.
    tier2_applied = False
    has_prior_digest_pair = (
        len(messages) > 4
        and _is_prior_summary_message(messages[3])
        and messages[4].get("role") == "user"
        and str(messages[4].get("content") or "").strip() == _SUBAGENT_CONTINUE_PROMPT
    )
    min_split = 6 if has_prior_digest_pair else 5

    def _align_split(keep: int) -> int:
        idx = len(messages) - keep
        if idx < 3:
            return 3
        while idx > 3 and messages[idx].get("role") == "tool":
            idx -= 1
        return idx

    if force:
        split_idx = _align_split(min_keep)
    else:
        effective_keep = max(min_keep, keep_recent)
        overhead = max(0, effective - est)
        prefix_est = context.estimate_tokens(messages[:3])
        summary_est = 650 if has_prior_digest_pair else 450
        target_tokens = int(threshold * 0.65)

        split_idx = _align_split(effective_keep)
        while effective_keep > min_keep:
            cand_idx = _align_split(effective_keep)
            if cand_idx >= min_split:
                recent_est = context.estimate_tokens(messages[cand_idx:])
                split_idx = cand_idx
                if overhead + prefix_est + summary_est + recent_est <= target_tokens:
                    break
            effective_keep -= 1
            split_idx = _align_split(effective_keep)

    if min_split <= split_idx < len(messages):
        older = messages[3:split_idx]
        prior_digests: list[str] = []
        fresh_older: list[dict[str, Any]] = []
        for m in older:
            c = str(m.get("content") or "").strip()
            if any(c.startswith(marker) for marker in _PRIOR_SUMMARY_MARKERS):
                prior_digests.append(c)
            elif m.get("role") == "user" and c == _SUBAGENT_CONTINUE_PROMPT:
                continue
            else:
                fresh_older.append(m)

        if fresh_older:
            new_summary, _, _ = context._build_rule_summary(fresh_older)
            carried = _extract_prior_digest(prior_digests) if prior_digests else ""
            if carried:
                merged_summary = (
                    f"Prior summary (carried forward):\n{carried}\n\n"
                    f"Latest compacted turns:\n{new_summary}"
                )
            else:
                merged_summary = new_summary

            digest_msg: dict[str, Any] = {
                "role": "assistant",
                "content": f"{_SUBAGENT_DIGEST_PREFIX}\n{merged_summary}",
            }
            if messages[split_idx].get("role") == "user":
                replacement = [digest_msg]
            else:
                replacement = [
                    digest_msg,
                    {"role": "user", "content": _SUBAGENT_CONTINUE_PROMPT},
                ]

            est_after_t2 = context.estimate_tokens(messages[:3] + replacement + messages[split_idx:])
            reclaimed_t2 = est - est_after_t2
            net_reclaimed_t2 = est_initial - est_after_t2
            min_reclaim = max(350, int(threshold * 0.10))
            should_apply_t2 = (
                net_reclaimed_t2 > 0
                if force
                else (
                    reclaimed_t2 > 0
                    and (reclaimed_t2 >= min_reclaim or effective >= int(threshold * 1.15))
                )
            )
            if should_apply_t2:
                messages[3:split_idx] = replacement
                est = est_after_t2
                pruned_delta = pruned_delta_start + max(0, est_initial - est)
                mutated = True
                tier2_applied = True
                if state is not None:
                    state["pruned_until"] = 3 + len(replacement)
                    state["pruned_delta"] = pruned_delta

    # Emergency overflow fallback: when `force=True` cannot split older turns (e.g., a single huge
    # tool output overflowed the context window) or failed to reclaim meaningful headroom, head+tail
    # truncate oversized tool contents in `messages[3:]` to ~2000 chars so retry ALWAYS shrinks context.
    if force and (not tier2_applied or (est_initial - est) < max(500, int(est_initial * 0.20))):
        emergency_changed = False
        for idx in range(3, len(messages)):
            m = messages[idx]
            if m.get("role") != "tool":
                continue
            raw = str(m.get("content") or "")
            if len(raw) > 2000:
                truncated = _truncate_emergency_tool_output(
                    m.get("name") or "tool", raw, max_chars=2000
                )
                if len(truncated) < len(raw):
                    messages[idx] = {**m, "content": truncated}
                    emergency_changed = True
        if emergency_changed:
            est = context.estimate_tokens(messages)
            pruned_delta = pruned_delta_start + max(0, est_initial - est)
            mutated = True
            if state is not None:
                state["pruned_delta"] = pruned_delta

    if force and not mutated:
        prose_changed = False
        for idx in range(3, len(messages)):
            m = messages[idx]
            updated = dict(m)
            changed_here = False
            if updated.get("reasoning_content"):
                updated.pop("reasoning_content", None)
                changed_here = True
            content = updated.get("content")
            if isinstance(content, str) and len(content) > 2000:
                trimmed = _truncate_emergency_tool_output(
                    str(updated.get("role") or "message"), content, max_chars=2000
                )
                if len(trimmed) < len(content):
                    updated["content"] = trimmed
                    changed_here = True
            if changed_here:
                messages[idx] = updated
                prose_changed = True
        if prose_changed:
            est = context.estimate_tokens(messages)
            pruned_delta = pruned_delta_start + max(0, est_initial - est)
            mutated = True
            if state is not None:
                state["pruned_delta"] = pruned_delta

    return mutated


@dataclass(slots=True)
class SubagentResult:
    subagent_id: str
    report: str
    steps: int
    total_tokens: int
    latency_ms: int
    files_inspected: list[str] = field(default_factory=list)
    isolated_messages: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    estimated_cost_usd: float = 0.0


def build_readonly_explorer_registry() -> ToolRegistry:
    """Create a physically restricted ToolRegistry containing ONLY read-only inspection tools."""
    from forge_agent.tools.builtin import build_default_registry

    full = build_default_registry()
    readonly = ToolRegistry()
    for allowed_name in ("read_file", "grep_search", "glob_files", "repo_map", "code_symbols", "codebase_search"):
        tool = full.get(allowed_name)
        if tool is not None:
            readonly.register(tool)
    return readonly


class ExplorerSubagent:
    """Executes bounded read-only codebase exploration in an isolated ephemeral message window."""

    def __init__(
        self,
        llm: LLMClient,
        sandbox: SandboxBackend,
        max_steps: int = 15,
        max_token_budget: int | None = None,
        tool_output_max_chars: int = 30_000,
        doom_loop_threshold: int = 3,
        compact_threshold_tokens: int | None = None,
        compact_threshold_ratio: float = 0.60,
        permission_store: Any = None,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
        allow_container_secrets: bool = False,
        lsp_manager: Any = None,
    ) -> None:
        self.llm = llm
        self.sandbox = sandbox
        self.max_steps = max_steps
        self.max_token_budget = max_token_budget
        self.doom_loop_threshold = max(2, int(doom_loop_threshold))
        self.compact_threshold_ratio = float(compact_threshold_ratio or 0.60)
        self.permission_store = permission_store
        self.deny_data_dirs = tuple(Path(p) for p in (deny_data_dirs or ()))
        self.allow_container_secrets = bool(allow_container_secrets)
        self.lsp_manager = lsp_manager
        self.tools = build_readonly_explorer_registry()
        self.hooks = HookEngine(
            [
                SecurityPolicyHook(
                    require_approval_for_edits=True,
                    read_only_tools=self.tools.read_only_names(),
                    plan_only=True,
                    permission_store=self.permission_store,
                    deny_data_dirs=self.deny_data_dirs or None,
                    is_windows=bool(sandbox.mode == "local" and sys.platform == "win32"),
                    allow_container_secrets=self.allow_container_secrets,
                    workspace_root=sandbox.workspace_root,
                )
            ]
        )
        self._compact_threshold_pinned = (
            compact_threshold_tokens is not None and compact_threshold_tokens > 0
        )
        init_model = _opt_str(llm, "model")
        init_base_url = _opt_str(llm, "raw_base_url") or _opt_str(llm, "base_url")
        resolved_compact = (
            int(compact_threshold_tokens)
            if self._compact_threshold_pinned
            else (
                resolve_compact_threshold(
                    init_model, ratio=self.compact_threshold_ratio, base_url=init_base_url
                )
                if init_model
                else 64_000
            )
        )
        self.context = ContextManager(
            tool_output_max_chars=tool_output_max_chars,
            compact_threshold_tokens=resolved_compact,
            auto_compact_threshold=not self._compact_threshold_pinned,
            compact_threshold_ratio=self.compact_threshold_ratio,
        )

    async def explore(
        self,
        task: str,
        focus_paths: list[str] | None = None,
        parent_ctx: ToolContext | None = None,
    ) -> SubagentResult:
        sub_id = f"sub_{uuid.uuid4().hex[:8]}"
        start = time.perf_counter()
        workspace_root: Path = self.sandbox.workspace_root

        async def _emit_parent(ev_type: EventType, payload: dict[str, Any]) -> None:
            if parent_ctx is not None and parent_ctx.emit_event is not None:
                await parent_ctx.emit_event(
                    AgentEvent(
                        type=ev_type,
                        session_id=parent_ctx.session_id,
                        run_id=parent_ctx.run_id,
                        step=parent_ctx.step,
                        payload=payload,
                    )
                )

        await _emit_parent(
            EventType.SUBAGENT_STARTED,
            {
                "subagent_id": sub_id,
                "role": "explorer",
                "task": task,
                "focus_paths": focus_paths or [],
                "allowed_tools": self.tools.list_names(),
            },
        )

        focus_note = (
            f"\nSuggested focus paths: {', '.join(focus_paths)}" if focus_paths else ""
        )
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": EXPLORER_SYSTEM_PROMPT},
            {
                "role": "system",
                "content": f"[Explorer Workspace] root={workspace_root.name} mode=read_only",
            },
            {"role": "user", "content": f"Exploration task: {task}{focus_note}"},
        ]

        tool_schemas = self.tools.to_openai_schemas()
        active_ctx = ContextManager(
            tool_output_max_chars=self.context.tool_output_max_chars,
            compact_threshold_tokens=self.context.compact_threshold_tokens,
            auto_compact_threshold=not self._compact_threshold_pinned,
            compact_threshold_ratio=self.compact_threshold_ratio,
        )
        current_model, init_url, init_key = _resolve_subagent_probe_info(self.llm)
        current_endpoint_key = normalize_base_url_key(init_url)

        async def _sync_failover_window(resp: LLMResponse) -> None:
            nonlocal current_model, current_endpoint_key
            if self._compact_threshold_pinned:
                return
            served_model = _opt_str(resp, "model")
            served_url = (
                _opt_str(resp, "endpoint")
                or _opt_str(self.llm, "last_base_url")
                or _opt_str(self.llm, "raw_base_url")
                or _opt_str(self.llm, "base_url")
            )
            if not served_model:
                return
            served_ep_key = normalize_base_url_key(served_url)
            if served_model != current_model or (
                served_ep_key and served_ep_key != current_endpoint_key
            ):
                if served_url.lower().startswith(("http://", "https://")):
                    _, probe_url, probe_key = _resolve_subagent_probe_info(
                        self.llm,
                        target_model=served_model,
                        target_endpoint=served_url,
                    )
                    target_url = probe_url or served_url
                    if target_url.lower().startswith(("http://", "https://")):
                        try:
                            await asyncio.wait_for(
                                ensure_model_limits(
                                    served_model,
                                    base_url=target_url,
                                    api_key=probe_key,
                                    timeout=2.0,
                                ),
                                timeout=2.3,
                            )
                        except (asyncio.TimeoutError, Exception):
                            pass
                current_model = served_model
                if served_ep_key:
                    current_endpoint_key = served_ep_key
            new_thresh = resolve_compact_threshold(
                served_model, ratio=self.compact_threshold_ratio, base_url=served_url
            )
            if new_thresh != active_ctx.compact_threshold_tokens:
                active_ctx.compact_threshold_tokens = new_thresh

        total_tokens = 0
        prompt_tokens = 0
        completion_tokens = 0
        cached_tokens = 0
        cost_usd = 0.0
        steps_taken = 0
        files_inspected: list[str] = []
        final_report = ""
        status = "completed"
        error_text = ""
        latency_ms: int | None = None
        stuck_detector = StuckDetector(threshold=self.doom_loop_threshold, max_nudges=2)
        stuck_halted = False
        truncated_tool_retries = 0
        max_truncated_tool_retries = 1
        prune_state: dict[str, Any] = {"pruned_until": 3, "pruned_delta": 0}
        last_prompt_tokens: int | None = None

        complete_sig = inspect.signature(self.llm.complete)

        async def _complete_with_overflow_recovery(
            msgs: list[dict[str, Any]],
            tools: list[dict[str, Any]],
        ) -> LLMResponse:
            call_kwargs: dict[str, Any] = {"messages": msgs, "tools": tools}
            if "prompt_cache_key" in complete_sig.parameters:
                call_kwargs["prompt_cache_key"] = f"forge:exp:{sub_id}"
            try:
                return await self.llm.complete(**call_kwargs)
            except Exception as exc:
                err_ep = (
                    _opt_str(self.llm, "last_error_base_url")
                    or _opt_str(self.llm, "last_base_url")
                    or _opt_str(self.llm, "raw_base_url")
                    or _opt_str(self.llm, "base_url")
                )
                err_model = _opt_str(self.llm, "last_error_model") or current_model
                already_cal = bool(
                    getattr(exc, "_forge_calibrated", False)
                    or getattr(exc.__cause__, "_forge_calibrated", False)
                )
                calibrated = (
                    None
                    if already_cal
                    else calibrate_limits_from_error(exc, model=err_model, base_url=err_ep)
                )
                if (
                    (calibrated is not None or already_cal)
                    and not self._compact_threshold_pinned
                    and err_model
                    and (not current_model or err_model == current_model)
                ):
                    active_ctx.compact_threshold_tokens = resolve_compact_threshold(
                        err_model, ratio=self.compact_threshold_ratio, base_url=err_ep
                    )
                if not is_context_overflow_error(exc):
                    raise
                reduced = _prune_ephemeral_messages(
                    msgs,
                    active_ctx,
                    keep_recent=2,
                    state=prune_state,
                    observed_prompt_tokens=last_prompt_tokens,
                    force=True,
                )
                if not reduced:
                    raise
                return await self.llm.complete(**call_kwargs)

        child_tool_ctx = ToolContext(
            workspace_root=workspace_root,
            sandbox=self.sandbox,
            session_id=parent_ctx.session_id if parent_ctx else sub_id,
            run_id=parent_ctx.run_id if parent_ctx else sub_id,
            deny_data_dirs=self.deny_data_dirs,
            allow_container_secrets=self.allow_container_secrets,
            lsp_manager=(
                self.lsp_manager
                if self.lsp_manager is not None
                else getattr(parent_ctx, "lsp_manager", None)
            ),
        )

        try:
            if (
                not self._compact_threshold_pinned
                and current_model
                and init_url.lower().startswith(("http://", "https://"))
            ):
                try:
                    await asyncio.wait_for(
                        ensure_model_limits(
                            current_model, base_url=init_url, api_key=init_key, timeout=2.0
                        ),
                        timeout=2.3,
                    )
                except (asyncio.TimeoutError, Exception):
                    pass
                active_ctx.compact_threshold_tokens = resolve_compact_threshold(
                    current_model, ratio=self.compact_threshold_ratio, base_url=init_url
                )
            for step in range(1, self.max_steps + 1):
                if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                    status = "budget_exceeded"
                    break
                _prune_ephemeral_messages(
                    messages,
                    active_ctx,
                    state=prune_state,
                    observed_prompt_tokens=last_prompt_tokens,
                )
                steps_taken = step
                resp = await _complete_with_overflow_recovery(messages, tool_schemas)
                total_tokens += resp.prompt_tokens + resp.completion_tokens
                prompt_tokens += resp.prompt_tokens
                completion_tokens += resp.completion_tokens
                cached_tokens += resp.cached_tokens
                if resp.prompt_tokens > 0:
                    last_prompt_tokens = resp.prompt_tokens
                    prune_state["pruned_delta"] = 0
                    prune_state["_last_observed_tokens"] = resp.prompt_tokens
                await _sync_failover_window(resp)
                cost_usd = round(
                    cost_usd + _record_call(parent_ctx, sub_id, "delegate_explore", self.llm, resp),
                    6,
                )

                if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                    status = "budget_exceeded"
                    if (
                        not resp.tool_calls
                        and resp.finish_reason not in {"length", "max_tokens", "content_filter"}
                        and (resp.content or "").strip()
                    ):
                        final_report = f"{resp.content.strip()}\n\n[Explorer token budget reached.]"
                    else:
                        final_report = "Explorer token budget reached. Inspected: " + (
                            ", ".join(files_inspected) or "none"
                        )
                    break

                if resp.finish_reason in {"length", "max_tokens", "content_filter"}:
                    if (
                        resp.finish_reason in {"length", "max_tokens"}
                        and resp.tool_calls
                        and truncated_tool_retries < max_truncated_tool_retries
                        and step < self.max_steps
                    ):
                        truncated_tool_retries += 1
                        served_ep = _resolve_served_endpoint(self.llm, resp)
                        lim = (
                            resolve_model_limits(current_model, base_url=served_ep)
                            if current_model
                            else None
                        )
                        max_out = lim.max_output_tokens if lim is not None else None
                        cap_hint = f" ({max_out} tokens)" if max_out and max_out > 0 else ""
                        if messages and messages[-1].get("role") == "user":
                            messages.append(
                                {
                                    "role": "assistant",
                                    "content": (resp.content or "").strip()
                                    or "[Previous tool call truncated at output limit.]",
                                }
                            )
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"[Output Limit Reached] Your previous tool call was truncated by the model's "
                                    f"output token limit{cap_hint} and was NOT executed. Issue a smaller, more "
                                    f"concise tool call and keep reasoning brief, then retry."
                                ),
                            }
                        )
                        continue
                    status = "incomplete"
                    partial_note = (resp.content or "").strip()
                    inspected_str = ", ".join(files_inspected) or "none"
                    reason_label = (
                        "content filter"
                        if resp.finish_reason == "content_filter"
                        else f"output limit ({resp.finish_reason})"
                    )
                    if resp.tool_calls:
                        prefix = f"{partial_note}\n\n" if partial_note else ""
                        final_report = (
                            f"{prefix}Explorer stopped before completing: response was truncated by {reason_label}; "
                            f"partial tool calls were not executed. Inspected: {inspected_str}"
                        )
                    elif resp.finish_reason == "content_filter":
                        prefix = f"{partial_note}\n\n" if partial_note else ""
                        final_report = (
                            f"{prefix}Explorer stopped before completing: response was blocked by content filter. "
                            f"Inspected: {inspected_str}"
                        )
                    else:
                        messages.append({"role": "assistant", "content": resp.content})
                        if partial_note:
                            final_report = (
                                f"{partial_note}\n\n"
                                f"[Note: Explorer response truncated by {reason_label}. "
                                f"Inspected: {inspected_str}]"
                            )
                        else:
                            final_report = (
                                f"Explorer response truncated by {reason_label}. "
                                f"Inspected: {inspected_str}"
                            )
                    break

                assistant_msg: dict[str, Any] = {"role": "assistant", "content": resp.content}
                if resp.tool_calls:
                    assistant_msg["tool_calls"] = [tc.to_openai_dict() for tc in resp.tool_calls]
                    if getattr(resp, "reasoning_content", ""):
                        assistant_msg["reasoning_content"] = resp.reasoning_content
                messages.append(assistant_msg)

                if not resp.tool_calls:
                    final_report = resp.content
                    break

                # Pre-check stuck loops deterministically before running read-only calls concurrently
                pre_actions: list[tuple[Any, str | None]] = []
                for tc_item in resp.tool_calls:
                    if isinstance(tc_item.arguments, dict) and "_parse_error" in tc_item.arguments:
                        pre_actions.append((tc_item, None))
                        continue
                    pre_sig = stuck_detector.check_pre_call(tc_item.name, tc_item.arguments)
                    if pre_sig is not None and pre_sig.recovery_stage == "halt":
                        stuck_halted = True
                        status = "stuck_halted"
                        final_report = (
                            f"Explorer halted due to stuck loop ({pre_sig.pattern}): {pre_sig.message}\n"
                            f"Files inspected: {', '.join(files_inspected) or 'none'}"
                        )
                        break
                    if pre_sig is not None and pre_sig.recovery_stage == "nudge":
                        pre_actions.append((tc_item, f"[Stuck Guard] {pre_sig.message}"))
                    else:
                        pre_actions.append((tc_item, None))
                if stuck_halted:
                    break

                async def _run_sub_tc(tc_item: Any, override_out: str | None) -> tuple[Any, str, bool]:
                    if override_out is not None:
                        return tc_item, override_out, False
                    if isinstance(tc_item.arguments, dict) and "_parse_error" in tc_item.arguments:
                        raw_snip = str(tc_item.arguments.get("_parse_error", ""))[:200]
                        return (
                            tc_item,
                            f"Error: Malformed JSON arguments for tool '{tc_item.name}' ({raw_snip!r}). "
                            "Please emit strictly valid JSON matching its schema.",
                            True,
                        )
                    # Enforce security hook (strictly blocks .env / private keys even in read-only mode)
                    decision = self.hooks.evaluate_pre_tool(tc_item.name, tc_item.arguments)
                    if decision.action != HookAction.ALLOW:
                        return tc_item, f"Blocked in read-only explorer subagent: {decision.reason}", True
                    if tc_item.name == "read_file" and tc_item.arguments.get("path"):
                        p = str(tc_item.arguments["path"])
                        if p not in files_inspected:
                            files_inspected.append(p)
                    exec_res = await self.tools.execute(tc_item.name, tc_item.arguments, child_tool_ctx)
                    safe_sub_out, sub_redacted = redact_secrets(exec_res.output)
                    out_str, _ = active_ctx.truncate_or_spill(
                        safe_sub_out, workspace_root=workspace_root, tool_call_id=tc_item.id
                    )
                    if sub_redacted > 0:
                        out_str = out_str + format_redaction_notice(sub_redacted)
                    return tc_item, out_str, exec_res.is_error

                # Execute read-only tool calls in parallel via asyncio.gather while preserving result order
                batch_out = await asyncio.gather(*(_run_sub_tc(tc, ov) for tc, ov in pre_actions))
                for tc, out, is_err in batch_out:
                    if not (isinstance(tc.arguments, dict) and "_parse_error" in tc.arguments):
                        post_sig = stuck_detector.record_observation(
                            tc.name, tc.arguments, is_error=is_err, output=out
                        )
                        if post_sig is not None and post_sig.recovery_stage == "halt":
                            stuck_halted = True
                            status = "stuck_halted"
                            final_report = (
                                f"Explorer halted due to repeated errors ({post_sig.pattern}): {post_sig.message}\n"
                                f"Files inspected: {', '.join(files_inspected) or 'none'}"
                            )
                            break
                        if post_sig is not None and post_sig.recovery_stage == "nudge":
                            out = f"{out}\n\n[Stuck Guard] {post_sig.message}"
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "content": out,
                        }
                    )
                if stuck_halted:
                    break

                if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                    status = "budget_exceeded"
                    break

            # Never issue an extra synthesis call after the token ceiling.
            if not final_report and _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                status = "budget_exceeded"
                final_report = "Explorer token budget reached. Inspected: " + (", ".join(files_inspected) or "none")
            if not final_report:
                _prune_ephemeral_messages(
                    messages,
                    active_ctx,
                    state=prune_state,
                    observed_prompt_tokens=last_prompt_tokens,
                )
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "Exploration step budget reached. Do NOT call any more tools; "
                            "summarize your concrete findings concisely now."
                        ),
                    }
                )
                synth = await _complete_with_overflow_recovery(messages, tool_schemas)
                total_tokens += synth.prompt_tokens + synth.completion_tokens
                prompt_tokens += synth.prompt_tokens
                completion_tokens += synth.completion_tokens
                cached_tokens += synth.cached_tokens
                if synth.prompt_tokens > 0:
                    last_prompt_tokens = synth.prompt_tokens
                    prune_state["pruned_delta"] = 0
                    prune_state["_last_observed_tokens"] = synth.prompt_tokens
                await _sync_failover_window(synth)
                cost_usd = round(
                    cost_usd + _record_call(parent_ctx, sub_id, "delegate_explore", self.llm, synth),
                    6,
                )
                synth_text = (synth.content or "").strip()
                if synth.finish_reason in {"length", "max_tokens", "content_filter"}:
                    status = "incomplete"
                    inspected_str = ", ".join(files_inspected) or "none"
                    if synth_text:
                        final_report = (
                            f"{synth_text}\n\n"
                            f"[Note: Explorer synthesis truncated ({synth.finish_reason}). Inspected: {inspected_str}]"
                        )
                    else:
                        final_report = (
                            f"Explorer synthesis truncated ({synth.finish_reason}). Inspected: {inspected_str}"
                        )
                elif synth_text:
                    final_report = synth.content
                else:
                    final_report = (
                        "Explorer subagent reached step budget. Inspected: "
                        + (", ".join(files_inspected) or "none")
                    )

            latency_ms = int((time.perf_counter() - start) * 1000)
            return SubagentResult(
                subagent_id=sub_id,
                report=final_report,
                steps=steps_taken,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
                files_inspected=files_inspected,
                isolated_messages=len(messages),
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cached_tokens=cached_tokens,
                estimated_cost_usd=cost_usd,
            )
        except asyncio.CancelledError:
            status = "cancelled"
            error_text = "cancelled"
            raise
        except Exception as exc:
            status = "error"
            error_text = redact_text(str(exc))[:500]
            raise
        finally:
            if latency_ms is None:
                latency_ms = int((time.perf_counter() - start) * 1000)
            completed_payload: dict[str, Any] = {
                "subagent_id": sub_id,
                "role": "explorer",
                "status": status,
                "steps": steps_taken,
                "total_tokens": total_tokens,
                "estimated_cost_usd": cost_usd,
                "latency_ms": latency_ms,
                "files_inspected": files_inspected,
                "isolated_messages": len(messages),
            }
            if error_text:
                completed_payload["error"] = error_text
            try:
                await _emit_parent(EventType.SUBAGENT_COMPLETED, completed_payload)
            except Exception:
                pass


def build_explorer_subagent_tool(
    llm: LLMClient,
    sandbox: SandboxBackend,
    max_steps: int = 15,
    max_token_budget: int | None = None,
    tool_output_max_chars: int = 30_000,
    doom_loop_threshold: int = 3,
    compact_threshold_tokens: int | None = None,
    compact_threshold_ratio: float = 0.60,
    permission_store: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    allow_container_secrets: bool = False,
    lsp_manager: Any = None,
) -> Tool:
    """Expose `delegate_explore` as a read-only tool in the parent AgentHarness."""

    explorer = ExplorerSubagent(
        llm=llm,
        sandbox=sandbox,
        max_steps=max_steps,
        max_token_budget=max_token_budget,
        tool_output_max_chars=tool_output_max_chars,
        doom_loop_threshold=doom_loop_threshold,
        compact_threshold_tokens=compact_threshold_tokens,
        compact_threshold_ratio=compact_threshold_ratio,
        permission_store=permission_store,
        deny_data_dirs=deny_data_dirs,
        allow_container_secrets=allow_container_secrets,
        lsp_manager=lsp_manager,
    )

    async def _delegate_explore(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        task = str(args.get("task", "")).strip()
        if not task:
            return ToolExecutionResult(output="Error: 'task' is required.", is_error=True)
        raw_focus = args.get("focus_paths") or []
        focus_paths = [str(p) for p in raw_focus] if isinstance(raw_focus, list) else []
        if getattr(ctx, "lsp_manager", None) is not None:
            explorer.lsp_manager = ctx.lsp_manager

        sub_res = await explorer.explore(task=task, focus_paths=focus_paths, parent_ctx=ctx)
        header = (
            f"[Explorer Subagent {sub_res.subagent_id} | "
            f"steps={sub_res.steps} | isolated_msgs={sub_res.isolated_messages} | "
            f"tokens={sub_res.total_tokens} | files={', '.join(sub_res.files_inspected) or 'none'}]\n\n"
        )
        return ToolExecutionResult(
            output=header + sub_res.report,
            metadata={
                "subagent_id": sub_res.subagent_id,
                "subagent_steps": sub_res.steps,
                "subagent_tokens": sub_res.total_tokens,
                "subagent_prompt_tokens": sub_res.prompt_tokens,
                "subagent_completion_tokens": sub_res.completion_tokens,
                "subagent_cached_tokens": sub_res.cached_tokens,
                "subagent_cost_usd": sub_res.estimated_cost_usd,
                "subagent_latency_ms": sub_res.latency_ms,
                "files_inspected": sub_res.files_inspected,
                "isolated_messages": sub_res.isolated_messages,
            },
        )

    return Tool(
        name="delegate_explore",
        description=(
            "Delegate read-only codebase search and investigation to an isolated Explorer Subagent. "
            "Keeps your main context window clean by returning only a concise summary of relevant files, symbols, and clues."
        ),
        parameters={
            "type": "object",
            "properties": {
                "task": {
                    "type": "string",
                    "description": "Specific research question or files/symbols to locate.",
                },
                "focus_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of directories or file paths to prioritize.",
                },
            },
            "required": ["task"],
        },
        handler=_delegate_explore,
        read_only=True,
    )


@dataclass(slots=True)
class WorkerSubagentResult:
    subagent_id: str
    report: str
    steps: int
    total_tokens: int
    latency_ms: int
    files_modified: list[str] = field(default_factory=list)
    isolated_messages: int = 0
    worktree_path: str = ""
    worktree_branch: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    estimated_cost_usd: float = 0.0
    status: str = "reported"
    verification: list[dict[str, Any]] = field(default_factory=list)
    base_commit: str = ""
    handoff_id: str = ""


def build_worker_registry() -> ToolRegistry:
    """Create a coding-capable ToolRegistry without recursive subagent spawning."""
    from forge_agent.tools.builtin import build_default_registry

    full = build_default_registry()
    worker = ToolRegistry()
    for name in (
        "read_file",
        "write_file",
        "edit_file",
        "multi_edit",
        "apply_patch",
        "grep_search",
        "glob_files",
        "repo_map",
        "lsp_diagnostics",
        "code_symbols",
        "run_bash",
    ):
        tool = full.get(name)
        if tool is not None:
            worker.register(tool)
    return worker


class WorkerSubagent:
    """Executes an isolated coding/testing subtask, optionally inside a dedicated Git Worktree."""

    def __init__(
        self,
        llm: LLMClient,
        sandbox: SandboxBackend,
        max_steps: int = 25,
        max_token_budget: int | None = None,
        tool_output_max_chars: int = 30_000,
        doom_loop_threshold: int = 3,
        compact_threshold_tokens: int | None = None,
        compact_threshold_ratio: float = 0.60,
        store: SessionStore | None = None,
        permission_store: Any = None,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
        allow_container_secrets: bool = False,
        permission_mode: str = "auto",
        lsp_manager: Any = None,
    ) -> None:
        self.llm = llm
        self.sandbox = sandbox
        self.max_steps = max_steps
        self.max_token_budget = max_token_budget
        self.doom_loop_threshold = max(2, int(doom_loop_threshold))
        self.compact_threshold_ratio = float(compact_threshold_ratio or 0.60)
        self.store = store
        self.permission_store = permission_store
        self.extra_deny_data_dirs = tuple(Path(p) for p in (deny_data_dirs or ()))
        self.allow_container_secrets = bool(allow_container_secrets)
        self.lsp_manager = lsp_manager
        self.permission_mode = (
            permission_mode
            if permission_mode in {"strict", "default", "auto", "turbo"}
            else "auto"
        )
        self.tools = build_worker_registry()
        self._compact_threshold_pinned = (
            compact_threshold_tokens is not None and compact_threshold_tokens > 0
        )
        init_model = _opt_str(llm, "model")
        init_base_url = _opt_str(llm, "raw_base_url") or _opt_str(llm, "base_url")
        resolved_compact = (
            int(compact_threshold_tokens)
            if self._compact_threshold_pinned
            else (
                resolve_compact_threshold(
                    init_model, ratio=self.compact_threshold_ratio, base_url=init_base_url
                )
                if init_model
                else 64_000
            )
        )
        self.context = ContextManager(
            tool_output_max_chars=tool_output_max_chars,
            compact_threshold_tokens=resolved_compact,
            auto_compact_threshold=not self._compact_threshold_pinned,
            compact_threshold_ratio=self.compact_threshold_ratio,
        )

    async def execute_task(
        self,
        task: str,
        focus_paths: list[str] | None = None,
        use_worktree: bool = False,
        branch_name: str = "",
        parent_ctx: ToolContext | None = None,
        verifier: PostToolHookRunner | None = None,
        task_id: str = "",
        retry_of: str = "",
    ) -> WorkerSubagentResult:
        sub_id = f"wrk_{uuid.uuid4().hex[:8]}"
        start = time.perf_counter()
        active_sandbox = self.sandbox
        worktree_path = ""
        worktree_branch = ""
        base_commit = ""

        if use_worktree:
            wt_name = branch_name.strip() or f"worker-{sub_id}"
            wt_info = await create_worktree(self.sandbox.workspace_root, wt_name)
            worktree_path = wt_info.path
            worktree_branch = wt_info.branch
            base_commit = wt_info.base_commit

        async def _emit_parent(ev_type: EventType, payload: dict[str, Any]) -> None:
            if parent_ctx is not None and parent_ctx.emit_event is not None:
                await parent_ctx.emit_event(
                    AgentEvent(
                        type=ev_type,
                        session_id=parent_ctx.session_id,
                        run_id=parent_ctx.run_id,
                        step=parent_ctx.step,
                        payload=payload,
                    )
                )

        messages: list[dict[str, Any]] = []
        total_tokens = 0
        prompt_tokens = 0
        completion_tokens = 0
        cached_tokens = 0
        cost_usd = 0.0
        steps_taken = 0
        files_modified: list[str] = []
        final_report = ""
        status = "reported"
        verification: list[dict[str, Any]] = []
        handoff_id = ""
        handoff_captured = False
        started_emitted = False
        error_text = ""
        latency_ms: int | None = None

        async def _capture_handoff_once() -> None:
            nonlocal handoff_id, base_commit, handoff_captured
            if handoff_captured:
                return
            handoff_captured = True
            if use_worktree and worktree_path and self.store is not None and parent_ctx is not None:
                try:
                    handoff = await capture_worker_handoff(
                        store=self.store,
                        session_id=parent_ctx.session_id,
                        run_id=parent_ctx.run_id,
                        subagent_id=sub_id,
                        main_workspace=self.sandbox.workspace_root,
                        worktree_path=Path(worktree_path),
                        worktree_branch=worktree_branch,
                        base_commit=base_commit,
                        worker_status=status,
                        worker_verification=verification,
                        task_id=task_id,
                        task_prompt=task,
                        retry_of=retry_of,
                    )
                    handoff_id = handoff["id"]
                    if not base_commit:
                        base_commit = handoff.get("base_commit", "")
                except Exception:
                    handoff_id = ""

        try:
            if use_worktree and worktree_path:
                active_sandbox = create_sandbox(
                    mode=self.sandbox.mode,
                    workspace_root=worktree_path,
                    docker_image=getattr(self.sandbox, "image", "python:3.12-slim"),
                )

            workspace_root: Path = active_sandbox.workspace_root
            worker_deny_dirs: list[Path] = list(self.extra_deny_data_dirs)
            if self.store is not None and getattr(self.store, "db_path", None) is not None:
                db_parent = Path(self.store.db_path).parent
                if db_parent not in worker_deny_dirs:
                    worker_deny_dirs.append(db_parent)
            effective_worker_deny_dirs = tuple(worker_deny_dirs)
            hooks = HookEngine(
                [
                    SecurityPolicyHook(
                        require_approval_for_edits=self.permission_mode in {"strict", "default"},
                        read_only_tools=self.tools.read_only_names(),
                        plan_only=False,
                        permission_mode=self.permission_mode,
                        permission_store=self.permission_store,
                        is_windows=bool(active_sandbox.mode == "local" and sys.platform == "win32"),
                        deny_data_dirs=effective_worker_deny_dirs or None,
                        allow_container_secrets=self.allow_container_secrets,
                        workspace_root=workspace_root,
                    )
                ]
            )

            await _emit_parent(
                EventType.SUBAGENT_STARTED,
                {
                    "subagent_id": sub_id,
                    "role": "worker",
                    "task_id": task_id,
                    "task": task,
                    "focus_paths": focus_paths or [],
                    "use_worktree": use_worktree,
                    "worktree_branch": worktree_branch,
                    "allowed_tools": self.tools.list_names(),
                },
            )
            started_emitted = True

            focus_note = f"\nFocus paths: {', '.join(focus_paths)}" if focus_paths else ""
            wt_note = f" worktree_branch={worktree_branch}" if worktree_branch else ""
            messages = [
                {"role": "system", "content": WORKER_SYSTEM_PROMPT},
                {
                    "role": "system",
                    "content": f"[Worker Workspace] root={workspace_root.name} mode=read_write{wt_note}",
                },
                {"role": "user", "content": f"Delegated subtask: {task}{focus_note}"},
            ]

            tool_schemas = self.tools.to_openai_schemas()
            active_ctx = ContextManager(
                tool_output_max_chars=self.context.tool_output_max_chars,
                compact_threshold_tokens=self.context.compact_threshold_tokens,
                auto_compact_threshold=not self._compact_threshold_pinned,
                compact_threshold_ratio=self.compact_threshold_ratio,
            )
            current_model, init_url, init_key = _resolve_subagent_probe_info(self.llm)
            current_endpoint_key = normalize_base_url_key(init_url)

            if (
                not self._compact_threshold_pinned
                and current_model
                and init_url.lower().startswith(("http://", "https://"))
            ):
                try:
                    await asyncio.wait_for(
                        ensure_model_limits(
                            current_model, base_url=init_url, api_key=init_key, timeout=2.0
                        ),
                        timeout=2.3,
                    )
                except (asyncio.TimeoutError, Exception):
                    pass
                active_ctx.compact_threshold_tokens = resolve_compact_threshold(
                    current_model, ratio=self.compact_threshold_ratio, base_url=init_url
                )

            async def _sync_failover_window(resp: LLMResponse) -> None:
                nonlocal current_model, current_endpoint_key
                if self._compact_threshold_pinned:
                    return
                served_model = _opt_str(resp, "model")
                served_url = (
                    _opt_str(resp, "endpoint")
                    or _opt_str(self.llm, "last_base_url")
                    or _opt_str(self.llm, "raw_base_url")
                    or _opt_str(self.llm, "base_url")
                )
                if not served_model:
                    return
                served_ep_key = normalize_base_url_key(served_url)
                if served_model != current_model or (
                    served_ep_key and served_ep_key != current_endpoint_key
                ):
                    if served_url.lower().startswith(("http://", "https://")):
                        _, probe_url, probe_key = _resolve_subagent_probe_info(
                            self.llm,
                            target_model=served_model,
                            target_endpoint=served_url,
                        )
                        target_url = probe_url or served_url
                        if target_url.lower().startswith(("http://", "https://")):
                            try:
                                await asyncio.wait_for(
                                    ensure_model_limits(
                                        served_model,
                                        base_url=target_url,
                                        api_key=probe_key,
                                        timeout=2.0,
                                    ),
                                    timeout=2.3,
                                )
                            except (asyncio.TimeoutError, Exception):
                                pass
                    current_model = served_model
                    if served_ep_key:
                        current_endpoint_key = served_ep_key
                new_thresh = resolve_compact_threshold(
                    served_model, ratio=self.compact_threshold_ratio, base_url=served_url
                )
                if new_thresh != active_ctx.compact_threshold_tokens:
                    active_ctx.compact_threshold_tokens = new_thresh

            worker_fingerprints: dict[str, tuple[int, str]] = {}
            stuck_detector = StuckDetector(threshold=self.doom_loop_threshold, max_nudges=2)
            stuck_halted = False
            truncated_tool_retries = 0
            max_truncated_tool_retries = 1
            prune_state: dict[str, Any] = {"pruned_until": 3, "pruned_delta": 0}
            last_prompt_tokens: int | None = None

            complete_sig = inspect.signature(self.llm.complete)

            async def _complete_with_overflow_recovery(
                msgs: list[dict[str, Any]],
                tools: list[dict[str, Any]],
            ) -> LLMResponse:
                call_kwargs: dict[str, Any] = {"messages": msgs, "tools": tools}
                if "prompt_cache_key" in complete_sig.parameters:
                    call_kwargs["prompt_cache_key"] = f"forge:wrk:{sub_id}"
                try:
                    return await self.llm.complete(**call_kwargs)
                except Exception as exc:
                    err_ep = (
                        _opt_str(self.llm, "last_error_base_url")
                        or _opt_str(self.llm, "last_base_url")
                        or _opt_str(self.llm, "raw_base_url")
                        or _opt_str(self.llm, "base_url")
                    )
                    err_model = _opt_str(self.llm, "last_error_model") or current_model
                    already_cal = bool(
                        getattr(exc, "_forge_calibrated", False)
                        or getattr(exc.__cause__, "_forge_calibrated", False)
                    )
                    calibrated = (
                        None
                        if already_cal
                        else calibrate_limits_from_error(
                            exc, model=err_model, base_url=err_ep
                        )
                    )
                    if (
                        (calibrated is not None or already_cal)
                        and not self._compact_threshold_pinned
                        and err_model
                        and (not current_model or err_model == current_model)
                    ):
                        active_ctx.compact_threshold_tokens = resolve_compact_threshold(
                            err_model, ratio=self.compact_threshold_ratio, base_url=err_ep
                        )
                    if not is_context_overflow_error(exc):
                        raise
                    reduced = _prune_ephemeral_messages(
                        msgs,
                        active_ctx,
                        keep_recent=2,
                        state=prune_state,
                        observed_prompt_tokens=last_prompt_tokens,
                        force=True,
                    )
                    if not reduced:
                        raise
                    return await self.llm.complete(**call_kwargs)

            child_ctx = ToolContext(
                workspace_root=workspace_root,
                sandbox=active_sandbox,
                session_id=parent_ctx.session_id if parent_ctx else sub_id,
                run_id=parent_ctx.run_id if parent_ctx else sub_id,
                file_fingerprints=worker_fingerprints,
                deny_data_dirs=effective_worker_deny_dirs,
                allow_container_secrets=self.allow_container_secrets,
                lsp_manager=(
                    self.lsp_manager
                    if self.lsp_manager is not None
                    else getattr(parent_ctx, "lsp_manager", None)
                ),
            )

            for step in range(1, self.max_steps + 1):
                if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                    status = "budget_exceeded"
                    final_report = "Worker budget reached."
                    break
                _prune_ephemeral_messages(
                    messages,
                    active_ctx,
                    state=prune_state,
                    observed_prompt_tokens=last_prompt_tokens,
                )
                steps_taken = step
                child_ctx.step = step
                resp = await _complete_with_overflow_recovery(messages, tool_schemas)
                total_tokens += resp.prompt_tokens + resp.completion_tokens
                prompt_tokens += resp.prompt_tokens
                completion_tokens += resp.completion_tokens
                cached_tokens += resp.cached_tokens
                if resp.prompt_tokens > 0:
                    last_prompt_tokens = resp.prompt_tokens
                    prune_state["pruned_delta"] = 0
                    prune_state["_last_observed_tokens"] = resp.prompt_tokens
                await _sync_failover_window(resp)
                cost_usd = round(
                    cost_usd + _record_call(parent_ctx, sub_id, "delegate_task", self.llm, resp),
                    6,
                )

                if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                    status = "budget_exceeded"
                    final_report = "Worker token budget reached."
                    break
                if resp.finish_reason in {"length", "max_tokens", "content_filter"}:
                    if (
                        resp.finish_reason in {"length", "max_tokens"}
                        and resp.tool_calls
                        and truncated_tool_retries < max_truncated_tool_retries
                        and step < self.max_steps
                    ):
                        truncated_tool_retries += 1
                        served_ep = _resolve_served_endpoint(self.llm, resp)
                        lim = (
                            resolve_model_limits(current_model, base_url=served_ep)
                            if current_model
                            else None
                        )
                        max_out = lim.max_output_tokens if lim is not None else None
                        cap_hint = f" ({max_out} tokens)" if max_out and max_out > 0 else ""
                        if messages and messages[-1].get("role") == "user":
                            messages.append(
                                {
                                    "role": "assistant",
                                    "content": (resp.content or "").strip()
                                    or "[Previous tool call truncated at output limit.]",
                                }
                            )
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"[Output Limit Reached] Your previous tool call was truncated by the model's "
                                    f"output token limit{cap_hint} and was NOT executed. Split large file "
                                    f"writes/edits into smaller incremental `write_file` / `edit_file` calls and "
                                    f"keep reasoning concise, then retry."
                                ),
                            }
                        )
                        continue
                    status = "incomplete"
                    final_report = "Worker response was incomplete."
                    break
                if not resp.tool_calls:
                    final_report = resp.content or "Worker subagent completed without text summary."
                    break

                worker_asst: dict[str, Any] = {
                    "role": "assistant",
                    "content": resp.content or "",
                    "tool_calls": [tc.to_openai_dict() for tc in resp.tool_calls],
                }
                if getattr(resp, "reasoning_content", ""):
                    worker_asst["reasoning_content"] = resp.reasoning_content
                messages.append(worker_asst)

                for tc in resp.tool_calls:
                    if isinstance(tc.arguments, dict) and "_parse_error" in tc.arguments:
                        raw_snip = str(tc.arguments.get("_parse_error", ""))[:200]
                        out_text = (
                            f"Error: Malformed JSON arguments for tool '{tc.name}' ({raw_snip!r}). "
                            "Please emit strictly valid JSON matching its schema."
                        )
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": tc.id,
                                "name": tc.name,
                                "content": out_text,
                            }
                        )
                        continue
                    decision = hooks.evaluate_pre_tool(tc.name, tc.arguments)
                    if decision.action != HookAction.ALLOW:
                        out_text = f"Blocked by worker safety policy ({decision.action.value}): {decision.reason}"
                    else:
                        pre_sig = stuck_detector.check_pre_call(tc.name, tc.arguments)
                        if pre_sig is not None and pre_sig.recovery_stage == "halt":
                            status = "stuck_halted"
                            final_report = f"Worker halted due to stuck loop ({pre_sig.pattern}): {pre_sig.message}"
                            stuck_halted = True
                            break
                        if pre_sig is not None and pre_sig.recovery_stage == "nudge":
                            out_text = f"[Stuck Guard] {pre_sig.message}"
                        else:
                            child_ctx.tool_call_id = tc.id
                            res = await self.tools.execute(tc.name, tc.arguments, child_ctx)
                            safe_wrk_out, wrk_redacted = redact_secrets(res.output)
                            out_text, _ = active_ctx.truncate_or_spill(
                                safe_wrk_out, workspace_root=workspace_root, tool_call_id=tc.id
                            )
                            if wrk_redacted > 0:
                                out_text = out_text + format_redaction_notice(wrk_redacted)
                            if not res.is_error:
                                if tc.name in {"write_file", "edit_file", "multi_edit"}:
                                    p = str(tc.arguments.get("path") or "").strip()
                                    if p and p not in files_modified:
                                        files_modified.append(p)
                                elif tc.name == "apply_patch":
                                    for p in res.metadata.get("paths") or []:
                                        if p and p not in files_modified:
                                            files_modified.append(str(p))
                            post_sig = stuck_detector.record_observation(
                                tc.name, tc.arguments, is_error=res.is_error, output=out_text
                            )
                            if post_sig is not None and post_sig.recovery_stage == "halt":
                                status = "stuck_halted"
                                final_report = f"Worker halted due to repeated errors ({post_sig.pattern}): {post_sig.message}"
                                stuck_halted = True
                                break
                            if post_sig is not None and post_sig.recovery_stage == "nudge":
                                out_text = f"{out_text}\n\n[Stuck Guard] {post_sig.message}"

                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "content": out_text,
                        }
                    )
                if stuck_halted:
                    break

            if not final_report:
                status = "max_steps_exceeded"
                final_report = "Worker step limit reached before the task was finished."

            if verifier is not None and status == "reported":
                # The parent supplies the verifier. Run it on the actual worker tree,
                # not the main checkout, and never accept a model's assertion as proof.
                checks = await verifier.run_stop_hooks(workspace_root=workspace_root, sandbox=active_sandbox)
                verification = [check.to_dict() for check in checks]
                status = "verified" if checks and all(check.passed for check in checks) else "verification_failed"
                details = "\n".join(check.message for check in checks) or "No active Stop checks."
                final_report += "\nParent verification:\n" + details

            await _capture_handoff_once()

            latency_ms = int((time.perf_counter() - start) * 1000)
            return WorkerSubagentResult(
                subagent_id=sub_id,
                status=status,
                verification=verification,
                report=final_report,
                steps=steps_taken,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
                files_modified=files_modified,
                isolated_messages=len(messages),
                worktree_path=worktree_path,
                worktree_branch=worktree_branch,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cached_tokens=cached_tokens,
                estimated_cost_usd=cost_usd,
                base_commit=base_commit,
                handoff_id=handoff_id,
            )
        except asyncio.CancelledError:
            status = "cancelled"
            error_text = "cancelled"
            raise
        except Exception as exc:
            status = "error"
            error_text = redact_text(str(exc))[:500]
            raise
        finally:
            await _capture_handoff_once()
            if started_emitted:
                if latency_ms is None:
                    latency_ms = int((time.perf_counter() - start) * 1000)
                completed_payload: dict[str, Any] = {
                    "subagent_id": sub_id,
                    "role": "worker",
                    "task_id": task_id,
                    "status": status,
                    "verification": verification,
                    "steps": steps_taken,
                    "total_tokens": total_tokens,
                    "estimated_cost_usd": cost_usd,
                    "latency_ms": latency_ms,
                    "files_modified": files_modified,
                    "worktree_path": worktree_path,
                    "worktree_branch": worktree_branch,
                    "base_commit": base_commit,
                    "handoff_id": handoff_id,
                    "isolated_messages": len(messages),
                }
                if error_text:
                    completed_payload["error"] = error_text
                try:
                    await _emit_parent(EventType.SUBAGENT_COMPLETED, completed_payload)
                except Exception:
                    pass


def build_worker_subagent_tool(
    llm: LLMClient,
    sandbox: SandboxBackend,
    max_steps: int = 25,
    max_token_budget: int | None = None,
    tool_output_max_chars: int = 30_000,
    doom_loop_threshold: int = 3,
    compact_threshold_tokens: int | None = None,
    compact_threshold_ratio: float = 0.60,
    store: SessionStore | None = None,
    post_hooks: PostToolHookRunner | None = None,
    permission_store: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    allow_container_secrets: bool = False,
    permission_mode: str = "auto",
    lsp_manager: Any = None,
) -> Tool:
    """Expose `delegate_task` as a writable worker subagent tool (supports optional isolated Git Worktree)."""

    worker = WorkerSubagent(
        llm=llm,
        sandbox=sandbox,
        max_steps=max_steps,
        max_token_budget=max_token_budget,
        tool_output_max_chars=tool_output_max_chars,
        doom_loop_threshold=doom_loop_threshold,
        compact_threshold_tokens=compact_threshold_tokens,
        compact_threshold_ratio=compact_threshold_ratio,
        store=store,
        permission_store=permission_store,
        deny_data_dirs=deny_data_dirs,
        allow_container_secrets=allow_container_secrets,
        permission_mode=permission_mode,
        lsp_manager=lsp_manager,
    )

    async def _delegate_task(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        task = str(args.get("task", "")).strip()
        if not task:
            return ToolExecutionResult(output="Error: 'task' is required.", is_error=True)
        raw_focus = args.get("focus_paths") or []
        focus_paths = [str(p) for p in raw_focus] if isinstance(raw_focus, list) else []
        task_id = str(args.get("task_id") or "").strip()
        if task_id:
            if store is None:
                return ToolExecutionResult("Task linkage unavailable in this session.", is_error=True)
            if error := check_delegation(store.get_todos(ctx.session_id), task_id):
                return ToolExecutionResult(error, is_error=True, metadata={"task_id": task_id, "status": "blocked"})
        verify = args.get("require_verification") is True
        if verify and (not post_hooks or not post_hooks.hook_store or
                       not any(h.matches_stop() for h in post_hooks.hook_store.load())):
            return ToolExecutionResult("Verification requires a configured Stop hook.", is_error=True)
        use_worktree = bool(args.get("use_worktree", False))
        branch_name = str(args.get("branch_name") or "").strip()
        retry_of = str(args.get("retry_of") or "").strip()
        if getattr(ctx, "lsp_manager", None) is not None:
            worker.lsp_manager = ctx.lsp_manager

        res = await worker.execute_task(
            task=task,
            focus_paths=focus_paths,
            use_worktree=use_worktree,
            branch_name=branch_name,
            parent_ctx=ctx,
            task_id=task_id,
            verifier=post_hooks if verify else None,
            retry_of=retry_of,
        )
        wt_str = f" | worktree={res.worktree_branch} ({res.worktree_path})" if res.worktree_branch else ""
        hoff_str = f" | handoff={res.handoff_id}" if res.handoff_id else ""
        header = (
            f"[Worker Subagent {res.subagent_id} | status={res.status} | steps={res.steps} | tokens={res.total_tokens} | "
            f"modified={', '.join(res.files_modified) or 'none'}{wt_str}{hoff_str}]\n\n"
        )
        return ToolExecutionResult(
            output=header + res.report,
            is_error=res.status not in {"reported", "verified"},
            metadata={
                "task_id": task_id,
                "status": res.status,
                "verification": res.verification,
                "subagent_id": res.subagent_id,
                "role": "worker",
                "subagent_steps": res.steps,
                "subagent_tokens": res.total_tokens,
                "subagent_prompt_tokens": res.prompt_tokens,
                "subagent_completion_tokens": res.completion_tokens,
                "subagent_cached_tokens": res.cached_tokens,
                "subagent_cost_usd": res.estimated_cost_usd,
                "subagent_latency_ms": res.latency_ms,
                "files_modified": res.files_modified,
                "worktree_path": res.worktree_path,
                "worktree_branch": res.worktree_branch,
                "base_commit": res.base_commit,
                "handoff_id": res.handoff_id,
                "isolated_messages": res.isolated_messages,
            },
        )

    return Tool(
        name="delegate_task",
        description=(
            "Delegate an independent coding, test-writing, or refactoring subtask to a General-Purpose Worker Subagent "
            "with its own isolated context window. Set use_worktree=true to run it on an isolated Git Worktree branch."
        ),
        parameters={
            "type": "object",
            "properties": {
                "task": {
                    "type": "string",
                    "description": "Clear, self-contained engineering subtask specification.",
                },
                "focus_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of target files or directories.",
                },
                "task_id": {
                    "type": "string",
                    "description": "Optional existing checklist ID. Only unblocked tasks can be delegated.",
                },
                "require_verification": {
                    "type": "boolean",
                    "description": "Require configured Stop checks on the worker tree. Review before marking the task complete.",
                },
                "use_worktree": {
                    "type": "boolean",
                    "description": "Create and work inside an isolated Git Worktree branch (default false).",
                },
                "branch_name": {
                    "type": "string",
                    "description": "Optional Git branch suffix when use_worktree=true.",
                },
                "retry_of": {
                    "type": "string",
                    "description": "Optional previous worker handoff ID being retried.",
                },
            },
            "required": ["task"],
        },
        handler=_delegate_task,
        read_only=False,
    )
