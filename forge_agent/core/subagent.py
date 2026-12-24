"""Read-Only Explorer Subagent for context-isolated codebase search and summarization."""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.cache_metrics import rate
from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMClient, LLMResponse, estimate_llm_cost_usd, resolve_compact_threshold
from forge_agent.core.post_hooks import PostToolHookRunner
from forge_agent.core.redaction import redact_text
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
2. You ONLY have read-only tools (`read_file`, `grep_search`, `glob_files`, `repo_map`). Never claim to edit files or run tests.
3. Call multiple read-only tools in parallel when inspecting several files—they execute concurrently.
4. Locate relevant files, symbols, call paths, and root-cause clues quickly in as few steps as possible.
5. Return a concise, high-signal report with exact file paths, line numbers, and key code observations."""


def _record_call(parent: ToolContext | None, sub_id: str, purpose: str,
                 client: LLMClient, response: LLMResponse) -> float:
    """Charge the caller immediately, even if a later request fails or is cancelled."""
    model = response.model or client.model
    cost = estimate_llm_cost_usd(
        model, response.prompt_tokens, response.completion_tokens,
        response.cached_tokens, base_url=str(getattr(client, "base_url", "") or ""),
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


def _prune_ephemeral_messages(
    messages: list[dict[str, Any]],
    context: ContextManager,
    keep_recent: int = 6,
    *,
    state: dict[str, Any] | None = None,
    observed_prompt_tokens: int | None = None,
) -> bool:
    """Keep long-running subagent contexts inside the model's dynamic threshold.

    - Tier 1 (>=75% of threshold): watermark-pinned batch condensation of stale tool outputs
      older than `keep_recent` messages, avoiding per-step KV-cache prefix invalidation.
    - Tier 2 (>=95% of threshold): adaptive anti-thrashing collapse of older middle turns into
      a strict-alternation assistant digest + user continuation pair, carrying forward prior
      digests while preserving system prompts, the initial delegated task, and recent turns.
    """
    threshold = max(4_000, int(context.compact_threshold_tokens))
    min_keep = min(max(1, keep_recent), 2)
    if len(messages) <= 3 + min_keep:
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

    def _effective_tokens(current_est: int) -> int:
        if obs_raw <= 0:
            return current_est
        return max(current_est, max(0, obs_raw - pruned_delta))

    est = context.estimate_tokens(messages)
    effective = _effective_tokens(est)
    if effective < int(threshold * 0.75):
        return False

    mutated = False
    prune_end = len(messages) - keep_recent
    watermark = max(3, min(int(state["pruned_until"]), len(messages))) if state is not None else 3

    if prune_end > watermark:
        eligible_indices: list[int] = []
        for idx in range(watermark, prune_end):
            m = messages[idx]
            if m.get("role") != "tool":
                continue
            raw = str(m.get("content") or "")
            if len(raw) >= 1200 and not raw.startswith("[Pruned stale "):
                eligible_indices.append(idx)

        should_tier1 = (
            bool(eligible_indices)
            if state is None
            else (
                bool(eligible_indices)
                and (len(eligible_indices) >= 2 or effective >= int(threshold * 0.90))
            )
        )
        if should_tier1:
            for idx in eligible_indices:
                m = messages[idx]
                raw = str(m.get("content") or "")
                messages[idx] = {
                    **m,
                    "content": context._condense_stale_tool_output(m.get("name") or "tool", raw),
                }
            mutated = True
            est_after_t1 = context.estimate_tokens(messages)
            pruned_delta += max(0, est - est_after_t1)
            est = est_after_t1
            if state is not None:
                state["pruned_until"] = prune_end
                state["pruned_delta"] = pruned_delta

    effective = _effective_tokens(est)
    if effective < int(threshold * 0.95):
        return mutated

    # Tier 2: adaptive anti-thrashing collapse aligned so we never orphan a tool response.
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

    if split_idx < min_split or split_idx >= len(messages):
        return mutated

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

    if not fresh_older:
        return mutated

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
    if reclaimed_t2 <= 0:
        return mutated

    min_reclaim = max(350, int(threshold * 0.10))
    if reclaimed_t2 < min_reclaim and effective < int(threshold * 1.15):
        return mutated

    messages[3:split_idx] = replacement
    pruned_delta += reclaimed_t2
    if state is not None:
        state["pruned_until"] = 3 + len(replacement)
        state["pruned_delta"] = pruned_delta
    return True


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
    for allowed_name in ("read_file", "grep_search", "glob_files", "repo_map", "code_symbols"):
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
    ) -> None:
        self.llm = llm
        self.sandbox = sandbox
        self.max_steps = max_steps
        self.max_token_budget = max_token_budget
        self.doom_loop_threshold = max(2, int(doom_loop_threshold))
        self.tools = build_readonly_explorer_registry()
        self.hooks = HookEngine(
            [
                SecurityPolicyHook(
                    require_approval_for_edits=True,
                    read_only_tools=self.tools.read_only_names(),
                    plan_only=True,
                )
            ]
        )
        resolved_compact = (
            int(compact_threshold_tokens)
            if compact_threshold_tokens is not None and compact_threshold_tokens > 0
            else (
                resolve_compact_threshold(str(getattr(llm, "model", "") or ""))
                if getattr(llm, "model", "")
                else 64_000
            )
        )
        self.context = ContextManager(
            tool_output_max_chars=tool_output_max_chars,
            compact_threshold_tokens=resolved_compact,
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
        total_tokens = 0
        prompt_tokens = 0
        completion_tokens = 0
        cached_tokens = 0
        cost_usd = 0.0
        steps_taken = 0
        files_inspected: list[str] = []
        final_report = ""
        stuck_detector = StuckDetector(threshold=self.doom_loop_threshold, max_nudges=2)
        stuck_halted = False
        prune_state: dict[str, Any] = {"pruned_until": 3, "pruned_delta": 0}
        last_prompt_tokens: int | None = None

        child_tool_ctx = ToolContext(
            workspace_root=workspace_root,
            sandbox=self.sandbox,
            session_id=parent_ctx.session_id if parent_ctx else sub_id,
            run_id=parent_ctx.run_id if parent_ctx else sub_id,
        )

        for step in range(1, self.max_steps + 1):
            if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                break
            _prune_ephemeral_messages(
                messages,
                self.context,
                state=prune_state,
                observed_prompt_tokens=last_prompt_tokens,
            )
            steps_taken = step
            resp = await self.llm.complete(messages=messages, tools=tool_schemas)
            total_tokens += resp.prompt_tokens + resp.completion_tokens
            prompt_tokens += resp.prompt_tokens
            completion_tokens += resp.completion_tokens
            cached_tokens += resp.cached_tokens
            if resp.prompt_tokens > 0:
                last_prompt_tokens = resp.prompt_tokens
                prune_state["pruned_delta"] = 0
                prune_state["_last_observed_tokens"] = resp.prompt_tokens
            cost_usd = round(cost_usd + _record_call(parent_ctx, sub_id, "delegate_explore", self.llm, resp), 6)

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
                out_str, _ = self.context.truncate_or_spill(
                    redact_text(exec_res.output), workspace_root=workspace_root, tool_call_id=tc_item.id
                )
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
                break

        # Never issue an extra synthesis call after the token ceiling.
        if not final_report and _exhausted(parent_ctx, total_tokens, self.max_token_budget):
            final_report = "Explorer token budget reached. Inspected: " + (", ".join(files_inspected) or "none")
        if not final_report:
            _prune_ephemeral_messages(
                messages,
                self.context,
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
            synth = await self.llm.complete(messages=messages, tools=tool_schemas)
            total_tokens += synth.prompt_tokens + synth.completion_tokens
            prompt_tokens += synth.prompt_tokens
            completion_tokens += synth.completion_tokens
            cached_tokens += synth.cached_tokens
            if synth.prompt_tokens > 0:
                last_prompt_tokens = synth.prompt_tokens
                prune_state["pruned_delta"] = 0
                prune_state["_last_observed_tokens"] = synth.prompt_tokens
            cost_usd = round(cost_usd + _record_call(parent_ctx, sub_id, "delegate_explore", self.llm, synth), 6)
            synth_text = (synth.content or "").strip()
            if synth_text:
                final_report = synth.content
            else:
                final_report = (
                    "Explorer subagent reached step budget. Inspected: "
                    + (", ".join(files_inspected) or "none")
                )

        latency_ms = int((time.perf_counter() - start) * 1000)
        result = SubagentResult(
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

        await _emit_parent(
            EventType.SUBAGENT_COMPLETED,
            {
                "subagent_id": sub_id,
                "role": "explorer",
                "steps": result.steps,
                "total_tokens": result.total_tokens,
                "estimated_cost_usd": result.estimated_cost_usd,
                "latency_ms": result.latency_ms,
                "files_inspected": result.files_inspected,
                "isolated_messages": result.isolated_messages,
            },
        )
        return result


def build_explorer_subagent_tool(
    llm: LLMClient,
    sandbox: SandboxBackend,
    max_steps: int = 15,
    max_token_budget: int | None = None,
    tool_output_max_chars: int = 30_000,
    doom_loop_threshold: int = 3,
    compact_threshold_tokens: int | None = None,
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
    )

    async def _delegate_explore(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        task = str(args.get("task", "")).strip()
        if not task:
            return ToolExecutionResult(output="Error: 'task' is required.", is_error=True)
        raw_focus = args.get("focus_paths") or []
        focus_paths = [str(p) for p in raw_focus] if isinstance(raw_focus, list) else []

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
        store: SessionStore | None = None,
    ) -> None:
        self.llm = llm
        self.sandbox = sandbox
        self.max_steps = max_steps
        self.max_token_budget = max_token_budget
        self.doom_loop_threshold = max(2, int(doom_loop_threshold))
        self.store = store
        self.tools = build_worker_registry()
        resolved_compact = (
            int(compact_threshold_tokens)
            if compact_threshold_tokens is not None and compact_threshold_tokens > 0
            else (
                resolve_compact_threshold(str(getattr(llm, "model", "") or ""))
                if getattr(llm, "model", "")
                else 64_000
            )
        )
        self.context = ContextManager(
            tool_output_max_chars=tool_output_max_chars,
            compact_threshold_tokens=resolved_compact,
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
            active_sandbox = create_sandbox(
                mode=self.sandbox.mode,
                workspace_root=worktree_path,
                docker_image=getattr(self.sandbox, "image", "python:3.12-slim"),
            )

        workspace_root: Path = active_sandbox.workspace_root
        hooks = HookEngine(
            [
                SecurityPolicyHook(
                    require_approval_for_edits=False,
                    read_only_tools=self.tools.read_only_names(),
                    plan_only=False,
                    permission_mode="auto",
                )
            ]
        )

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
                "role": "worker",
                "task_id": task_id,
                "task": task,
                "focus_paths": focus_paths or [],
                "use_worktree": use_worktree,
                "worktree_branch": worktree_branch,
                "allowed_tools": self.tools.list_names(),
            },
        )

        focus_note = f"\nFocus paths: {', '.join(focus_paths)}" if focus_paths else ""
        wt_note = f" worktree_branch={worktree_branch}" if worktree_branch else ""
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": WORKER_SYSTEM_PROMPT},
            {
                "role": "system",
                "content": f"[Worker Workspace] root={workspace_root.name} mode=read_write{wt_note}",
            },
            {"role": "user", "content": f"Delegated subtask: {task}{focus_note}"},
        ]

        tool_schemas = self.tools.to_openai_schemas()
        total_tokens = 0
        prompt_tokens = 0
        completion_tokens = 0
        cached_tokens = 0
        cost_usd = 0.0
        steps_taken = 0
        files_modified: list[str] = []
        final_report = ""
        status = "reported"
        worker_fingerprints: dict[str, tuple[int, str]] = {}
        stuck_detector = StuckDetector(threshold=self.doom_loop_threshold, max_nudges=2)
        stuck_halted = False
        prune_state: dict[str, Any] = {"pruned_until": 3, "pruned_delta": 0}
        last_prompt_tokens: int | None = None

        child_ctx = ToolContext(
            workspace_root=workspace_root,
            sandbox=active_sandbox,
            session_id=parent_ctx.session_id if parent_ctx else sub_id,
            run_id=parent_ctx.run_id if parent_ctx else sub_id,
            file_fingerprints=worker_fingerprints,
        )

        for step in range(1, self.max_steps + 1):
            if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                status = "budget_exceeded"
                final_report = "Worker budget reached."
                break
            _prune_ephemeral_messages(
                messages,
                self.context,
                state=prune_state,
                observed_prompt_tokens=last_prompt_tokens,
            )
            steps_taken = step
            child_ctx.step = step
            resp = await self.llm.complete(messages=messages, tools=tool_schemas)
            total_tokens += resp.prompt_tokens + resp.completion_tokens
            prompt_tokens += resp.prompt_tokens
            completion_tokens += resp.completion_tokens
            cached_tokens += resp.cached_tokens
            if resp.prompt_tokens > 0:
                last_prompt_tokens = resp.prompt_tokens
                prune_state["pruned_delta"] = 0
                prune_state["_last_observed_tokens"] = resp.prompt_tokens
            cost_usd = round(cost_usd + _record_call(parent_ctx, sub_id, "delegate_task", self.llm, resp), 6)

            if _exhausted(parent_ctx, total_tokens, self.max_token_budget):
                status = "budget_exceeded"
                final_report = "Worker token budget reached."
                break
            if resp.finish_reason in {"length", "max_tokens", "content_filter"}:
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
                        out_text, _ = self.context.truncate_or_spill(
                            redact_text(res.output), workspace_root=workspace_root, tool_call_id=tc.id
                        )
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

        verification = []
        if verifier is not None and status == "reported":
            # The parent supplies the verifier. Run it on the actual worker tree,
            # not the main checkout, and never accept a model's assertion as proof.
            checks = await verifier.run_stop_hooks(workspace_root=workspace_root, sandbox=active_sandbox)
            verification = [check.to_dict() for check in checks]
            status = "verified" if checks and all(check.passed for check in checks) else "verification_failed"
            details = "\n".join(check.message for check in checks) or "No active Stop checks."
            final_report += "\nParent verification:\n" + details

        handoff_id = ""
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

        latency_ms = int((time.perf_counter() - start) * 1000)
        result = WorkerSubagentResult(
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

        await _emit_parent(
            EventType.SUBAGENT_COMPLETED,
            {
                "subagent_id": sub_id,
                "role": "worker",
                "task_id": task_id,
                "status": result.status,
                "verification": result.verification,
                "steps": result.steps,
                "total_tokens": result.total_tokens,
                "estimated_cost_usd": result.estimated_cost_usd,
                "latency_ms": result.latency_ms,
                "files_modified": result.files_modified,
                "worktree_path": result.worktree_path,
                "worktree_branch": result.worktree_branch,
                "base_commit": result.base_commit,
                "handoff_id": result.handoff_id,
                "isolated_messages": result.isolated_messages,
            },
        )
        return result


def build_worker_subagent_tool(
    llm: LLMClient,
    sandbox: SandboxBackend,
    max_steps: int = 25,
    max_token_budget: int | None = None,
    tool_output_max_chars: int = 30_000,
    doom_loop_threshold: int = 3,
    compact_threshold_tokens: int | None = None,
    store: SessionStore | None = None,
    post_hooks: PostToolHookRunner | None = None,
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
        store=store,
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
