"""Transparent, event-driven Agent Harness loop (no black-box framework)."""

from __future__ import annotations

import asyncio
import inspect
import json
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.cache_metrics import diagnose, rate
from forge_agent.core.checkpoints import capture_pre_edit_snapshot, file_version
from forge_agent.core.context import ContextManager
from forge_agent.core.episodic_memory import recall_relevant_memories
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMClient,
    estimate_llm_cost_usd,
    is_context_overflow_error,
    resolve_compact_threshold,
)
from forge_agent.core.model_limits import (
    calibrate_limits_from_error,
    ensure_model_limits,
    is_vision_unsupported_error,
    normalize_base_url_key,
    resolve_model_limits,
)
from forge_agent.core.mentions import MentionResolutionResult, resolve_at_mentions
from forge_agent.core.redaction import format_redaction_notice, redact_secrets, redact_text, redact_value
from forge_agent.core.post_hooks import (
    PostToolHookRunner,
    format_post_hook_feedback,
    format_stop_gate_feedback,
)
from forge_agent.core.recovery import (
    build_failure_reflexion_prompt,
    build_step_budget_guard_prompt,
    extract_failure_signature,
    extract_requested_deliverable_paths,
    inspect_session_recovery,
)
from forge_agent.core.rule_provenance import (
    RuleResolution,
    build_rule_snapshot,
    combine_frozen_prefix_with_tail,
    diff_rule_snapshots,
    discover_subdir_instruction_files,
    explain_cache_with_rules,
    resolve_effective_rules,
    verify_rules_in_messages,
)
from forge_agent.core.rules import ScopedRuleRegistry, format_rules_block
from forge_agent.core.shadow_git import capture_workspace_snapshot, capture_workspace_change
from forge_agent.core.stuck import StuckDetector
from forge_agent.core.telemetry import OTelSpanExporter
from forge_agent.sandbox.base import SandboxBackend, resolve_safe_path
from forge_agent.storage.store import SessionStore
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.registry import ToolContext, ToolExecutionResult, ToolRegistry

EventCallback = Callable[[AgentEvent], Awaitable[None]]
ApprovalResolver = Callable[[dict[str, Any]], Awaitable[ApprovalResult]]

_MAX_TRACE_DIFF_CHARS = 32_768


def _audit_event(store: Any, **kwargs: Any) -> None:
    """Best-effort hash-chain audit sink for harness lifecycle events.

    Audit failures (missing table, locked DB, import cycle during early bootstrap) must never
    change the outcome of a run, so every error is swallowed here.
    """
    if store is None:
        return
    try:
        from forge_agent.core.audit import record_audit_event

        record_audit_event(store, **kwargs)
    except Exception:
        pass


def _is_instruction_file_path(rel_path: str) -> bool:
    cleaned = str(rel_path or "").strip().replace("\\", "/")
    if not cleaned:
        return False
    return Path(cleaned).name in {"FORGE.md", "AGENTS.md"}


def _opt_str(obj: Any, attr: str) -> str:
    val = getattr(obj, attr, "")
    return val.strip() if isinstance(val, str) else ""


def _resolve_client_probe_info(
    llm: Any,
    *,
    target_model: str = "",
    target_endpoint: str = "",
) -> tuple[str, str, str]:
    """Extract `(model, probe_url, api_key)` for the primary or matching failover LLM client."""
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


@dataclass(slots=True)
class RunResult:
    run_id: str
    session_id: str
    status: str
    final_answer: str
    steps: int
    total_tokens: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    estimated_cost_usd: float = 0.0
    acceptance: str = "not_verified"
    revision: str = ""
    cache_prompt_tokens: int = 0


class AgentHarness:
    """Core observable Agent execution engine."""

    def __init__(
        self,
        llm: LLMClient,
        tools: ToolRegistry,
        sandbox: SandboxBackend,
        store: SessionStore,
        hooks: HookEngine | None = None,
        post_hooks: PostToolHookRunner | None = None,
        context_manager: ContextManager | None = None,
        approval_manager: ApprovalManager | None = None,
        telemetry_exporter: OTelSpanExporter | None = None,
        max_steps: int = 50,
        max_token_budget: int = 5_000_000,
        max_cost_usd: float = 0.0,
        doom_loop_threshold: int = 3,
        enable_episodic_memory: bool = True,
        budget_counts_cached_tokens: bool = False,
        reraise_cancelled: bool = False,
        compactor_llm: LLMClient | None = None,
        enable_failure_reflexion: bool = True,
        enable_step_budget_guard: bool = True,
        reflexion_threshold: int = 3,
        post_edit_diagnostics: bool = True,
        lsp_manager: Any = None,
        plan_only: bool = False,
    ) -> None:
        self.llm = llm
        self.compactor_llm = compactor_llm
        self.tools = tools
        self.sandbox = sandbox
        self.store = store
        self.hooks = hooks or HookEngine()
        self.post_hooks = post_hooks or PostToolHookRunner()
        self.context = context_manager or ContextManager()
        self.approvals = approval_manager or ApprovalManager()
        self.telemetry = telemetry_exporter
        self.max_steps = max_steps
        self.max_token_budget = max_token_budget
        self.max_cost_usd = max(0.0, float(max_cost_usd))
        self.doom_loop_threshold = doom_loop_threshold
        self.enable_episodic_memory = bool(enable_episodic_memory)
        self.budget_counts_cached_tokens = bool(budget_counts_cached_tokens)
        self.reraise_cancelled = bool(reraise_cancelled)
        self.enable_failure_reflexion = bool(enable_failure_reflexion)
        self.enable_step_budget_guard = bool(enable_step_budget_guard)
        self.reflexion_threshold = max(2, int(reflexion_threshold))
        self.post_edit_diagnostics = bool(post_edit_diagnostics)
        self.lsp_manager = lsp_manager
        self.plan_only = bool(plan_only)

    def _record_trace(
        self,
        *,
        session_id: str,
        run_id: str,
        step: int,
        kind: str,
        name: str,
        status: str,
        latency_ms: int = 0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.store.add_trace(
            session_id=session_id,
            run_id=run_id,
            step=step,
            kind=kind,
            name=name,
            status=status,
            latency_ms=latency_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            metadata=metadata,
        )
        if self.telemetry is not None:
            self.telemetry.export_span(
                session_id=session_id,
                run_id=run_id,
                step=step,
                kind=kind,
                name=name,
                status=status,
                latency_ms=latency_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                metadata=metadata,
            )

    async def run(
        self,
        session_id: str,
        user_input: str,
        on_event: EventCallback | None = None,
        inline_approval_resolver: ApprovalResolver | None = None,
        run_id: str | None = None,
        images: list[dict[str, str]] | None = None,
        required_task_ids: list[str] | None = None,
        require_verification: bool = False,
        recovery_context: dict[str, Any] | None = None,
        reraise_cancelled: bool | None = None,
    ) -> RunResult:
        run_id = run_id or f"run_{uuid.uuid4().hex[:10]}"
        workspace_root: Path = self.sandbox.workspace_root
        is_remote_fs = bool(getattr(self.sandbox, "remote_filesystem", False))
        effective_reraise = (
            self.reraise_cancelled if reraise_cancelled is None else bool(reraise_cancelled)
        )

        if recovery_context is None:
            recovery_context = inspect_session_recovery(
                self.store, session_id, workspace_root, active_run_id=run_id
            )
        interrupted_tool_notes: dict[str, str] = (
            dict(recovery_context.get("fact_aware_tool_notes") or {})
            if recovery_context and recovery_context.get("interrupted")
            else {}
        )
        recovery_note: str = (
            str(recovery_context.get("recovery_context_note") or "")
            if recovery_context and recovery_context.get("interrupted")
            else ""
        )
        protected_writes: dict[str, dict[str, Any]] = (
            dict(recovery_context.get("protected_writes") or {})
            if recovery_context and recovery_context.get("interrupted")
            else {}
        )

        async def emit(event_type: EventType, step: int, payload: dict[str, Any]) -> None:
            if on_event is not None:
                await on_event(
                    AgentEvent(
                        type=event_type,
                        session_id=session_id,
                        run_id=run_id,
                        step=step,
                        payload=payload,
                    )
                )

        # Resolve explicit `@file` / `@file:start-end` mentions before step 1 so the LLM skips redundant reads
        if is_remote_fs or not workspace_root.exists():
            mention_res = MentionResolutionResult()
        else:
            mention_res = resolve_at_mentions(user_input, workspace_root)
        attached_mentions_ctx = mention_res.format_context_block()
        rule_registry = ScopedRuleRegistry(workspace_root)
        touched_files: set[str] = {m.rel_path for m in mention_res.mentions}
        run_file_fingerprints: dict[str, tuple[int, str]] = {}

        initial_tasks = {t["id"]: t for t in self.store.get_todos(session_id)}
        acceptance = "not_verified"
        revision = ""
        # K10: Persist fact-aware crash-recovery `role="tool"` placeholders ONCE before the new user turn
        # so Run 2 and Run 3 share byte-identical persisted history (zero Run 3 cache bust).
        if interrupted_tool_notes:
            pre_active = self.store.get_messages(session_id, include_compacted=False)
            answered_ids = {
                str(m.get("tool_call_id") or "")
                for m in pre_active
                if m.get("role") == "tool" and m.get("tool_call_id")
            }
            for m in reversed(pre_active):
                if m.get("role") == "assistant" and m.get("tool_calls"):
                    for tc in m["tool_calls"]:
                        if not isinstance(tc, dict):
                            continue
                        tc_id = str(tc.get("id") or "")
                        if tc_id and tc_id in interrupted_tool_notes and tc_id not in answered_ids:
                            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                            self.store.append_message(
                                session_id=session_id,
                                role="tool",
                                content=interrupted_tool_notes[tc_id],
                                tool_call_id=tc_id,
                                name=str(fn.get("name") or ""),
                            )
                            answered_ids.add(tc_id)
                    break
        # Persist user message
        has_prior_user_turn = any(
            m.get("role") == "user"
            for m in self.store.get_messages(session_id, include_compacted=False)
        )
        saved_user_msg = self.store.append_message(session_id=session_id, role="user", content=user_input)
        user_msg_seq = int(saved_user_msg["seq"])
        await emit(
            EventType.RUN_STARTED,
            0,
            {
                "user_input": user_input,
                "model": self.llm.model,
                "sandbox_mode": self.sandbox.mode,
                "tools": self.tools.list_names(),
                "referenced_files": [
                    {"path": m.rel_path, "start_line": m.start_line, "end_line": m.end_line}
                    for m in mention_res.mentions
                ],
            },
        )

        ctx_deny_data_dirs: tuple[Path, ...] = ()
        ctx_allow_container_secrets = False
        for hook in getattr(self.hooks, "_hooks", ()):
            if isinstance(hook, SecurityPolicyHook):
                ctx_deny_data_dirs = tuple(getattr(hook, "deny_data_dirs", ()) or ())
                ctx_allow_container_secrets = bool(getattr(hook, "allow_container_secrets", False))
                break

        total_tokens = 0
        total_prompt_tokens = 0
        total_completion_tokens = 0
        total_cached_tokens = 0
        cache_prompt_tokens = 0
        total_cost_usd = 0.0
        last_prompt_tokens = 0
        final_answer = ""
        stop_gate_retries = 0
        max_stop_retries = 2
        stuck_detector = StuckDetector(threshold=self.doom_loop_threshold, max_nudges=2)
        tool_schemas = self.tools.to_openai_schemas()

        async def finish(status: str, answer: str) -> RunResult:
            result = RunResult(
                run_id=run_id, session_id=session_id, status=status, final_answer=answer,
                steps=current_step, total_tokens=total_tokens, prompt_tokens=total_prompt_tokens,
                completion_tokens=total_completion_tokens, cached_tokens=total_cached_tokens,
                cache_prompt_tokens=cache_prompt_tokens,
                estimated_cost_usd=total_cost_usd, acceptance=acceptance, revision=revision,
            )
            await emit(EventType.RUN_COMPLETED, current_step, {
                "acceptance": acceptance, "revision": revision, "status": status, "final_answer": answer, "steps": current_step,
                "total_tokens": total_tokens, "prompt_tokens": total_prompt_tokens,
                "completion_tokens": total_completion_tokens, "cached_tokens": total_cached_tokens,
                "cache_prompt_tokens": cache_prompt_tokens,
                "cache_hit_rate": rate(total_cached_tokens, cache_prompt_tokens),
                "estimated_cost_usd": total_cost_usd,
            })
            _audit_event(
                self.store,
                event_type="run_completed",
                actor="agent",
                session_id=session_id,
                resource=run_id,
                outcome="ok" if status == "completed" else "error",
                detail={
                    "run_id": run_id,
                    "status": status,
                    "steps": current_step,
                    "total_tokens": total_tokens,
                    "prompt_tokens": total_prompt_tokens,
                    "completion_tokens": total_completion_tokens,
                    "estimated_cost_usd": total_cost_usd,
                    "acceptance": acceptance,
                    "revision": revision,
                },
            )
            return result

        def effective_budget_tokens() -> int:
            if self.budget_counts_cached_tokens:
                return total_tokens
            return max(0, total_prompt_tokens - total_cached_tokens) + total_completion_tokens

        def budget_exhausted() -> bool:
            return (self.max_token_budget > 0 and effective_budget_tokens() >= self.max_token_budget) or (
                self.max_cost_usd > 0 and total_cost_usd >= self.max_cost_usd
            )

        def record_child_usage(call: dict[str, Any]) -> None:
            nonlocal cache_prompt_tokens
            nonlocal total_tokens, total_prompt_tokens, total_completion_tokens, total_cached_tokens, total_cost_usd
            self._record_trace(
                session_id=session_id, run_id=run_id, step=current_step, kind="llm",
                name=call["model"], status="ok", latency_ms=call["latency_ms"],
                prompt_tokens=call["prompt_tokens"], completion_tokens=call["completion_tokens"],
                metadata=call,
            )
            total_prompt_tokens += call["prompt_tokens"]
            total_completion_tokens += call["completion_tokens"]
            total_tokens += call["prompt_tokens"] + call["completion_tokens"]
            if call["cache_reported"]:
                cache_prompt_tokens += call["prompt_tokens"]
                total_cached_tokens += call["cached_tokens"]
            total_cost_usd = round(total_cost_usd + call["cost_usd"], 6)

        async def check_budget() -> RunResult | None:
            eff_tokens = effective_budget_tokens()
            if self.max_token_budget > 0 and eff_tokens >= self.max_token_budget:
                reason = (
                    f"Stopped: token budget exceeded "
                    f"(effective_tokens={eff_tokens} >= max_token_budget={self.max_token_budget}; "
                    f"total_tokens={total_tokens}, cached_tokens={total_cached_tokens})."
                )
            elif self.max_cost_usd > 0 and total_cost_usd >= self.max_cost_usd:
                reason = f"Stopped: cost budget exceeded (${total_cost_usd:.4f} >= ${self.max_cost_usd:.4f})."
            else:
                return None
            self._record_trace(
                session_id=session_id, run_id=run_id, step=current_step, kind="guard",
                name="budget_guardrail", status="halted",
                metadata={
                    "reason": reason,
                    "effective_tokens": eff_tokens,
                    "total_tokens": total_tokens,
                    "cached_tokens": total_cached_tokens,
                    "max_token_budget": self.max_token_budget,
                    "budget_counts_cached_tokens": self.budget_counts_cached_tokens,
                    "estimated_cost_usd": total_cost_usd,
                    "max_cost_usd": self.max_cost_usd,
                },
            )
            return await finish("budget_exceeded", reason)

        partial = ""
        text_continuations = 0
        max_text_continuations = 3
        truncated_tool_retries = 0
        max_truncated_tool_retries = 2
        current_step = 0
        active_images: list[dict[str, str]] | None = list(images) if images else None
        vision_fallback_used = False
        try:
            await asyncio.to_thread(self.context.bind_session, self.store, session_id, workspace_root, self.sandbox.mode)
            init_model, init_url, init_key = _resolve_client_probe_info(self.llm)
            active_model = init_model
            active_endpoint_key = normalize_base_url_key(init_url)
            if self.context.auto_compact_threshold:
                # Non-blocking live discovery of `(context_window, max_input, max_output)` via API
                # (0ms when already cached, user-overridden, or error-calibrated; gracefully skipped on mock LLMs).
                if init_model and init_url.lower().startswith(("http://", "https://")):
                    try:
                        await asyncio.wait_for(
                            ensure_model_limits(
                                init_model, base_url=init_url, api_key=init_key, timeout=2.5
                            ),
                            timeout=2.8,
                        )
                    except (asyncio.TimeoutError, Exception):
                        pass
                    self.context.compact_threshold_tokens = resolve_compact_threshold(
                        init_model,
                        ratio=self.context.compact_threshold_ratio,
                        base_url=init_url,
                    )
            if attached_mentions_ctx:
                self.context.anchor_turn_attachment(user_msg_seq, attached_mentions_ctx)
            if self.context._mode_transition_note:
                self.context.anchor_turn_attachment(user_msg_seq, self.context._mode_transition_note)
            if recovery_note:
                self.context.anchor_turn_attachment(user_msg_seq, recovery_note)
            discovered_subdir_files: list[tuple[str, str, Path]] | None = (
                []
                if (is_remote_fs or not workspace_root.exists())
                else await asyncio.to_thread(discover_subdir_instruction_files, workspace_root)
            )
            frozen_prefix_rules: RuleResolution = resolve_effective_rules(
                workspace_root,
                use_personal_context=self.context.use_personal_context,
                discovered_subdir_files=discovered_subdir_files,
            )
            ws_key = str(workspace_root.resolve()) if workspace_root.exists() else str(workspace_root)
            self.context._frozen_project_memory[ws_key] = frozen_prefix_rules.project_memory_block
            self.context._frozen_always_rules[ws_key] = frozen_prefix_rules.always_rules_block
            initial_tail_rules = resolve_effective_rules(
                workspace_root,
                prompt=user_input,
                file_paths=touched_files,
                use_personal_context=self.context.use_personal_context,
                discovered_subdir_files=discovered_subdir_files,
            )
            delivered_tail_rule_keys: set[tuple[str, str]] = {
                (e.id, e.content_sha256)
                for e in initial_tail_rules.entries
                if e.injection_target == "turn_tail" and e.status in {"loaded", "truncated"}
            }
            if initial_tail_rules.tail_rules_block:
                self.context.anchor_turn_attachment(user_msg_seq, initial_tail_rules.tail_rules_block)
            # Episodic cross-session experience recall: injected strictly onto the current user turn
            # attachment so `messages[0]` / `messages[1]` and tool schemas remain byte-identical.
            if (
                self.enable_episodic_memory
                and self.context.use_personal_context
                and len(user_input.strip()) >= 8
            ):
                try:
                    injected_ids = {
                        str(mid)
                        for tr in self.store.get_traces(session_id)
                        if tr.get("kind") == "memory" and tr.get("name") == "episodic_recall"
                        for mid in (tr.get("metadata", {}).get("matched_ids") or [])
                    }
                    recall_block, recall_ids = recall_relevant_memories(
                        self.store,
                        workspace_root,
                        user_input,
                        limit=3,
                        exclude_ids=injected_ids,
                    )
                    if recall_block and recall_ids:
                        self.context.anchor_turn_attachment(user_msg_seq, recall_block)
                        self.store.touch_episodic_memories(recall_ids)
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=0,
                            kind="memory",
                            name="episodic_recall",
                            status="ok",
                            metadata={
                                "matched_ids": recall_ids,
                                "chars": len(recall_block),
                                "first_turn": not has_prior_user_turn,
                            },
                        )
                except Exception:
                    # Auxiliary memory retrieval must never block or fail the primary coding task.
                    pass
            # K2: Snapshot initial external/post-compaction checklist once per run so Step 1..N keep
            # `U_current` byte-identical even if `todo_write` runs on Step 1.
            run_initial_checklist_text: str | None = None
            init_todos = self.store.get_todos(session_id)
            if init_todos:
                init_active = self.store.get_messages(session_id, include_compacted=False)
                expected_todo = self.context._format_todo_tool_output(init_todos)
                latest_todo_msg = None
                for m in init_active:
                    if m.get("role") == "tool" and m.get("name") == "todo_write":
                        c = str(m.get("content") or "")
                        if not c.startswith("Error:"):
                            latest_todo_msg = c
                if not (
                    latest_todo_msg is not None
                    and (latest_todo_msg == expected_todo or latest_todo_msg.startswith(expected_todo + "\n"))
                ):
                    labels = {"pending": "?", "in_progress": "~", "completed": "="}
                    cl = "\n".join(
                        f"{t.get('id', '')}{labels.get(t.get('status'), '?')}{t['content']}"
                        + (f" (depends on {', '.join(t['depends_on'])})" if t.get("depends_on") else "")
                        for t in init_todos
                        if t.get("content")
                    )
                    if cl:
                        run_initial_checklist_text = cl
                        self.context.anchor_turn_attachment(
                            user_msg_seq,
                            f"[Active Task Checklist]\n{cl}",
                        )
            step_budget_nudged = False
            wrap_up_step = (
                self.max_steps - max(2, int(self.max_steps * 0.15))
                if self.max_steps >= 6
                else 0
            )
            requested_deliverable_paths = extract_requested_deliverable_paths(user_input)
            failure_history: list[dict[str, Any]] = []
            consecutive_failures = 0
            last_reflexion_idx = 0
            reflexion_count = 0
            for step in range(1, self.max_steps + 1):
                current_step = step
                await emit(EventType.STEP_STARTED, step, {"step": step, "max_steps": self.max_steps})

                # 1. Context Engineering: check if LLM/rule compaction is needed before calling LLM
                compaction_info = await self.context.maybe_compact_async(
                    store=self.store,
                    session_id=session_id,
                    workspace_root=workspace_root,
                    sandbox_mode=self.sandbox.mode,
                    observed_prompt_tokens=last_prompt_tokens or None,
                    llm=self.compactor_llm or self.llm,
                )
                if compaction_info is not None:
                    if usage := compaction_info.get("usage"):
                        total_prompt_tokens += usage["prompt_tokens"]
                        total_completion_tokens += usage["completion_tokens"]
                        total_tokens += usage["prompt_tokens"] + usage["completion_tokens"]
                        if usage["cache_reported"]:
                            cache_prompt_tokens += usage["prompt_tokens"]
                            total_cached_tokens += usage["cached_tokens"]
                        total_cost_usd = round(total_cost_usd + usage["cost_usd"], 6)
                        self._record_trace(
                            session_id=session_id, run_id=run_id, step=step, kind="llm",
                            name=usage["model"], status="ok", latency_ms=usage["latency_ms"],
                            prompt_tokens=usage["prompt_tokens"], completion_tokens=usage["completion_tokens"],
                            metadata={**usage, "purpose": "compaction"},
                        )
                    self._record_trace(
                        session_id=session_id,
                        run_id=run_id,
                        step=step,
                        kind="compaction",
                        name="context_compaction",
                        status="ok",
                        metadata=compaction_info,
                    )
                    await emit(EventType.CONTEXT_COMPACTED, step, compaction_info)
                    if exceeded := await check_budget():
                        return exceeded

                # 2. Assemble KV-cache-friendly prompt messages (zero floating trailing role="system")
                active_todos = self.store.get_todos(session_id)
                if step == 1:
                    live_tail_rules = initial_tail_rules
                else:
                    if discovered_subdir_files is None:
                        discovered_subdir_files = (
                            []
                            if (is_remote_fs or not workspace_root.exists())
                            else await asyncio.to_thread(discover_subdir_instruction_files, workspace_root)
                        )
                    live_tail_rules = resolve_effective_rules(
                        workspace_root,
                        prompt=user_input,
                        file_paths=touched_files,
                        use_personal_context=self.context.use_personal_context,
                        discovered_subdir_files=discovered_subdir_files,
                    )
                    # Deliver any newly matched conditional/directory rules append-only (never floating system)
                    new_tail_blocks: list[str] = []
                    rules_by_name: dict[str, Any] | None = None
                    for entry in live_tail_rules.entries:
                        if entry.injection_target != "turn_tail" or entry.status not in {"loaded", "truncated"}:
                            continue
                        rk = (entry.id, entry.content_sha256)
                        if rk in delivered_tail_rule_keys:
                            continue
                        delivered_tail_rule_keys.add(rk)
                        if entry.layer == "conditional_rule":
                            if rules_by_name is None:
                                rules_by_name = {r.name: r for r in rule_registry.list_rules()}
                            body = ""
                            r_obj = rules_by_name.get(entry.title)
                            if r_obj is not None:
                                body = r_obj.body[: entry.included_chars] if entry.included_chars else r_obj.body
                                if entry.status == "truncated":
                                    body = body + "\n... [truncated]"
                            new_tail_blocks.append(f"### Rule: {entry.title}\n{body}".strip())
                        elif entry.layer == "directory_memory":
                            try:
                                p_rule = resolve_safe_path(workspace_root, entry.source_path)
                                body = p_rule.read_text(encoding="utf-8", errors="replace").strip()
                                if entry.included_chars:
                                    body = body[: entry.included_chars]
                                if entry.status == "truncated":
                                    body = body + "\n... [truncated]"
                                new_tail_blocks.append(f"### Directory Rule: {entry.source_path}\n{body}".strip())
                            except (OSError, PermissionError):
                                pass
                    if new_tail_blocks:
                        rules_block = "[Scoped Rules Activated]\n\n" + "\n\n".join(new_tail_blocks)
                        tail_msgs = self.store.get_messages(session_id, include_compacted=False)
                        if (
                            tail_msgs
                            and tail_msgs[-1].get("role") == "user"
                            and tail_msgs[-1].get("seq") is not None
                        ):
                            self.context.anchor_turn_attachment(int(tail_msgs[-1]["seq"]), rules_block)
                        else:
                            self.store.append_message(
                                session_id=session_id,
                                role="user",
                                content=rules_block,
                                name="scoped_rules",
                            )
                stored_msgs = self.store.get_messages(session_id, include_compacted=False)
                effective_rule_res = combine_frozen_prefix_with_tail(frozen_prefix_rules, live_tail_rules)
                llm_messages = self.context.to_openai_messages(
                    stored_msgs,
                    workspace_root=workspace_root,
                    sandbox_mode=self.sandbox.mode,
                    active_todos=active_todos or None,
                    attached_context="",
                    attached_images=active_images or None,
                    interrupted_tool_notes=interrupted_tool_notes or None,
                    turn_checklist_seq=user_msg_seq,
                    turn_checklist_text=run_initial_checklist_text,
                    attached_images_seq=user_msg_seq,
                )
                rule_ctx_verify = verify_rules_in_messages(effective_rule_res, llm_messages)

                # 3. Call LLM with token & reasoning-chain streaming
                async def on_delta(chunk: str) -> None:
                    await emit(EventType.LLM_DELTA, step, {"delta": chunk})

                async def on_reasoning_delta(chunk: str) -> None:
                    await emit(EventType.LLM_REASONING_DELTA, step, {"delta": chunk})

                async def on_stream_reset() -> None:
                    await emit(EventType.LLM_STREAM_RESET, step, {})

                complete_sig = inspect.signature(self.llm.complete)

                async def _invoke_llm(msgs_payload: list[dict[str, Any]]) -> Any:
                    call_kwargs: dict[str, Any] = {
                        "messages": msgs_payload,
                        "tools": tool_schemas,
                        "on_delta": on_delta,
                    }
                    if "on_reasoning_delta" in complete_sig.parameters:
                        call_kwargs["on_reasoning_delta"] = on_reasoning_delta
                    if "on_stream_reset" in complete_sig.parameters:
                        call_kwargs["on_stream_reset"] = on_stream_reset
                    if "prompt_cache_key" in complete_sig.parameters:
                        call_kwargs["prompt_cache_key"] = f"forge:{session_id}"
                    return await self.llm.complete(**call_kwargs)

                try:
                    llm_resp = await _invoke_llm(llm_messages)
                except Exception as exc:
                    err_endpoint = (
                        _opt_str(self.llm, "last_error_base_url")
                        or _opt_str(self.llm, "last_base_url")
                        or _opt_str(self.llm, "raw_base_url")
                        or _opt_str(self.llm, "base_url")
                    )
                    err_model = _opt_str(self.llm, "last_error_model") or _opt_str(self.llm, "model")
                    vision_exc = (
                        exc
                        if is_vision_unsupported_error(exc)
                        else (
                            exc.__cause__
                            if exc.__cause__ is not None and is_vision_unsupported_error(exc.__cause__)
                            else None
                        )
                    )
                    already_cal = bool(
                        getattr(exc, "_forge_calibrated", False)
                        or getattr(exc.__cause__, "_forge_calibrated", False)
                    )
                    calibrated = (
                        None
                        if already_cal
                        else calibrate_limits_from_error(
                            vision_exc or exc, model=err_model, base_url=err_endpoint
                        )
                    )
                    if (
                        (calibrated is not None or already_cal)
                        and self.context.auto_compact_threshold
                        and err_model
                        and (not active_model or err_model == active_model)
                    ):
                        self.context.compact_threshold_tokens = resolve_compact_threshold(
                            err_model,
                            ratio=self.context.compact_threshold_ratio,
                            base_url=err_endpoint,
                        )
                    llm_resp = None
                    if active_images and not vision_fallback_used and vision_exc is not None:
                        vision_fallback_used = True
                        omitted_count = len(active_images)
                        active_images = None
                        if not (user_input or "").strip():
                            self._record_trace(
                                session_id=session_id,
                                run_id=run_id,
                                step=step,
                                kind="guard",
                                name="vision_fallback",
                                status="blocked",
                                metadata={
                                    "model": err_model,
                                    "image_count": omitted_count,
                                    "reason": "vision_unsupported_no_text",
                                },
                            )
                            return await finish(
                                "incomplete",
                                f"当前模型（{err_model or 'active model'}）不支持图片/视觉输入，且本轮消息未包含文本指令。请切换到支持视觉的多模态模型后重试。\n"
                                f"The active model ({err_model or 'active model'}) does not support vision/image inputs and no text prompt was provided.",
                            )
                        self.context.anchor_turn_attachment(
                            user_msg_seq,
                            "[Note: Attached image(s) were omitted because the active model does not support vision/image inputs.]",
                        )
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            kind="guard",
                            name="vision_fallback",
                            status="retrying",
                            metadata={
                                "model": err_model,
                                "image_count": omitted_count,
                                "reason": "vision_unsupported",
                            },
                        )
                        await emit(
                            EventType.DOOM_LOOP_WARNING,
                            step,
                            {
                                "message": (
                                    f"模型 {err_model or 'active model'} 不支持图片/视觉输入，已省略 {omitted_count} 张附件图片并继续处理文本指令。"
                                    " / Attached image(s) were omitted because the active model does not support vision; retrying text-only."
                                ),
                                "tool": "",
                                "pattern": "vision_fallback",
                                "recovery_stage": "nudge",
                                "nudge_count": 1,
                            },
                        )
                        stored_msgs = self.store.get_messages(session_id, include_compacted=False)
                        llm_messages = self.context.to_openai_messages(
                            stored_msgs,
                            workspace_root=workspace_root,
                            sandbox_mode=self.sandbox.mode,
                            active_todos=active_todos or None,
                            attached_context="",
                            attached_images=None,
                            interrupted_tool_notes=interrupted_tool_notes or None,
                            turn_checklist_seq=user_msg_seq,
                            turn_checklist_text=run_initial_checklist_text,
                            attached_images_seq=user_msg_seq,
                        )
                        rule_ctx_verify = verify_rules_in_messages(effective_rule_res, llm_messages)
                        try:
                            llm_resp = await _invoke_llm(llm_messages)
                        except Exception as retry_exc:
                            exc = retry_exc
                            retry_err_ep = (
                                _opt_str(self.llm, "last_error_base_url")
                                or _opt_str(self.llm, "last_base_url")
                                or _opt_str(self.llm, "raw_base_url")
                                or _opt_str(self.llm, "base_url")
                            )
                            retry_err_model = (
                                _opt_str(self.llm, "last_error_model") or _opt_str(self.llm, "model")
                            )
                            retry_already_cal = bool(
                                getattr(exc, "_forge_calibrated", False)
                                or getattr(exc.__cause__, "_forge_calibrated", False)
                            )
                            calibrated = (
                                None
                                if retry_already_cal
                                else calibrate_limits_from_error(
                                    exc, model=retry_err_model, base_url=retry_err_ep
                                )
                            )
                            if (
                                (calibrated is not None or retry_already_cal)
                                and self.context.auto_compact_threshold
                                and retry_err_model
                                and (not active_model or retry_err_model == active_model)
                            ):
                                self.context.compact_threshold_tokens = resolve_compact_threshold(
                                    retry_err_model,
                                    ratio=self.context.compact_threshold_ratio,
                                    base_url=retry_err_ep,
                                )
                    if llm_resp is None:
                        if not is_context_overflow_error(exc):
                            raise
                        # Multi-stage Automatic Context-Overflow Recovery (Stage 1: standard force compact / tool condense;
                        # Stage 2 if retry still overflows: collapse remaining overflowing tool wave).
                        for stage_idx in range(2):
                            emergency = self.context.emergency_overflow_compact(
                                self.store,
                                session_id,
                                workspace_root,
                                self.sandbox.mode,
                                condense_all_tools=(stage_idx > 0),
                                focus="emergency context-overflow recovery",
                            )
                            if emergency is None:
                                raise
                            self._record_trace(
                                session_id=session_id,
                                run_id=run_id,
                                step=step,
                                kind="compaction",
                                name="overflow_recovery_compact",
                                status="ok",
                                metadata={**emergency, "reason": "overflow_recovery", "stage": stage_idx + 1},
                            )
                            await emit(
                                EventType.CONTEXT_COMPACTED,
                                step,
                                {**emergency, "reason": "overflow_recovery", "stage": stage_idx + 1},
                            )
                            stored_msgs = self.store.get_messages(session_id, include_compacted=False)
                            llm_messages = self.context.to_openai_messages(
                                stored_msgs,
                                workspace_root=workspace_root,
                                sandbox_mode=self.sandbox.mode,
                                active_todos=active_todos or None,
                                attached_context="",
                                attached_images=active_images or None,
                                interrupted_tool_notes=interrupted_tool_notes or None,
                                turn_checklist_seq=user_msg_seq,
                                turn_checklist_text=run_initial_checklist_text,
                                attached_images_seq=user_msg_seq,
                            )
                            rule_ctx_verify = verify_rules_in_messages(effective_rule_res, llm_messages)
                            try:
                                llm_resp = await _invoke_llm(llm_messages)
                                break
                            except Exception as retry_exc:
                                if stage_idx == 1 or not is_context_overflow_error(retry_exc):
                                    raise
                    if llm_resp is None:
                        raise RuntimeError("LLM completion failed to recover after context overflow compaction.")
                step_tokens = llm_resp.prompt_tokens + llm_resp.completion_tokens
                total_tokens += step_tokens
                total_prompt_tokens += llm_resp.prompt_tokens
                total_completion_tokens += llm_resp.completion_tokens
                if llm_resp.has_cache_usage:
                    cache_prompt_tokens += llm_resp.prompt_tokens
                    total_cached_tokens += llm_resp.cached_tokens
                last_prompt_tokens = llm_resp.prompt_tokens
                served_endpoint = (
                    _opt_str(llm_resp, "endpoint")
                    or _opt_str(self.llm, "last_base_url")
                    or _opt_str(self.llm, "base_url")
                )
                served_model = _opt_str(llm_resp, "model") or _opt_str(self.llm, "model")
                if self.context.auto_compact_threshold and served_model:
                    served_ep_key = normalize_base_url_key(served_endpoint)
                    if served_model != active_model or (
                        served_ep_key and served_ep_key != active_endpoint_key
                    ):
                        if served_endpoint.lower().startswith(("http://", "https://")):
                            _, failover_probe_url, failover_key = _resolve_client_probe_info(
                                self.llm,
                                target_model=served_model,
                                target_endpoint=served_endpoint,
                            )
                            probe_target_url = failover_probe_url or served_endpoint
                            if probe_target_url.lower().startswith(("http://", "https://")):
                                try:
                                    await asyncio.wait_for(
                                        ensure_model_limits(
                                            served_model,
                                            base_url=probe_target_url,
                                            api_key=failover_key,
                                            timeout=2.0,
                                        ),
                                        timeout=2.3,
                                    )
                                except (asyncio.TimeoutError, Exception):
                                    pass
                        active_model = served_model
                        if served_ep_key:
                            active_endpoint_key = served_ep_key
                    expected_thresh = resolve_compact_threshold(
                        served_model,
                        ratio=self.context.compact_threshold_ratio,
                        base_url=served_endpoint,
                    )
                    if expected_thresh != self.context.compact_threshold_tokens:
                        self.context.compact_threshold_tokens = expected_thresh
                step_cost = estimate_llm_cost_usd(
                    served_model,
                    llm_resp.prompt_tokens,
                    llm_resp.completion_tokens,
                    llm_resp.cached_tokens,
                    base_url=served_endpoint,
                )
                total_cost_usd = round(total_cost_usd + step_cost, 6)
                prev_rule_snap = (
                    self.context.previous_request.get("rules_snapshot")
                    if isinstance(self.context.previous_request, dict)
                    else None
                )
                curr_rule_snap = build_rule_snapshot(effective_rule_res)
                rule_diff = diff_rule_snapshots(prev_rule_snap, curr_rule_snap)
                signature, reason = diagnose(
                    self.context.previous_request, llm_messages, self.context.history_length,
                    tool_schemas, llm_resp.model or self.llm.model, served_endpoint,
                )
                cache_detail_reason, cache_explanation = explain_cache_with_rules(reason, rule_diff)
                signature["rules_snapshot"] = curr_rule_snap
                signature["last_rule_diff"] = rule_diff
                signature["last_cache_explanation"] = cache_explanation
                self.context.previous_request = signature
                self.store.save_request_signature(session_id, signature)
                cache_details = {
                    "cache_reported": llm_resp.has_cache_usage,
                    "cache_reason": reason,
                    "cache_detail_reason": cache_detail_reason,
                    "cache_explanation": cache_explanation,
                    "rule_changes": rule_diff["changes"],
                    "rules_context_verified": rule_ctx_verify["verified"],
                    "rules_summary": effective_rule_res.to_report()["summary"],
                    "cache_warm": reason != "cold",
                    "cache_hit_rate": rate(llm_resp.cached_tokens, llm_resp.prompt_tokens) if llm_resp.has_cache_usage else None,
                    **(
                        {"response_model": llm_resp.response_model}
                        if getattr(llm_resp, "response_model", "")
                        else {}
                    ),
                }

                self._record_trace(
                    session_id=session_id,
                    run_id=run_id,
                    step=step,
                    kind="llm",
                    name=llm_resp.model or self.llm.model,
                    status="ok",
                    latency_ms=llm_resp.latency_ms,
                    prompt_tokens=llm_resp.prompt_tokens,
                    completion_tokens=llm_resp.completion_tokens,
                    metadata={
                        "finish_reason": llm_resp.finish_reason,
                        "tool_call_count": len(llm_resp.tool_calls),
                        "cached_tokens": llm_resp.cached_tokens,
                        **cache_details,
                        "model": llm_resp.model or self.llm.model,
                        "cost_usd": step_cost,
                        **(
                            {"reasoning_content": llm_resp.reasoning_content[:8000]}
                            if llm_resp.reasoning_content
                            else {}
                        ),
                    },
                )
                await emit(
                    EventType.LLM_COMPLETED,
                    step,
                    {
                        "content": llm_resp.content,
                        "reasoning_content": llm_resp.reasoning_content,
                        "tool_calls": [tc.to_openai_dict() for tc in llm_resp.tool_calls],
                        "prompt_tokens": llm_resp.prompt_tokens,
                        "completion_tokens": llm_resp.completion_tokens,
                        "cached_tokens": llm_resp.cached_tokens,
                        **cache_details,
                        "cost_usd": step_cost,
                        "latency_ms": llm_resp.latency_ms,
                    },
                )

                # Never persist or dispatch a partial tool call.
                # - `content_filter`: stop immediately as incomplete.
                # - `length`/`max_tokens` with `tool_calls`: discard truncated tool calls, inject
                #   synthetic continuation guidance, and retry up to `max_truncated_tool_retries` (2) times.
                # - `length`/`max_tokens` plain text: allow up to `max_text_continuations` (3) continuations.
                if exceeded := await check_budget():
                    if llm_resp.content and not llm_resp.tool_calls:
                        self.store.append_message(session_id=session_id, role="assistant", content=llm_resp.content)
                    return exceeded
                if llm_resp.finish_reason in {"length", "max_tokens", "content_filter"}:
                    if llm_resp.finish_reason == "content_filter":
                        return await finish("incomplete", "Stopped before a complete response was received.")
                    if llm_resp.tool_calls:
                        if truncated_tool_retries < max_truncated_tool_retries and step < self.max_steps:
                            truncated_tool_retries += 1
                            lim = (
                                resolve_model_limits(served_model, base_url=served_endpoint)
                                if served_model
                                else None
                            )
                            max_out = lim.max_output_tokens if lim is not None else None
                            cap_hint = f" ({max_out} tokens)" if max_out and max_out > 0 else ""
                            self._record_trace(
                                session_id=session_id,
                                run_id=run_id,
                                step=step,
                                kind="guard",
                                name="output_length_tool_recovery",
                                status="retrying",
                                metadata={
                                    "finish_reason": llm_resp.finish_reason,
                                    "attempt": truncated_tool_retries,
                                    "max_attempts": max_truncated_tool_retries,
                                    "truncated_tool_count": len(llm_resp.tool_calls),
                                    "max_output_tokens": max_out,
                                },
                            )
                            # Avoid consecutive `[user, user]` messages on strict alternating-role gateways
                            # when the discarded truncated tool call happened right after a user message.
                            tail_msgs = self.store.get_messages(session_id, include_compacted=False)
                            if tail_msgs and tail_msgs[-1].get("role") == "user":
                                self.store.append_message(
                                    session_id=session_id,
                                    role="assistant",
                                    content=(
                                        (llm_resp.content or "").strip()
                                        or "[Previous tool call truncated at output limit.]"
                                    ),
                                )
                            self.store.append_message(
                                session_id=session_id,
                                role="user",
                                name="continuation",
                                content=(
                                    f"[Output Limit Reached] Your previous tool call was truncated by the model's "
                                    f"output token limit{cap_hint} and was NOT executed. Split large file "
                                    f"writes/patches into smaller incremental `write_file` / `edit_file` steps "
                                    f"and keep reasoning concise, then retry."
                                ),
                            )
                            partial = ""
                            continue
                        return await finish("incomplete", "Stopped before a complete response was received.")
                    self.store.append_message(session_id=session_id, role="assistant", content=llm_resp.content)
                    partial += llm_resp.content
                    if text_continuations >= max_text_continuations or step == self.max_steps:
                        return await finish("incomplete", partial or "Output limit reached.")
                    text_continuations += 1
                    self.store.append_message(
                        session_id=session_id,
                        role="user",
                        name="continuation",
                        content="Output limit reached. Continue exactly where you stopped, without repeating text.",
                    )
                    continue

                self.store.append_message(
                    session_id=session_id, role="assistant", content=llm_resp.content,
                    tool_calls=[tc.to_openai_dict() for tc in llm_resp.tool_calls] or None,
                    reasoning_content=llm_resp.reasoning_content or "",
                )

                if not llm_resp.tool_calls:
                    # The limit bounds repairs, never the final verification itself.
                    stop_results = await self.post_hooks.run_stop_hooks(
                        workspace_root=workspace_root,
                        sandbox=self.sandbox,
                        plan_only=self.plan_only,
                    )
                    if stop_results:
                        stop_passed = all(r.passed for r in stop_results)
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            kind="hook",
                            name="stop_gate",
                            status="ok" if stop_passed else "blocked",
                            latency_ms=sum(r.latency_ms for r in stop_results),
                            metadata={"hook_event": "Stop", "results": [r.to_dict() for r in stop_results]},
                        )
                        await emit(
                            EventType.POST_HOOK_RESULT,
                            step,
                            {
                                "tool_name": "stop_gate",
                                "hook_event": "Stop",
                                "all_passed": stop_passed,
                                "results": [r.to_dict() for r in stop_results],
                            },
                        )
                        if not stop_passed:
                            feedback = format_stop_gate_feedback(stop_results)
                            if stop_gate_retries >= max_stop_retries or step == self.max_steps:
                                acceptance = "failed"
                                return await finish("verification_failed", feedback)
                            stop_gate_retries += 1
                            self.store.append_message(
                                session_id=session_id,
                                role="user",
                                content=feedback,
                                name="stop_gate",
                            )
                            partial = ""
                            continue
                    tasks = self.store.get_todos(session_id)
                    completed = {t["id"] for t in tasks if t["status"] == "completed"}
                    outstanding = set(required_task_ids or []) - completed
                    outstanding.update(t["id"] for t in tasks
                                       if t["status"] != "completed" and initial_tasks.get(t["id"]) != t)
                    acceptance = "pending" if outstanding else ("verified" if stop_results else "not_verified")
                    if outstanding:
                        return await finish("incomplete", "Required tasks still open: " + ", ".join(sorted(outstanding)))
                    if require_verification and not stop_results:
                        return await finish("verification_failed", "Verification required. Configure a Stop hook.")
                    revision = stop_results[0].revision if stop_results else ""
                    return await finish("completed", partial + llm_resp.content)

                partial = ""
                # 6. Process tool calls via Segment-Level Wave Parallel Execution:
                # Contiguous ALLOW-ed read-only tool calls run concurrently via asyncio.gather even in
                # mixed read+write turns, while preserving deterministic tool-result order, uniform
                # Doom-Loop checks, HOOK_DECISION events, and OTel span parity.
                tool_ctx = ToolContext(
                    workspace_root=workspace_root,
                    sandbox=self.sandbox,
                    session_id=session_id,
                    run_id=run_id,
                    step=step,
                    emit_event=on_event,
                    record_usage=record_child_usage,
                    budget_exhausted=budget_exhausted,
                    file_fingerprints=run_file_fingerprints,
                      post_edit_diagnostics=self.post_edit_diagnostics,
                      deny_data_dirs=ctx_deny_data_dirs,
                      allow_container_secrets=ctx_allow_container_secrets,
                      lsp_manager=self.lsp_manager,
                  )
                read_only_set = self.tools.read_only_names()
                pending_reflexion_reason = ""

                async def _handle_stuck_signal(err_sig: Any) -> None:
                    self._record_trace(
                        session_id=session_id,
                        run_id=run_id,
                        step=step,
                        kind="guard",
                        name=err_sig.pattern,
                        status=err_sig.recovery_stage,
                        metadata={"tool": err_sig.tool_name, "nudge_count": err_sig.nudge_count},
                    )
                    await emit(
                        EventType.DOOM_LOOP_WARNING,
                        step,
                        {
                            "message": err_sig.message,
                            "tool": err_sig.tool_name,
                            "pattern": err_sig.pattern,
                            "recovery_stage": err_sig.recovery_stage,
                            "nudge_count": err_sig.nudge_count,
                        },
                    )
                    if err_sig.recovery_stage == "halt":
                        stuck_halt_reason["message"] = err_sig.message
                    else:
                        # K4: Queue nudge until the entire tool batch finishes so sibling tool_call_ids
                        # are never orphaned by a mid-batch non-tool message, and never emit mid-chat system role.
                        pending_stuck_nudges.append(f"[Stuck Guard] {err_sig.message}")

                def _record_failure_for_reflexion(
                    tool_name: str,
                    args: dict[str, Any],
                    output: str,
                    metadata: dict[str, Any] | None = None,
                ) -> None:
                    nonlocal consecutive_failures, pending_reflexion_reason
                    sig, fail_rec = extract_failure_signature(
                        tool_name,
                        args,
                        output,
                        metadata=metadata,
                    )
                    fail_rec["step"] = step
                    failure_history.append(fail_rec)
                    consecutive_failures += 1
                    if self.enable_failure_reflexion and (
                        len(failure_history) - last_reflexion_idx >= self.reflexion_threshold
                    ):
                        recent_window = failure_history[-(self.reflexion_threshold * 4) :]
                        same_sig_hits = sum(
                            1 for item in recent_window if item.get("signature") == sig
                        )
                        if same_sig_hits >= self.reflexion_threshold:
                            pending_reflexion_reason = (
                                f"same failure repeated {same_sig_hits} times "
                                f"(tool={tool_name})"
                            )
                        elif consecutive_failures >= self.reflexion_threshold:
                            pending_reflexion_reason = (
                                f"{consecutive_failures} consecutive tool failures"
                            )

                async def _record_tool_execution(
                    tc_item: Any,
                    exec_res: Any,
                    t_ms: int,
                    parallel_batch_size: int = 1,
                ) -> None:
                    nonlocal discovered_subdir_files, consecutive_failures, pending_reflexion_reason
                    raw_meta = dict(exec_res.metadata) if isinstance(exec_res.metadata, dict) else {}
                    safe_output, redaction_count = redact_secrets(exec_res.output)
                    try:
                        pre_redacted = max(0, int(raw_meta.get("secrets_redacted") or 0))
                    except (TypeError, ValueError):
                        pre_redacted = 0
                    total_redactions = redaction_count + pre_redacted
                    if is_remote_fs and len(safe_output) > self.context.tool_output_max_chars:
                        orig_len = len(safe_output)
                        max_c = max(0, int(self.context.tool_output_max_chars))
                        head_chars = int(max_c * 0.65)
                        tail_chars = int(max_c * 0.25)
                        total_lines = len(safe_output.splitlines())
                        tail_part = safe_output[-tail_chars:] if tail_chars > 0 else ""
                        clipped_output = (
                            f"{safe_output[:head_chars]}\n\n"
                            f"... [OUTPUT TRUNCATED: {orig_len} chars / {total_lines} lines total; "
                            f"re-run with narrower filters or head/tail/grep if more detail is needed.] ...\n\n"
                            f"{tail_part}"
                        )
                        spill_meta = {"truncated": True, "original_chars": orig_len}
                    else:
                        clipped_output, spill_meta = self.context.truncate_or_spill(
                            safe_output, workspace_root=workspace_root, tool_call_id=tc_item.id
                        )
                    if total_redactions > 0 and "[Security Redaction Notice:" not in clipped_output:
                        clipped_output = clipped_output + format_redaction_notice(total_redactions)
                    if tc_item.name in {"read_file", "write_file", "edit_file", "multi_edit", "lsp_diagnostics"}:
                        rel_p = str(tc_item.arguments.get("path") or "").strip()
                        if rel_p and rel_p != ".":
                            touched_files.add(rel_p.replace("\\", "/"))
                        if (
                            not exec_res.is_error
                            and tc_item.name in {"write_file", "edit_file", "multi_edit"}
                            and _is_instruction_file_path(rel_p)
                        ):
                            discovered_subdir_files = None
                    elif tc_item.name == "apply_patch":
                        for rp in exec_res.metadata.get("paths") or []:
                            if rp:
                                rp_str = str(rp).replace("\\", "/")
                                touched_files.add(rp_str)
                                if not exec_res.is_error and _is_instruction_file_path(rp_str):
                                    discovered_subdir_files = None
                    elif tc_item.name == "run_bash" and not exec_res.is_error:
                        cmd_str = str(tc_item.arguments.get("command") or "")
                        if "FORGE.md" in cmd_str or "AGENTS.md" in cmd_str:
                            discovered_subdir_files = None
                    raw_diff = raw_meta.get("diff")
                    if isinstance(raw_diff, str) and len(raw_diff) > _MAX_TRACE_DIFF_CHARS:
                        redacted_head = redact_text(raw_diff[: _MAX_TRACE_DIFF_CHARS + 256])
                        raw_meta["diff"] = (
                            redacted_head[:_MAX_TRACE_DIFF_CHARS]
                            + "\n... [diff truncated for trace/UI]"
                        )
                        raw_meta["diff_truncated"] = True
                    trace_meta: dict[str, Any] = {
                        **redact_value(raw_meta),
                        **spill_meta,
                        "tool_call_id": tc_item.id,
                        "arguments": redact_value(tc_item.arguments),
                    }
                    if total_redactions > 0:
                        trace_meta["secrets_redacted"] = total_redactions
                    if parallel_batch_size > 1:
                        trace_meta["parallel_batch"] = parallel_batch_size

                    span_kind = (
                        "subagent" if tc_item.name in {"delegate_explore", "delegate_task"}
                        else "skill" if tc_item.name == "load_skill"
                        else "mcp" if tc_item.name.startswith("mcp__")
                        else "tool"
                    )
                    # Child LLM spans carry usage. Do not bill the enclosing tool span again.
                    if span_kind == "skill" and not exec_res.is_error:
                        await emit(
                            EventType.SKILL_LOADED,
                            step,
                            {
                                "skill_name": exec_res.metadata.get("skill_name", ""),
                                "skill_chars": exec_res.metadata.get("skill_chars", 0),
                                "skill_resources": exec_res.metadata.get("skill_resources", []),
                            },
                        )
                    self._record_trace(
                        session_id=session_id,
                        run_id=run_id,
                        step=step,
                        kind=span_kind,
                        name=tc_item.name,
                        status="error" if exec_res.is_error else "ok",
                        latency_ms=t_ms,
                        metadata=trace_meta,
                    )
                    self.store.append_message(
                        session_id=session_id,
                        role="tool",
                        content=clipped_output,
                        tool_call_id=tc_item.id,
                        name=tc_item.name,
                    )
                    await emit(
                        EventType.TOOL_RESULT,
                        step,
                        {
                            "tool_call_id": tc_item.id,
                            "name": tc_item.name,
                            "is_error": exec_res.is_error,
                            "output": clipped_output,
                            "latency_ms": t_ms,
                            "metadata": trace_meta,
                            "status": "error" if exec_res.is_error else "ok",
                        },
                    )
                    err_sig = stuck_detector.record_observation(
                        tc_item.name,
                        tc_item.arguments,
                        is_error=exec_res.is_error,
                        output=clipped_output,
                    )
                    if err_sig is not None:
                        await _handle_stuck_signal(err_sig)

                    if exec_res.is_error:
                        _record_failure_for_reflexion(
                            tc_item.name,
                            tc_item.arguments,
                            clipped_output,
                            metadata=exec_res.metadata if isinstance(exec_res.metadata, dict) else None,
                        )
                    else:
                        consecutive_failures = 0

                async def _flush_readonly_wave(wave: list[Any]) -> None:
                    if not wave:
                        return
                    if len(wave) == 1:
                        tc_only = wave[0]
                        t0 = time.perf_counter()
                        res_only = await self.tools.execute(tc_only.name, tc_only.arguments, tool_ctx)
                        await _record_tool_execution(
                            tc_only, res_only, int((time.perf_counter() - t0) * 1000), parallel_batch_size=1
                        )
                        return

                    async def _exec_one(tc_item: Any) -> tuple[Any, Any, int]:
                        t0 = time.perf_counter()
                        per_call_ctx = ToolContext(
                            workspace_root=workspace_root,
                            sandbox=self.sandbox,
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            tool_call_id=tc_item.id,
                            emit_event=on_event,
                            record_usage=record_child_usage,
                            budget_exhausted=budget_exhausted,
                            file_fingerprints=run_file_fingerprints,
                              post_edit_diagnostics=self.post_edit_diagnostics,
                              deny_data_dirs=ctx_deny_data_dirs,
                              allow_container_secrets=ctx_allow_container_secrets,
                              lsp_manager=self.lsp_manager,
                          )
                        res_item = await self.tools.execute(tc_item.name, tc_item.arguments, per_call_ctx)
                        return tc_item, res_item, int((time.perf_counter() - t0) * 1000)

                    batch_results = await asyncio.gather(*(_exec_one(tc_i) for tc_i in wave))
                    for tc_i, res_i, t_ms in batch_results:
                        await _record_tool_execution(
                            tc_i, res_i, t_ms, parallel_batch_size=len(wave)
                        )

                pending_readonly_wave: list[Any] = []
                stuck_halt_reason: dict[str, str] = {}
                pending_stuck_nudges: list[str] = []

                for tc in llm_resp.tool_calls:
                    # Structured self-correction feedback when LLM emitted unrecoverable malformed JSON arguments
                    malformed = isinstance(tc.arguments, dict) and "_parse_error" in tc.arguments
                    validation_error = None if malformed else self.tools.validate_arguments(tc.name, tc.arguments)
                    if malformed or validation_error:
                        if pending_readonly_wave:
                            await _flush_readonly_wave(pending_readonly_wave)
                            pending_readonly_wave.clear()
                            if exceeded := await check_budget():
                                return exceeded
                            if stuck_halt_reason.get("message"):
                                break
                        raw_snippet = redact_text(str(tc.arguments.get("_parse_error", ""))[:300]) if malformed else ""
                        error_status = "parse_error" if malformed else "invalid_arguments"
                        parse_msg = (
                            f"Error: Malformed JSON arguments for tool '{tc.name}'. "
                            f"Could not parse arguments: {raw_snippet!r}. "
                            "Please re-issue the tool call with strictly valid JSON matching its schema."
                        )
                        if validation_error:
                            parse_msg = f"Invalid arguments for {tc.name}: {validation_error}. Correct the call and retry."
                        raw_args: dict[str, Any] = (
                            {"_parse_error": raw_snippet}
                            if malformed
                            else (
                                tc.arguments
                                if isinstance(tc.arguments, dict)
                                else {"_raw": redact_text(str(tc.arguments))[:300]}
                            )
                        )
                        await emit(
                            EventType.TOOL_CALL_REQUESTED,
                            step,
                            {"tool_call_id": tc.id, "name": tc.name, "arguments": {}},
                        )
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            kind="tool",
                            name=tc.name,
                            status=error_status,
                            metadata={"detail": validation_error} if validation_error else {"raw_arguments": raw_snippet},
                        )
                        self.store.append_message(
                            session_id=session_id,
                            role="tool",
                            content=parse_msg,
                            tool_call_id=tc.id,
                            name=tc.name,
                        )
                        await emit(
                            EventType.TOOL_RESULT,
                            step,
                            {
                                "tool_call_id": tc.id,
                                "name": tc.name,
                                "is_error": True,
                                "output": parse_msg,
                                "status": error_status,
                            },
                        )
                        pre_sig = stuck_detector.check_pre_call(tc.name, raw_args)
                        obs_sig = (
                            pre_sig
                            if pre_sig is not None
                            else stuck_detector.record_observation(
                                tc.name,
                                raw_args,
                                is_error=True,
                                output=parse_msg,
                            )
                        )
                        if obs_sig is not None:
                            await _handle_stuck_signal(obs_sig)
                        _record_failure_for_reflexion(
                            tc.name,
                            raw_args,
                            parse_msg,
                            metadata=(
                                {"error_type": error_status, "detail": validation_error}
                                if validation_error
                                else {"error_type": error_status}
                            ),
                        )
                        if stuck_halt_reason.get("message"):
                            break
                        continue

                    # Multi-pattern Stuck / Doom-Loop pre-call detection (repeat_action & ping_pong)
                    stuck_sig = stuck_detector.check_pre_call(tc.name, tc.arguments)
                    decision = self.hooks.evaluate_pre_tool(tc.name, tc.arguments)

                    # Fast-path: queue contiguous ALLOW-ed non-stuck read-only calls into a parallel wave
                    if (
                        stuck_sig is None
                        and tc.name in read_only_set
                        and decision.action == HookAction.ALLOW
                    ):
                        await emit(
                            EventType.TOOL_CALL_REQUESTED,
                            step,
                            {"tool_call_id": tc.id, "name": tc.name, "arguments": tc.arguments},
                        )
                        await emit(
                            EventType.HOOK_DECISION,
                            step,
                            {
                                "tool_call_id": tc.id,
                                "name": tc.name,
                                "action": decision.action.value,
                                "reason": decision.reason,
                                "risk_level": decision.risk_level,
                            },
                        )
                        pending_readonly_wave.append(tc)
                        continue

                    # Barrier: flush any queued read-only wave before executing a sequential/mutating call
                    if pending_readonly_wave:
                        await _flush_readonly_wave(pending_readonly_wave)
                        pending_readonly_wave.clear()
                        if exceeded := await check_budget():
                            return exceeded
                        if stuck_halt_reason.get("message"):
                            break

                    await emit(
                        EventType.TOOL_CALL_REQUESTED,
                        step,
                        {"tool_call_id": tc.id, "name": tc.name, "arguments": tc.arguments},
                    )

                    if stuck_sig is not None:
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            kind="guard",
                            name=stuck_sig.pattern,
                            status=stuck_sig.recovery_stage,
                            metadata={"tool": tc.name, "nudge_count": stuck_sig.nudge_count},
                        )
                        await emit(
                            EventType.DOOM_LOOP_WARNING,
                            step,
                            {
                                "message": stuck_sig.message,
                                "tool": tc.name,
                                "pattern": stuck_sig.pattern,
                                "recovery_stage": stuck_sig.recovery_stage,
                                "nudge_count": stuck_sig.nudge_count,
                            },
                        )
                        self.store.append_message(
                            session_id=session_id,
                            role="tool",
                            content=stuck_sig.message,
                            tool_call_id=tc.id,
                            name=tc.name,
                        )
                        if stuck_sig.recovery_stage == "halt":
                            stuck_halt_reason["message"] = stuck_sig.message
                            break
                        if self.enable_failure_reflexion and failure_history:
                            pending_reflexion_reason = (
                                f"stuck_{stuck_sig.pattern} after {len(failure_history)} failure(s) "
                                f"(tool={tc.name})"
                            )
                        continue

                    # PreToolUse security hook
                    await emit(
                        EventType.HOOK_DECISION,
                        step,
                        {
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "action": decision.action.value,
                            "reason": decision.reason,
                            "risk_level": decision.risk_level,
                        },
                    )

                    if decision.action == HookAction.DENY:
                        denied_out = f"Denied by security policy: {decision.reason}"
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            kind="tool",
                            name=tc.name,
                            status="denied",
                            metadata={"reason": decision.reason, "arguments": tc.arguments},
                        )
                        _audit_event(
                            self.store,
                            event_type="policy_denied",
                            actor="agent",
                            session_id=session_id,
                            resource=tc.name,
                            outcome="denied",
                            detail={
                                "run_id": run_id,
                                "step": step,
                                "tool_name": tc.name,
                                "reason": decision.reason,
                                "arguments": tc.arguments,
                            },
                        )
                        self.store.append_message(
                            session_id=session_id,
                            role="tool",
                            content=denied_out,
                            tool_call_id=tc.id,
                            name=tc.name,
                        )
                        await emit(
                            EventType.TOOL_RESULT,
                            step,
                            {
                                "tool_call_id": tc.id,
                                "name": tc.name,
                                "is_error": True,
                                "output": denied_out,
                                "status": "denied",
                            },
                        )
                        continue

                    if decision.action == HookAction.REQUIRE_APPROVAL:
                        apr_start = time.perf_counter()
                        req, fut = self.approvals.create_request(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            tool_name=tc.name,
                            arguments=tc.arguments,
                            reason=decision.reason,
                            risk_level=decision.risk_level,
                            tool_call_id=tc.id,
                        )
                        await emit(EventType.APPROVAL_REQUIRED, step, req.to_dict())

                        if inline_approval_resolver is not None:
                            res = await inline_approval_resolver(req.to_dict())
                            self.approvals.resolve(req.id, res.approved, res.comment)
                        else:
                            res = await fut

                        apr_ms = int((time.perf_counter() - apr_start) * 1000)
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            kind="approval",
                            name=tc.name,
                            status="approved" if res.approved else "rejected",
                            latency_ms=apr_ms,
                            metadata={"approval_id": req.id, "tool_call_id": tc.id, "comment": res.comment},
                        )
                        await emit(
                            EventType.APPROVAL_RESOLVED,
                            step,
                            {
                                "approval_id": req.id,
                                "tool_name": tc.name,
                                "approved": res.approved,
                                "comment": res.comment,
                            },
                        )

                        if not res.approved:
                            rej_out = f"Rejected by user: {res.comment or 'Operation not permitted.'}"
                            self.store.append_message(
                                session_id=session_id,
                                role="tool",
                                content=rej_out,
                                tool_call_id=tc.id,
                                name=tc.name,
                            )
                            await emit(
                                EventType.TOOL_RESULT,
                                step,
                                {
                                    "tool_call_id": tc.id,
                                    "name": tc.name,
                                    "is_error": True,
                                    "output": rej_out,
                                    "status": "rejected",
                                },
                            )
                            continue

                    # R3 Crash-Recovery Duplicate-Write Guard: prevent re-writing an already-persisted file
                    # from the immediately interrupted run if the proposed write is a duplicate no-op.
                    dup_guarded_result: ToolExecutionResult | None = None
                    if (
                        protected_writes
                        and not is_remote_fs
                        and tc.name in {"write_file", "edit_file", "multi_edit", "apply_patch"}
                    ):
                        from forge_agent.core.diff_hunks import apply_selected_hunks, parse_diff_hunks
                        from forge_agent.core.recovery import _clean_patch_path, _extract_apply_patch_paths
                        from forge_agent.core.rules import strip_dot_slash

                        # Normalize protected_writes keys lazily in case a caller passed ./-prefixed keys
                        norm_pw: dict[str, dict[str, Any]] = {}
                        for k_pw, v_pw in protected_writes.items():
                            norm_pw[strip_dot_slash(k_pw)] = v_pw
                        if set(norm_pw.keys()) != set(protected_writes.keys()):
                            protected_writes.clear()
                            protected_writes.update(norm_pw)

                        def _read_norm_disk(rel_p: str) -> str | None:
                            try:
                                safe_target = resolve_safe_path(workspace_root, rel_p)
                                if not safe_target.is_file():
                                    return None
                                return safe_target.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
                            except (OSError, PermissionError):
                                return None

                        def _checkpoint_before_norm(pw_entry: dict[str, Any]) -> tuple[bool, str | None]:
                            cp_row = self.store.get_checkpoint(str(pw_entry.get("checkpoint_id") or ""))
                            if not cp_row:
                                return False, None
                            if not cp_row.get("existed"):
                                return True, ""
                            bc = cp_row.get("before_content")
                            if bc is None:
                                return False, None
                            return True, str(bc).replace("\r\n", "\n")

                        if tc.name in {"write_file", "edit_file", "multi_edit"}:
                            rel_target = strip_dot_slash(str(tc.arguments.get("path", "")))
                            pw = protected_writes.get(rel_target)
                            if pw is not None and file_version(workspace_root, rel_target) == pw.get("after_version"):
                                norm_disk = _read_norm_disk(rel_target)
                                if norm_disk is not None:
                                    if tc.name == "write_file":
                                        proposed = str(tc.arguments.get("content", "")).replace("\r\n", "\n")
                                        if proposed == norm_disk:
                                            dup_guarded_result = ToolExecutionResult(
                                                output=(
                                                    f"Skipped duplicate write: '{rel_target}' already matches the content "
                                                    f"written before interruption (checkpoint {pw['checkpoint_id']})."
                                                ),
                                                is_error=False,
                                                metadata={
                                                    "path": rel_target,
                                                    "duplicate_write_prevented": True,
                                                    "checkpoint_id": pw["checkpoint_id"],
                                                },
                                            )
                                    elif tc.name == "edit_file":
                                        old_s = str(
                                            tc.arguments.get("old_text") or tc.arguments.get("old_string") or ""
                                        ).replace("\r\n", "\n")
                                        new_s = str(
                                            tc.arguments.get("new_text") or tc.arguments.get("new_string") or ""
                                        ).replace("\r\n", "\n")
                                        has_before, before_norm = _checkpoint_before_norm(pw)
                                        is_dup_edit = False
                                        if old_s and has_before and before_norm is not None:
                                            if old_s in before_norm:
                                                if tc.arguments.get("replace_all"):
                                                    simulated = before_norm.replace(old_s, new_s)
                                                else:
                                                    simulated = before_norm.replace(old_s, new_s, 1)
                                                is_dup_edit = (simulated == norm_disk) or (
                                                    old_s not in norm_disk and (not new_s or new_s in norm_disk)
                                                )
                                        elif old_s and new_s and old_s not in norm_disk and new_s in norm_disk:
                                            is_dup_edit = True
                                        if is_dup_edit:
                                            dup_guarded_result = ToolExecutionResult(
                                                output=(
                                                    f"Skipped duplicate edit: '{rel_target}' already contains the target change "
                                                    f"from before interruption (checkpoint {pw['checkpoint_id']})."
                                                ),
                                                is_error=False,
                                                metadata={
                                                    "path": rel_target,
                                                    "duplicate_write_prevented": True,
                                                    "checkpoint_id": pw["checkpoint_id"],
                                                },
                                            )
                                    elif tc.name == "multi_edit":
                                        edits_arg = tc.arguments.get("edits")
                                        has_before, before_norm = _checkpoint_before_norm(pw)
                                        if isinstance(edits_arg, list) and edits_arg and has_before and before_norm is not None:
                                            sim = before_norm
                                            all_applied = True
                                            for ed in edits_arg:
                                                if not isinstance(ed, dict):
                                                    all_applied = False
                                                    break
                                                o_s = str(ed.get("old_text") or ed.get("old_string") or "").replace("\r\n", "\n")
                                                n_s = str(ed.get("new_text") or ed.get("new_string") or "").replace("\r\n", "\n")
                                                if not o_s or o_s not in sim:
                                                    all_applied = False
                                                    break
                                                sim = sim.replace(o_s, n_s) if ed.get("replace_all") else sim.replace(o_s, n_s, 1)
                                            if all_applied and sim == norm_disk:
                                                dup_guarded_result = ToolExecutionResult(
                                                    output=(
                                                        f"Skipped duplicate multi_edit: '{rel_target}' already matches the edits "
                                                        f"written before interruption (checkpoint {pw['checkpoint_id']})."
                                                    ),
                                                    is_error=False,
                                                    metadata={
                                                        "path": rel_target,
                                                        "duplicate_write_prevented": True,
                                                        "checkpoint_id": pw["checkpoint_id"],
                                                    },
                                                )
                                if dup_guarded_result is None:
                                    # Genuinely new modification to the same file -> allow & clear guard
                                    protected_writes.pop(rel_target, None)
                        elif tc.name == "apply_patch":
                            from forge_agent.tools.builtin import _apply_hunks_to_text, _parse_unified_diff

                            patch_text = str(tc.arguments.get("patch") or tc.arguments.get("diff") or "")
                            patch_paths = _extract_apply_patch_paths(tc.arguments)
                            if patch_paths and all(
                                p in protected_writes
                                and file_version(workspace_root, p) == protected_writes[p].get("after_version")
                                for p in patch_paths
                            ):
                                parsed_patches = _parse_unified_diff(patch_text)
                                all_match = bool(parsed_patches)
                                matched_cp_ids: list[str] = []
                                for fp in parsed_patches:
                                    raw_new = str(fp.get("new_path") or "")
                                    raw_old = str(fp.get("old_path") or "")
                                    fp_rel = _clean_patch_path(raw_new) or _clean_patch_path(raw_old)
                                    hunks_f = fp.get("hunks") or []
                                    pw_f = protected_writes.get(fp_rel)
                                    norm_disk_f = _read_norm_disk(fp_rel)
                                    if pw_f is None or norm_disk_f is None or not hunks_f:
                                        all_match = False
                                        break
                                    has_before_f, before_norm_f = _checkpoint_before_norm(pw_f)
                                    if not has_before_f or before_norm_f is None:
                                        all_match = False
                                        break
                                    try:
                                        sim_f = _apply_hunks_to_text(before_norm_f, hunks_f, fp_rel)
                                    except ValueError:
                                        all_match = False
                                        break
                                    if sim_f.replace("\r\n", "\n").rstrip("\n") != norm_disk_f.rstrip("\n"):
                                        all_match = False
                                        break
                                    matched_cp_ids.append(str(pw_f["checkpoint_id"]))
                                if all_match:
                                    dup_guarded_result = ToolExecutionResult(
                                        output=(
                                            f"Skipped duplicate apply_patch: {', '.join(patch_paths)} already match "
                                            f"the changes written before interruption (checkpoints: {', '.join(matched_cp_ids)})."
                                        ),
                                        is_error=False,
                                        metadata={
                                            "paths": patch_paths,
                                            "duplicate_write_prevented": True,
                                            "checkpoint_ids": matched_cp_ids,
                                        },
                                    )
                                else:
                                    for p in patch_paths:
                                        protected_writes.pop(p, None)

                    if dup_guarded_result is not None:
                        await _record_tool_execution(tc, dup_guarded_result, 0, parallel_batch_size=1)
                        if stuck_halt_reason.get("message"):
                            break
                        continue

                    # Execute sequential / mutating tool (with pre-edit checkpoint & Shadow Git snapshot capture!)
                    pre_snapshots: list[tuple[str, tuple[bool, str | None]]] = []
                    pre_shadow_sha: str | None = None
                    if not is_remote_fs:
                        if tc.name in {"edit_file", "write_file", "multi_edit"}:
                            edit_rel_path = str(tc.arguments.get("path", "")).strip()
                            snap = capture_pre_edit_snapshot(workspace_root, edit_rel_path)
                            if snap is not None and edit_rel_path:
                                pre_snapshots.append((edit_rel_path, snap))
                        elif tc.name == "apply_patch":
                            from forge_agent.tools.builtin import _parse_unified_diff

                            patch_targets: list[str] = []
                            for fpatch in _parse_unified_diff(str(tc.arguments.get("patch", ""))):
                                for cand in (fpatch.get("new_path", ""), fpatch.get("old_path", "")):
                                    if cand and cand not in {"/dev/null", "dev/null"} and cand not in patch_targets:
                                        patch_targets.append(cand)
                            for rel_p in patch_targets:
                                snap = capture_pre_edit_snapshot(workspace_root, rel_p)
                                if snap is not None:
                                    pre_snapshots.append((rel_p, snap))
                        elif tc.name == "run_bash" and decision.risk_level != "low":
                            pre_shadow_sha = await capture_workspace_snapshot(workspace_root)

                    seq_ctx = ToolContext(
                        workspace_root=workspace_root,
                        sandbox=self.sandbox,
                        session_id=session_id,
                        run_id=run_id,
                        step=step,
                        tool_call_id=tc.id,
                        emit_event=on_event,
                        record_usage=record_child_usage,
                        budget_exhausted=budget_exhausted,
                        file_fingerprints=run_file_fingerprints,
                          post_edit_diagnostics=self.post_edit_diagnostics,
                          deny_data_dirs=ctx_deny_data_dirs,
                          allow_container_secrets=ctx_allow_container_secrets,
                          lsp_manager=self.lsp_manager,
                      )
                    t_start = time.perf_counter()
                    exec_res = await self.tools.execute(tc.name, tc.arguments, seq_ctx)
                    t_ms = int((time.perf_counter() - t_start) * 1000)

                    if pre_shadow_sha is not None:
                        post_tree, bash_diff = await capture_workspace_change(workspace_root, pre_shadow_sha)
                        if post_tree and post_tree != pre_shadow_sha:
                            safe_diff = redact_text(bash_diff)[:32_000]
                            snap = self.store.record_workspace_snapshot(
                                session_id=session_id,
                                run_id=run_id,
                                step=step,
                                trigger_tool=tc.name,
                                label=redact_text(str(tc.arguments.get("command", "")))[:120],
                                tree_sha=pre_shadow_sha,
                                after_tree=post_tree,
                                diff_preview=safe_diff,
                            )
                            exec_res.metadata["workspace_snapshot_id"] = snap["id"]
                            _audit_event(
                                self.store,
                                event_type="file_mutated",
                                actor="agent",
                                session_id=session_id,
                                resource=f"workspace_snapshot:{snap['id']}",
                                outcome="ok",
                                detail={
                                    "run_id": run_id,
                                    "step": step,
                                    "tool_name": tc.name,
                                    "snapshot_id": snap["id"],
                                    "tree_sha": pre_shadow_sha,
                                    "after_tree": post_tree,
                                },
                            )
                            await emit(
                                EventType.CHECKPOINT_CREATED,
                                step,
                                {
                                    "checkpoint_id": snap["id"],
                                    "rel_path": f"工作区快照 ({tc.name})",
                                    "tool_name": "shadow_git",
                                    "existed": True,
                                    "is_workspace_snapshot": True,
                                },
                            )

                    if pre_snapshots and not exec_res.is_error:
                        created_cp_ids: list[str] = []
                        diff_text_val = str(exec_res.metadata.get("diff", ""))
                        for rel_p, (existed, before_content) in pre_snapshots:
                            cp = self.store.record_file_checkpoint(
                                session_id=session_id,
                                run_id=run_id,
                                step=step,
                                tool_name=tc.name,
                                rel_path=rel_p,
                                existed=existed,
                                before_content=before_content,
                                after_version=file_version(workspace_root, rel_p),
                                diff_text=diff_text_val,
                            )
                            created_cp_ids.append(cp["id"])
                            _audit_event(
                                self.store,
                                event_type="file_mutated",
                                actor="agent",
                                session_id=session_id,
                                resource=rel_p,
                                outcome="ok",
                                detail={
                                    "run_id": run_id,
                                    "step": step,
                                    "tool_name": tc.name,
                                    "checkpoint_id": cp["id"],
                                    "existed": existed,
                                },
                            )
                            await emit(
                                EventType.CHECKPOINT_CREATED,
                                step,
                                {
                                    "checkpoint_id": cp["id"],
                                    "rel_path": rel_p,
                                    "tool_name": tc.name,
                                    "existed": existed,
                                },
                            )
                        if created_cp_ids:
                            exec_res.metadata["checkpoint_id"] = created_cp_ids[0]
                            if len(created_cp_ids) > 1:
                                exec_res.metadata["checkpoint_ids"] = created_cp_ids

                    # PostToolUse auto-verify hooks (built-in syntax guard + custom .forge/hooks.json)
                    if not exec_res.is_error:
                        post_results = await self.post_hooks.run(
                            tool_name=tc.name,
                            arguments=tc.arguments,
                            is_error=exec_res.is_error,
                            workspace_root=workspace_root,
                            sandbox=self.sandbox,
                            plan_only=self.plan_only,
                            lsp_manager=self.lsp_manager,
                            deny_data_dirs=ctx_deny_data_dirs,
                        )
                        if post_results:
                            feedback = format_post_hook_feedback(post_results)
                            if feedback:
                                exec_res.output = exec_res.output + feedback
                            exec_res.metadata["post_hooks"] = [r.to_dict() for r in post_results]
                            any_failed = any(not r.passed for r in post_results)
                            for pr in post_results:
                                self._record_trace(
                                    session_id=session_id,
                                    run_id=run_id,
                                    step=step,
                                    kind="hook",
                                    name=pr.name,
                                    status="ok" if pr.passed else "error",
                                    latency_ms=pr.latency_ms,
                                    metadata={"tool": tc.name, "message": pr.message},
                                )
                            await emit(
                                EventType.POST_HOOK_RESULT,
                                step,
                                {
                                    "tool_name": tc.name,
                                    "passed": not any_failed,
                                    "results": [r.to_dict() for r in post_results],
                                },
                            )

                    await _record_tool_execution(tc, exec_res, t_ms, parallel_batch_size=1)
                    if exceeded := await check_budget():
                        return exceeded
                    if stuck_halt_reason.get("message"):
                        break

                # Flush any trailing read-only wave
                if pending_readonly_wave:
                    await _flush_readonly_wave(pending_readonly_wave)
                    pending_readonly_wave.clear()

                if exceeded := await check_budget():
                    return exceeded
                if stuck_halt_reason.get("message"):
                    return await finish("stuck", f"Stopped (Stuck Guard): {stuck_halt_reason['message']}")

                if step < self.max_steps:
                    trigger_reflexion = bool(
                        self.enable_failure_reflexion
                        and (
                            pending_reflexion_reason
                            or (pending_stuck_nudges and failure_history)
                        )
                    )
                    if trigger_reflexion:
                        tail_msgs = self.store.get_messages(session_id, include_compacted=False)
                        if not tail_msgs or tail_msgs[-1].get("role") != "user":
                            reason_str = pending_reflexion_reason or "stuck_guard_escalation"
                            recent_fails = failure_history[-3:]
                            reflexion_text = build_failure_reflexion_prompt(
                                recent_fails,
                                trigger_reason=reason_str,
                                deliverable_paths=requested_deliverable_paths,
                                stuck_notes=pending_stuck_nudges or None,
                            )
                            self.store.append_message(
                                session_id=session_id,
                                role="user",
                                content=reflexion_text,
                                name="failure_reflexion",
                            )
                            last_reflexion_idx = len(failure_history)
                            reflexion_count += 1
                            self._record_trace(
                                session_id=session_id,
                                run_id=run_id,
                                step=step,
                                kind="guard",
                                name="failure_reflexion",
                                status="nudge",
                                metadata={
                                    "trigger": reason_str,
                                    "reflexion_count": reflexion_count,
                                    "recent_failure_count": len(recent_fails),
                                    "recent_tools": [r.get("tool", "") for r in recent_fails],
                                    "deliverable_paths": requested_deliverable_paths,
                                },
                            )
                            pending_stuck_nudges.clear()
                    elif pending_stuck_nudges:
                        tail_msgs = self.store.get_messages(session_id, include_compacted=False)
                        if not tail_msgs or tail_msgs[-1].get("role") != "user":
                            self.store.append_message(
                                session_id=session_id,
                                role="user",
                                content="\n\n".join(pending_stuck_nudges),
                                name="stuck_guard",
                            )

                # One-shot step-budget wrap-up nudge (append-only after tool results so KV-Cache static
                # prefix stays intact and consecutive `[user, user]` messages are never emitted).
                if (
                    self.enable_step_budget_guard
                    and not step_budget_nudged
                    and wrap_up_step > 1
                    and step >= wrap_up_step - 1
                    and step < self.max_steps
                ):
                    tail_msgs = self.store.get_messages(session_id, include_compacted=False)
                    if not tail_msgs or tail_msgs[-1].get("role") != "user":
                        step_budget_nudged = True
                        remaining_steps = self.max_steps - step
                        self.store.append_message(
                            session_id=session_id,
                            role="user",
                            content=build_step_budget_guard_prompt(
                                step,
                                self.max_steps,
                                deliverable_paths=requested_deliverable_paths,
                            ),
                            name="step_budget_guard",
                        )
                        self._record_trace(
                            session_id=session_id,
                            run_id=run_id,
                            step=step,
                            kind="guard",
                            name="step_budget_nudge",
                            status="nudge",
                            metadata={
                                "step": step,
                                "max_steps": self.max_steps,
                                "remaining_steps": remaining_steps,
                                "deliverable_paths": requested_deliverable_paths,
                            },
                        )

            return await finish("max_steps_exceeded", f"Stopped: reached maximum step limit ({self.max_steps}).")
        except asyncio.CancelledError:
            self.approvals.cancel_for_run(run_id)
            try:
                self._record_trace(
                    session_id=session_id,
                    run_id=run_id,
                    step=0,
                    kind="run",
                    name="run_cancelled",
                    status="cancelled",
                    metadata={"reason": "Cancelled by user"},
                )
            except Exception:
                pass
            try:
                await emit(
                    EventType.RUN_CANCELLED,
                    current_step,
                    {
                        "status": "cancelled",
                        "reason": "Run cancelled by user.",
                        "final_answer": "Run cancelled by user.",
                        "total_tokens": total_tokens,
                    },
                )
            except BaseException:
                pass
            _audit_event(
                self.store,
                event_type="run_completed",
                actor="agent",
                session_id=session_id,
                resource=run_id,
                outcome="error",
                detail={
                    "run_id": run_id,
                    "status": "cancelled",
                    "steps": current_step,
                    "total_tokens": total_tokens,
                    "estimated_cost_usd": total_cost_usd,
                    "reason": "cancelled",
                },
            )
            if effective_reraise:
                raise
            return RunResult(
                run_id=run_id,
                session_id=session_id,
                status="cancelled",
                final_answer="Run cancelled by user.",
                steps=current_step,
                total_tokens=total_tokens,
                prompt_tokens=total_prompt_tokens,
                completion_tokens=total_completion_tokens,
                cached_tokens=total_cached_tokens,
                cache_prompt_tokens=cache_prompt_tokens,
                estimated_cost_usd=total_cost_usd,
            )
        except Exception as exc:
            self.approvals.cancel_for_run(run_id)
            safe_err = redact_text(f"{type(exc).__name__}: {exc}")
            await emit(EventType.RUN_FAILED, current_step, {"error": safe_err})
            _audit_event(
                self.store,
                event_type="run_completed",
                actor="agent",
                session_id=session_id,
                resource=run_id,
                outcome="error",
                detail={
                    "run_id": run_id,
                    "status": "failed",
                    "steps": current_step,
                    "total_tokens": total_tokens,
                    "estimated_cost_usd": total_cost_usd,
                    "error": safe_err,
                },
            )
            return RunResult(
                run_id=run_id,
                session_id=session_id,
                status="failed",
                final_answer=f"Run failed: {redact_text(str(exc))}",
                steps=current_step,
                total_tokens=total_tokens,
                prompt_tokens=total_prompt_tokens,
                completion_tokens=total_completion_tokens,
                cached_tokens=total_cached_tokens,
                cache_prompt_tokens=cache_prompt_tokens,
                estimated_cost_usd=total_cost_usd,
            )
        finally:
            # Safety net: a finished run must never leave actionable HITL approvals in memory or in SQLite.
            try:
                self.approvals.cancel_for_run(run_id)
            except Exception:
                pass
            # Close interactive browser contexts owned by this run (`session_id:run_id` matches ToolContext).
            # Bound teardown with a timeout and swallow cleanup failures/cancellation so the run outcome
            # (normal completion, error, timeout, or cancellation) is never masked by browser cleanup.
            try:
                from forge_agent.core.browser_session import get_browser_manager

                await asyncio.wait_for(
                    get_browser_manager().close(f"{session_id}:{run_id}"),
                    timeout=10.0,
                )
            except BaseException:
                pass
            try:
                await get_process_manager().cleanup_run(run_id)
            except BaseException:
                pass
