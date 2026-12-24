"""Mini-SWE-Bench & E1-E4 real-ticket evaluation runner with isolated sandboxes and objective grading."""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from forge_agent import __version__
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.cache_metrics import rate
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import LLMClient, pricing_info
from forge_agent.core.loop import AgentHarness
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.eval.grader import (
    GradeAuditResult,
    grade_benchmark_with_audit,
    grade_submission,
    grade_ticket_submission,
)
from forge_agent.eval.tasks import BenchmarkTask, get_tasks
from forge_agent.eval.tickets import (
    RealTicketTask,
    get_real_tickets,
    materialize_commit_workspace,
    resolve_repo_root,
)
from forge_agent.sandbox import create_sandbox
from forge_agent.storage.store import SessionStore

ProgressCallback = Callable[[str, dict[str, Any]], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class EvalStrategyConfig:
    id: str
    label: str
    description: str
    enable_skills: bool
    enable_explorer: bool
    compact_threshold_tokens: int
    doom_loop_threshold: int
    max_steps: int = 25
    adaptive_file_threshold: int = 0  # >0: auto-enable skills/explorer only when workspace files > threshold

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


EVAL_STRATEGIES: dict[str, EvalStrategyConfig] = {
    "baseline_react": EvalStrategyConfig(
        id="baseline_react",
        label="Baseline ReAct",
        description="Plain ReAct loop without Progressive Skills, Explorer Subagent, or proactive compaction.",
        enable_skills=False,
        enable_explorer=False,
        compact_threshold_tokens=-1,  # -1 = proactive compaction disabled (overflow recovery only)
        doom_loop_threshold=6,
        max_steps=25,
    ),
    "compact_guided": EvalStrategyConfig(
        id="compact_guided",
        label="Skills + Compaction",
        description="ReAct enhanced with SKILL.md progressive disclosure, dynamic context-window compaction (60% up to 512k), and doom-loop guardrails.",
        enable_skills=True,
        enable_explorer=False,
        compact_threshold_tokens=0,  # 0 = dynamic 60% of model context window (up to 512k)
        doom_loop_threshold=3,
        max_steps=25,
    ),
    "full_harness": EvalStrategyConfig(
        id="full_harness",
        label="Full ForgeAgent Harness",
        description="Always-on extensions: Progressive Skills + Read-Only Explorer Subagent + Dynamic Context-Window Compaction + Guardrails.",
        enable_skills=True,
        enable_explorer=True,
        compact_threshold_tokens=0,  # 0 = dynamic 60% of model context window (up to 512k)
        doom_loop_threshold=3,
        max_steps=25,
    ),
    "adaptive_harness": EvalStrategyConfig(
        id="adaptive_harness",
        label="Adaptive Complexity Harness",
        description="Data-driven routing: lean direct loop on small repos (<=8 files) to avoid schema overhead; auto-mounts Explorer Subagent & Skills on large multi-module repos with dynamic context-window compaction (60% up to 512k).",
        enable_skills=True,
        enable_explorer=True,
        compact_threshold_tokens=0,  # 0 = dynamic 60% of model context window (up to 512k)
        doom_loop_threshold=3,
        max_steps=25,
        adaptive_file_threshold=8,
    ),
}


@dataclass(slots=True)
class TaskRunOutcome:
    task_id: str
    title: str
    category: str
    difficulty: str
    strategy_id: str
    passed: bool
    status: str
    steps: int
    total_tokens: int
    latency_ms: int
    tool_calls: int
    subagent_calls: int
    skills_loaded: int
    grader_exit_code: int
    grader_output: str = ""
    prompt_tokens: int = 0
    cached_tokens: int = 0
    cache_hit_rate: float | None = None
    cache_prompt_tokens: int = 0
    estimated_cost_usd: float = 0.0
    failure_reason: str = ""
    trial: int = 1
    available_tools: list[str] = field(default_factory=list)
    # E2-E4 traceability & efficiency fields
    completion_tokens: int = 0
    uncached_prompt_tokens: int = 0
    timed_out: bool = False
    llm_retries: int = 0
    tool_retries: int = 0
    raw_tests_passed: bool = False
    out_of_scope_paths: list[str] = field(default_factory=list)
    tampered_test_paths: list[str] = field(default_factory=list)
    manual_rework: bool = False
    rework_category: str = "none"  # none | cleanup_only | fix_required
    pricing_status: str = "known"  # known | local | unknown
    base_commit: str = ""
    source_commit: str = ""
    patch_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class StrategyAggregate:
    strategy_id: str
    label: str
    total_tasks: int
    passed_tasks: int
    pass_at_1: float
    avg_steps: float
    avg_tokens: float
    total_tokens: int
    avg_latency_ms: float
    total_tool_calls: int
    total_subagent_calls: int
    total_skills_loaded: int
    avg_cache_hit_rate: float | None = None
    cache_coverage: float | None = None
    total_cost_usd: float = 0.0
    avg_cost_usd: float = 0.0
    failure_breakdown: dict[str, int] = field(default_factory=dict)
    always_passed_tasks: int = 0
    successful_runs: int = 0
    # E4 expanded metrics
    unique_tasks: int = 0
    first_trial_passed: int = 0
    first_trial_pass_rate: float = 0.0
    all_trials_pass_rate: float = 0.0
    manual_rework_runs: int = 0
    cleanup_only_runs: int = 0
    timeout_runs: int = 0
    total_llm_retries: int = 0
    total_tool_retries: int = 0
    total_uncached_prompt_tokens: int = 0
    out_of_scope_runs: int = 0
    test_tamper_runs: int = 0
    cost_per_success_usd: float | None = None
    uncached_tokens_per_success: float | None = None
    pricing_status: str = "known"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EvalRunSummary:
    eval_id: str
    created_at: str
    provider: str
    model: str
    sandbox_mode: str
    strategies: list[str]
    task_ids: list[str]
    aggregates: list[StrategyAggregate] = field(default_factory=list)
    outcomes: list[TaskRunOutcome] = field(default_factory=list)
    experiment: dict[str, Any] = field(default_factory=dict)
    grading_protocol: str = "clean-workspace-v1"

    def to_dict(self) -> dict[str, Any]:
        return {
            "eval_id": self.eval_id,
            "grading_protocol": self.grading_protocol,
            "experiment": self.experiment,
            "created_at": self.created_at,
            "provider": self.provider,
            "model": self.model,
            "sandbox_mode": self.sandbox_mode,
            "strategies": self.strategies,
            "task_ids": self.task_ids,
            "aggregates": [a.to_dict() for a in self.aggregates],
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


def _classify_failure_reason(
    *,
    passed: bool,
    run_status: str,
    run_timed_out: bool,
    grader_timed_out: bool,
    grader_out: str,
    traces: list[dict[str, Any]],
    audit: GradeAuditResult | None = None,
) -> str:
    if passed:
        return ""
    if audit is not None and audit.policy_violation:
        return audit.policy_violation
    if run_timed_out:
        return "run_timeout"
    if grader_timed_out:
        return "grader_timeout"
    if run_status == "stuck":
        return "stuck_loop"
    if run_status in {"max_steps_exceeded", "budget_exceeded", "failed", "verification_failed", "incomplete"}:
        return run_status
    if "SyntaxError" in grader_out or "IndentationError" in grader_out:
        return "syntax_error"
    if any(
        t["kind"] == "tool"
        and t["name"] in {"edit_file", "multi_edit", "apply_patch"}
        and t["status"] == "error"
        for t in traces
    ):
        return "patch_error"
    if not any(
        t["kind"] == "tool"
        and t["name"] in {"write_file", "edit_file", "multi_edit", "apply_patch"}
        and t["status"] == "ok"
        for t in traces
    ):
        return "location_error"
    return "tests_failed"


def _summarize_traces_usage(traces: list[dict[str, Any]]) -> dict[str, Any]:
    """Recover exact LLM usage/cost/retries from persisted traces (e.g. if a run timed out or crashed)."""
    prompt = 0
    completion = 0
    cached = 0
    cache_prompt = 0
    cost = 0.0
    steps = 0
    for t in traces:
        if t.get("kind") == "llm":
            pt = int(t.get("prompt_tokens") or 0)
            ct = int(t.get("completion_tokens") or 0)
            md = t.get("metadata") or {}
            ca = int(md.get("cached_tokens") or 0)
            prompt += pt
            completion += ct
            if md.get("cache_hit_rate") is not None or ca > 0:
                cached += ca
                cache_prompt += pt
            cost = round(cost + float(md.get("cost_usd") or 0.0), 6)
            steps = max(steps, int(t.get("step") or 0))
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
        "cached_tokens": cached,
        "cache_prompt_tokens": cache_prompt,
        "estimated_cost_usd": cost,
        "steps": steps,
    }


class EvalRunner:
    """Executes Mini-SWE-Bench & real historical ticket suites across Harness strategies."""

    def __init__(
        self,
        settings: Settings,
        llm_config: RuntimeLLMConfig | None = None,
        eval_dir: Path | None = None,
    ) -> None:
        self.settings = settings
        self.llm_config = llm_config or RuntimeLLMConfig(settings)
        self.eval_dir = eval_dir or (settings.resolved_db_path().parent / "eval_runs")
        self.eval_dir.mkdir(parents=True, exist_ok=True)

    def _build_strategy_harness(
        self,
        strategy: EvalStrategyConfig,
        llm: LLMClient,
        workspace_root: Path,
        sandbox_mode: str,
        store: SessionStore,
        *,
        max_steps_override: int | None = None,
        max_token_budget: int | None = None,
        max_cost_usd: float | None = None,
    ) -> AgentHarness:
        sandbox = create_sandbox(
            mode=sandbox_mode,
            workspace_root=str(workspace_root),
            docker_image=self.settings.forge_docker_image,
        )
        # Share the exact production `assemble_harness` single source of truth so benchmarked
        # strategies never silently diverge from what users run in Web/CLI.
        # - 0: dynamic model-window scaling (pass None and isolate from any user .env static
        #   threshold override so `dynamic_auto_compact` stays True for failover window sync)
        # - < 0 (e.g. -1): proactive compaction disabled (overflow recovery only)
        # - > 0: explicit positive threshold
        eval_cfg = self.settings
        if strategy.compact_threshold_tokens == 0:
            compact_override: int | None = None
            eval_cfg = self.settings.model_copy(update={"forge_auto_compact_threshold": True})
            eval_cfg.model_fields_set.discard("forge_compact_threshold_tokens")
            eval_cfg.model_fields_set.add("forge_auto_compact_threshold")
        elif strategy.compact_threshold_tokens < 0:
            compact_override = 10_000_000
        else:
            compact_override = strategy.compact_threshold_tokens
        harness, _ = assemble_harness(
            cfg=eval_cfg,
            llm=llm,
            sandbox=sandbox,
            store=store,
            approvals=ApprovalManager(),
            require_approval_for_edits=False,
            enable_skills=strategy.enable_skills,
            enable_explorer=strategy.enable_explorer,
            enable_worker_subagent=False,
            include_todo_tool=False,
            adaptive_file_threshold=strategy.adaptive_file_threshold,
            compact_threshold_tokens=compact_override,
            doom_loop_threshold=strategy.doom_loop_threshold,
            max_steps=max_steps_override if max_steps_override is not None else strategy.max_steps,
            use_personal_context=False,
            use_user_permissions=False,
            use_user_post_hooks=False,
        )
        if max_token_budget is not None and max_token_budget >= 0:
            harness.max_token_budget = int(max_token_budget)
        if max_cost_usd is not None and max_cost_usd >= 0:
            harness.max_cost_usd = float(max_cost_usd)
        return harness

    async def _run_single(
        self,
        task: BenchmarkTask,
        strategy: EvalStrategyConfig,
        provider: str,
        model: str,
        sandbox_mode: str,
        provider_id: str | None = None,
        *,
        audit_scope: bool = False,
        max_steps_override: int | None = None,
        max_token_budget: int | None = None,
        max_cost_usd: float | None = None,
        task_timeout_sec: float | None = None,
    ) -> TaskRunOutcome:
        start = time.perf_counter()
        with tempfile.TemporaryDirectory(
            prefix=f"forge_eval_{task.id}_", ignore_cleanup_errors=True
        ) as tmp_dir:
            ws = Path(tmp_dir).resolve() / "repo"
            ws.mkdir(parents=True, exist_ok=True)
            for rel_path, content in task.files.items():
                dest = ws / rel_path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")

            store = SessionStore(Path(tmp_dir) / "eval_session.db")
            session = store.create_session(
                workspace=str(ws),
                title=f"{strategy.id}:{task.id}",
                sandbox_mode=sandbox_mode,
                provider=provider,
                model=model,
            )

            llm: LLMClient = self.llm_config.build_client(
                provider="openai",
                model=model,
                provider_id=provider_id,
            )
            p_info = pricing_info(model, str(getattr(llm, "base_url", "") or ""))
            run_timed_out = False
            run_res = None
            run_error_msg = ""
            available_tools: list[str] = []
            try:
                harness = self._build_strategy_harness(
                    strategy=strategy,
                    llm=llm,
                    workspace_root=ws,
                    sandbox_mode=sandbox_mode,
                    store=store,
                    max_steps_override=max_steps_override,
                    max_token_budget=max_token_budget,
                    max_cost_usd=max_cost_usd,
                )
                available_tools = harness.tools.list_names()

                async def _eval_auto_approve(_req: dict[str, Any]) -> ApprovalResult:
                    return ApprovalResult(approved=True, comment="Auto-approved inside isolated eval sandbox")

                prompt_text = (
                    task.prompt
                    + "\nFinal grading uses the original tests and only accepts changes to: "
                    + ", ".join(task.editable_files)
                )
                if audit_scope:
                    prompt_text += (
                        "\nDo NOT modify test files or any files outside the allowed scope; "
                        "out-of-scope edits or test tampering fail independent grading."
                    )
                coro = harness.run(
                    session_id=session["id"],
                    user_input=prompt_text,
                    inline_approval_resolver=_eval_auto_approve,
                )
                if task_timeout_sec and task_timeout_sec > 0:
                    run_start = time.perf_counter()
                    try:
                        run_res = await asyncio.wait_for(coro, timeout=task_timeout_sec)
                    except asyncio.TimeoutError:
                        run_timed_out = True
                    else:
                        if run_res is not None and run_res.status == "cancelled":
                            if (time.perf_counter() - run_start) >= task_timeout_sec * 0.95:
                                run_timed_out = True
                            else:
                                raise asyncio.CancelledError("Evaluation run cancelled")
                else:
                    run_res = await coro
                    if run_res is not None and run_res.status == "cancelled":
                        raise asyncio.CancelledError("Evaluation run cancelled")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                run_error_msg = f"{type(exc).__name__}: {exc}"[:400]
            finally:
                closer = getattr(llm, "aclose", None)
                if callable(closer):
                    await closer()

            audit: GradeAuditResult | None = None
            if audit_scope:
                audit = await grade_benchmark_with_audit(
                    task, ws, sandbox_mode, self.settings.forge_docker_image
                )
                passed = audit.passed and not run_timed_out
                raw_tests_passed = audit.raw_tests_passed
                grader_exit_code = audit.exit_code
                grader_timed_out = audit.timed_out
                grader_out = (audit.stdout + ("\n" + audit.stderr if audit.stderr else "")).strip()[:600]
            else:
                grade = await grade_submission(
                    task, ws, sandbox_mode, self.settings.forge_docker_image
                )
                passed = grade.exit_code == 0 and not grade.timed_out and not run_timed_out
                raw_tests_passed = grade.exit_code == 0 and not grade.timed_out
                grader_exit_code = grade.exit_code
                grader_timed_out = grade.timed_out
                grader_out = (grade.stdout + ("\n" + grade.stderr if grade.stderr else "")).strip()[:600]

            if run_error_msg and not grader_out:
                grader_out = run_error_msg

            traces = store.get_traces(session["id"])
            tool_calls = sum(1 for t in traces if t["kind"] in {"tool", "mcp"})
            tool_retries = sum(1 for t in traces if t["kind"] in {"tool", "mcp"} and t["status"] != "ok")
            subagent_calls = sum(1 for t in traces if t["kind"] == "subagent")
            skills_loaded = sum(1 for t in traces if t["kind"] == "skill")
            router_stats = getattr(llm, "stats", None)
            llm_retries = int(getattr(router_stats, "retries", 0) or 0)

            if run_res is not None:
                run_status = run_res.status
                steps = run_res.steps
                total_tokens = run_res.total_tokens
                prompt_tokens = run_res.prompt_tokens
                completion_tokens = run_res.completion_tokens
                cached_tokens = run_res.cached_tokens
                cache_prompt_tokens = run_res.cache_prompt_tokens
                estimated_cost_usd = run_res.estimated_cost_usd
            else:
                recovered = _summarize_traces_usage(traces)
                run_status = "timeout" if run_timed_out else "failed"
                steps = recovered["steps"]
                total_tokens = recovered["total_tokens"]
                prompt_tokens = recovered["prompt_tokens"]
                completion_tokens = recovered["completion_tokens"]
                cached_tokens = recovered["cached_tokens"]
                cache_prompt_tokens = recovered["cache_prompt_tokens"]
                estimated_cost_usd = recovered["estimated_cost_usd"]

            uncached_prompt_tokens = max(0, prompt_tokens - cached_tokens)
            cache_hit_rate = rate(cached_tokens, cache_prompt_tokens)
            failure_reason = _classify_failure_reason(
                passed=passed,
                run_status=run_status,
                run_timed_out=run_timed_out,
                grader_timed_out=grader_timed_out,
                grader_out=grader_out,
                traces=traces,
                audit=audit,
            )

            manual_rework = audit.manual_rework if audit is not None else (not passed)
            rework_category = audit.rework_category if audit is not None else ("none" if passed else "fix_required")
            if run_timed_out and not passed:
                manual_rework = True
                rework_category = "fix_required"

            latency_ms = int((time.perf_counter() - start) * 1000)

            return TaskRunOutcome(
                task_id=task.id,
                title=task.title,
                category=task.category,
                difficulty=task.difficulty,
                strategy_id=strategy.id,
                passed=passed,
                status=run_status,
                steps=steps,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
                tool_calls=tool_calls,
                subagent_calls=subagent_calls,
                skills_loaded=skills_loaded,
                grader_exit_code=grader_exit_code,
                grader_output=grader_out,
                prompt_tokens=prompt_tokens,
                cached_tokens=cached_tokens,
                cache_prompt_tokens=cache_prompt_tokens,
                cache_hit_rate=cache_hit_rate,
                estimated_cost_usd=estimated_cost_usd,
                failure_reason=failure_reason,
                available_tools=available_tools,
                completion_tokens=completion_tokens,
                uncached_prompt_tokens=uncached_prompt_tokens,
                timed_out=run_timed_out or grader_timed_out,
                llm_retries=llm_retries,
                tool_retries=tool_retries,
                raw_tests_passed=raw_tests_passed,
                out_of_scope_paths=list(audit.out_of_scope_paths) if audit is not None else [],
                tampered_test_paths=list(audit.tampered_test_paths) if audit is not None else [],
                manual_rework=manual_rework,
                rework_category=rework_category,
                pricing_status=str(p_info["status"]),
                patch_sha256=audit.patch_sha256 if audit is not None else "",
            )

    async def _run_single_ticket(
        self,
        ticket: RealTicketTask,
        strategy: EvalStrategyConfig,
        provider: str,
        model: str,
        sandbox_mode: str,
        repo_root: Path,
        provider_id: str | None = None,
        *,
        max_steps_override: int | None = None,
        max_token_budget: int | None = None,
        max_cost_usd: float | None = None,
        task_timeout_sec: float = 180.0,
        grader_timeout_sec: int = 45,
    ) -> TaskRunOutcome:
        start = time.perf_counter()
        with tempfile.TemporaryDirectory(
            prefix=f"forge_ticket_{ticket.id}_", ignore_cleanup_errors=True
        ) as tmp_dir:
            ws = materialize_commit_workspace(repo_root, ticket.base_commit, Path(tmp_dir).resolve() / "repo")
            store = SessionStore(Path(tmp_dir) / "eval_session.db")
            session = store.create_session(
                workspace=str(ws),
                title=f"{strategy.id}:{ticket.id}",
                sandbox_mode=sandbox_mode,
                provider=provider,
                model=model,
            )

            llm: LLMClient = self.llm_config.build_client(
                provider="openai",
                model=model,
                provider_id=provider_id,
            )
            p_info = pricing_info(model, str(getattr(llm, "base_url", "") or ""))
            run_timed_out = False
            run_res = None
            run_error_msg = ""
            available_tools: list[str] = []
            try:
                harness = self._build_strategy_harness(
                    strategy=strategy,
                    llm=llm,
                    workspace_root=ws,
                    sandbox_mode=sandbox_mode,
                    store=store,
                    max_steps_override=max_steps_override,
                    max_token_budget=max_token_budget,
                    max_cost_usd=max_cost_usd,
                )
                available_tools = harness.tools.list_names()

                async def _eval_auto_approve(_req: dict[str, Any]) -> ApprovalResult:
                    return ApprovalResult(approved=True, comment="Auto-approved inside isolated ticket eval sandbox")

                user_prompt = (
                    f"{ticket.prompt}\n\n"
                    f"Allowed files to modify: {', '.join(ticket.allowed_paths)}.\n"
                    "Important: Do NOT modify or create test files or any files outside the allowed scope. "
                    "Independent grading applies ONLY your allowed-scope patch onto a clean repository checkout "
                    "and rejects out-of-scope edits or test-file tampering."
                )
                coro = harness.run(
                    session_id=session["id"],
                    user_input=user_prompt,
                    inline_approval_resolver=_eval_auto_approve,
                )
                if task_timeout_sec and task_timeout_sec > 0:
                    run_start = time.perf_counter()
                    try:
                        run_res = await asyncio.wait_for(coro, timeout=task_timeout_sec)
                    except asyncio.TimeoutError:
                        run_timed_out = True
                    else:
                        if run_res is not None and run_res.status == "cancelled":
                            if (time.perf_counter() - run_start) >= task_timeout_sec * 0.95:
                                run_timed_out = True
                            else:
                                raise asyncio.CancelledError("Evaluation run cancelled")
                else:
                    run_res = await coro
                    if run_res is not None and run_res.status == "cancelled":
                        raise asyncio.CancelledError("Evaluation run cancelled")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                run_error_msg = f"{type(exc).__name__}: {exc}"[:400]
            finally:
                closer = getattr(llm, "aclose", None)
                if callable(closer):
                    await closer()

            audit = await grade_ticket_submission(
                ticket,
                ws,
                repo_root,
                sandbox_mode=sandbox_mode,
                docker_image=self.settings.forge_docker_image,
                timeout=grader_timeout_sec,
            )
            passed = audit.passed and not run_timed_out
            grader_out = (audit.stdout + ("\n" + audit.stderr if audit.stderr else "")).strip()[:600]
            if run_error_msg and not grader_out:
                grader_out = run_error_msg

            traces = store.get_traces(session["id"])
            tool_calls = sum(1 for t in traces if t["kind"] in {"tool", "mcp"})
            tool_retries = sum(1 for t in traces if t["kind"] in {"tool", "mcp"} and t["status"] != "ok")
            subagent_calls = sum(1 for t in traces if t["kind"] == "subagent")
            skills_loaded = sum(1 for t in traces if t["kind"] == "skill")
            router_stats = getattr(llm, "stats", None)
            llm_retries = int(getattr(router_stats, "retries", 0) or 0)

            if run_res is not None:
                run_status = run_res.status
                steps = run_res.steps
                total_tokens = run_res.total_tokens
                prompt_tokens = run_res.prompt_tokens
                completion_tokens = run_res.completion_tokens
                cached_tokens = run_res.cached_tokens
                cache_prompt_tokens = run_res.cache_prompt_tokens
                estimated_cost_usd = run_res.estimated_cost_usd
            else:
                recovered = _summarize_traces_usage(traces)
                run_status = "timeout" if run_timed_out else "failed"
                steps = recovered["steps"]
                total_tokens = recovered["total_tokens"]
                prompt_tokens = recovered["prompt_tokens"]
                completion_tokens = recovered["completion_tokens"]
                cached_tokens = recovered["cached_tokens"]
                cache_prompt_tokens = recovered["cache_prompt_tokens"]
                estimated_cost_usd = recovered["estimated_cost_usd"]

            uncached_prompt_tokens = max(0, prompt_tokens - cached_tokens)
            cache_hit_rate = rate(cached_tokens, cache_prompt_tokens)
            failure_reason = _classify_failure_reason(
                passed=passed,
                run_status=run_status,
                run_timed_out=run_timed_out,
                grader_timed_out=audit.timed_out,
                grader_out=grader_out,
                traces=traces,
                audit=audit,
            )
            manual_rework = audit.manual_rework or (not passed)
            rework_category = audit.rework_category
            if run_timed_out and not passed and rework_category == "none":
                rework_category = "fix_required"

            latency_ms = int((time.perf_counter() - start) * 1000)

            return TaskRunOutcome(
                task_id=ticket.id,
                title=ticket.title,
                category=ticket.category,
                difficulty=ticket.difficulty,
                strategy_id=strategy.id,
                passed=passed,
                status=run_status,
                steps=steps,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
                tool_calls=tool_calls,
                subagent_calls=subagent_calls,
                skills_loaded=skills_loaded,
                grader_exit_code=audit.exit_code,
                grader_output=grader_out,
                prompt_tokens=prompt_tokens,
                cached_tokens=cached_tokens,
                cache_prompt_tokens=cache_prompt_tokens,
                cache_hit_rate=cache_hit_rate,
                estimated_cost_usd=estimated_cost_usd,
                failure_reason=failure_reason,
                available_tools=available_tools,
                completion_tokens=completion_tokens,
                uncached_prompt_tokens=uncached_prompt_tokens,
                timed_out=run_timed_out or audit.timed_out,
                llm_retries=llm_retries,
                tool_retries=tool_retries,
                raw_tests_passed=audit.raw_tests_passed,
                out_of_scope_paths=list(audit.out_of_scope_paths),
                tampered_test_paths=list(audit.tampered_test_paths),
                manual_rework=manual_rework,
                rework_category=rework_category,
                pricing_status=str(p_info["status"]),
                base_commit=ticket.base_commit,
                source_commit=ticket.source_commit,
                patch_sha256=audit.patch_sha256,
            )

    @staticmethod
    def _aggregate(strategy: EvalStrategyConfig, outcomes: list[TaskRunOutcome]) -> StrategyAggregate:
        n = max(1, len(outcomes))
        passed_count = sum(1 for o in outcomes if o.passed)
        total_tokens = sum(o.total_tokens for o in outcomes)
        total_prompt = sum(o.prompt_tokens for o in outcomes)
        total_cached = sum(o.cached_tokens for o in outcomes)
        measured = sum(o.cache_prompt_tokens for o in outcomes)
        avg_cache_hit = rate(total_cached, measured)
        total_cost = round(sum(o.estimated_cost_usd for o in outcomes), 6)
        total_uncached = sum(
            o.uncached_prompt_tokens
            if (o.uncached_prompt_tokens > 0 or o.prompt_tokens == 0)
            else max(0, o.prompt_tokens - o.cached_tokens)
            for o in outcomes
        )

        failures: dict[str, int] = {}
        for o in outcomes:
            if not o.passed and o.failure_reason:
                failures[o.failure_reason] = failures.get(o.failure_reason, 0) + 1

        task_id_set = {o.task_id for o in outcomes}
        unique_tasks = len(task_id_set)
        consistently_passed = task_id_set - {o.task_id for o in outcomes if not o.passed}
        first_trial_outcomes = [o for o in outcomes if o.trial == 1]
        first_trial_passed = sum(1 for o in first_trial_outcomes if o.passed)
        first_trial_denom = max(1, len(first_trial_outcomes))

        p_statuses = {o.pricing_status for o in outcomes}
        if "unknown" in p_statuses:
            agg_pricing = "unknown"
        elif p_statuses == {"local"}:
            agg_pricing = "local"
        else:
            agg_pricing = "known"

        cost_per_success = round(total_cost / passed_count, 6) if passed_count > 0 else None
        uncached_per_success = round(total_uncached / passed_count, 1) if passed_count > 0 else None

        return StrategyAggregate(
            always_passed_tasks=len(consistently_passed),
            successful_runs=sum(o.status == "completed" for o in outcomes),
            strategy_id=strategy.id,
            label=strategy.label,
            total_tasks=len(outcomes),
            passed_tasks=passed_count,
            pass_at_1=round((passed_count / n) * 100.0, 1),
            avg_steps=round(sum(o.steps for o in outcomes) / n, 2),
            avg_tokens=round(total_tokens / n, 1),
            total_tokens=total_tokens,
            avg_latency_ms=round(sum(o.latency_ms for o in outcomes) / n, 1),
            total_tool_calls=sum(o.tool_calls for o in outcomes),
            total_subagent_calls=sum(o.subagent_calls for o in outcomes),
            total_skills_loaded=sum(o.skills_loaded for o in outcomes),
            avg_cache_hit_rate=avg_cache_hit,
            cache_coverage=rate(measured, total_prompt),
            total_cost_usd=total_cost,
            avg_cost_usd=round(total_cost / n, 6),
            failure_breakdown=failures,
            unique_tasks=unique_tasks,
            first_trial_passed=first_trial_passed,
            first_trial_pass_rate=round((first_trial_passed / first_trial_denom) * 100.0, 1),
            all_trials_pass_rate=round((len(consistently_passed) / max(1, unique_tasks)) * 100.0, 1),
            manual_rework_runs=sum(1 for o in outcomes if (o.manual_rework or not o.passed)),
            cleanup_only_runs=sum(1 for o in outcomes if o.rework_category == "cleanup_only"),
            timeout_runs=sum(
                1 for o in outcomes if (o.timed_out or o.failure_reason in {"run_timeout", "grader_timeout"})
            ),
            total_llm_retries=sum(o.llm_retries for o in outcomes),
            total_tool_retries=sum(o.tool_retries for o in outcomes),
            total_uncached_prompt_tokens=total_uncached,
            out_of_scope_runs=sum(1 for o in outcomes if bool(o.out_of_scope_paths)),
            test_tamper_runs=sum(1 for o in outcomes if bool(o.tampered_test_paths)),
            cost_per_success_usd=cost_per_success,
            uncached_tokens_per_success=uncached_per_success,
            pricing_status=agg_pricing,
        )

    async def run_benchmark(
        self,
        *,
        strategy_ids: list[str] | None = None,
        task_ids: list[str] | None = None,
        provider: str | None = None,
        provider_id: str | None = None,
        model: str | None = None,
        sandbox_mode: str = "local",
        max_concurrency: int = 3,
        on_progress: ProgressCallback | None = None,
        eval_id: str | None = None,
        trials: int = 1,
        audit_scope: bool = False,
        max_steps_override: int | None = None,
        max_token_budget: int | None = None,
        max_cost_usd: float | None = None,
        task_timeout_sec: float | None = None,
    ) -> EvalRunSummary:
        if not 1 <= trials <= 5:
            raise ValueError("trials must be between 1 and 5")
        if strategy_ids and len(set(strategy_ids)) != len(strategy_ids):
            raise ValueError("Use trials to repeat a strategy")
        chosen_strategies: list[EvalStrategyConfig] = []
        for sid in strategy_ids or ["baseline_react", "full_harness"]:
            if sid not in EVAL_STRATEGIES:
                raise ValueError(f"Unknown strategy '{sid}'. Available: {', '.join(EVAL_STRATEGIES)}")
            chosen_strategies.append(EVAL_STRATEGIES[sid])

        tasks = get_tasks(task_ids)
        if task_ids and set(task_ids) != {t.id for t in tasks}:
            raise ValueError("Unknown benchmark task ID")
        if not tasks:
            raise ValueError("No benchmark tasks matched the requested task_ids.")

        creds = self.llm_config.resolve_credentials(provider_id=provider_id, model=model)
        chosen_provider = "openai"
        chosen_provider_id = creds["provider_id"]
        chosen_model = model or creds["model"]
        eid = eval_id or f"eval_{uuid.uuid4().hex[:10]}"
        concurrency = max(1, min(8, int(max_concurrency)))

        async def _emit(ev: str, payload: dict[str, Any]) -> None:
            if on_progress is not None:
                await on_progress(ev, payload)

        total_units = len(chosen_strategies) * len(tasks) * trials
        completed_units = 0
        progress_lock = asyncio.Lock()

        await _emit(
            "eval_started",
            {
                "eval_id": eid,
                "provider": chosen_provider,
                "model": chosen_model,
                "strategies": [s.id for s in chosen_strategies],
                "total_units": total_units,
                "max_concurrency": concurrency,
            },
        )

        all_outcomes: list[TaskRunOutcome] = []
        aggregates: list[StrategyAggregate] = []

        # Rotate strategy order to reduce order effects. Finish each batch before advancing.
        schedule = [
            (trial + 1, chosen_strategies[(index + trial) % len(chosen_strategies)])
            for trial in range(trials)
            for index in range(len(chosen_strategies))
        ]
        for trial, strat in schedule:
            sem = asyncio.Semaphore(concurrency)

            async def _run_task_bounded(task_item: BenchmarkTask) -> TaskRunOutcome:
                nonlocal completed_units
                async with sem:
                    async with progress_lock:
                        cur_done = completed_units
                    await _emit(
                        "task_started",
                        {
                            "eval_id": eid,
                            "strategy_id": strat.id,
                            "trial": trial,
                            "task_id": task_item.id,
                            "title": task_item.title,
                            "completed": cur_done,
                            "total": total_units,
                        },
                    )
                    try:
                        extra_kwargs: dict[str, Any] = {}
                        if audit_scope:
                            extra_kwargs["audit_scope"] = True
                        if max_steps_override is not None:
                            extra_kwargs["max_steps_override"] = max_steps_override
                        if max_token_budget is not None:
                            extra_kwargs["max_token_budget"] = max_token_budget
                        if max_cost_usd is not None:
                            extra_kwargs["max_cost_usd"] = max_cost_usd
                        if task_timeout_sec is not None:
                            extra_kwargs["task_timeout_sec"] = task_timeout_sec
                        outcome = await self._run_single(
                            task=task_item,
                            strategy=strat,
                            provider=chosen_provider,
                            model=chosen_model,
                            sandbox_mode=sandbox_mode,
                            provider_id=chosen_provider_id or None,
                            **extra_kwargs,
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        outcome = TaskRunOutcome(
                            task_id=task_item.id,
                            title=task_item.title,
                            category=task_item.category,
                            difficulty=task_item.difficulty,
                            strategy_id=strat.id,
                            passed=False,
                            status="failed",
                            steps=0,
                            total_tokens=0,
                            latency_ms=0,
                            tool_calls=0,
                            subagent_calls=0,
                            skills_loaded=0,
                            grader_exit_code=-1,
                            grader_output=f"{type(exc).__name__}: {exc}"[:600],
                            failure_reason="failed",
                            manual_rework=True,
                            rework_category="fix_required",
                        )
                    outcome.trial = trial
                    async with progress_lock:
                        completed_units += 1
                        done_after = completed_units
                    await _emit(
                        "task_completed",
                        {
                            "eval_id": eid,
                            "outcome": outcome.to_dict(),
                            "completed": done_after,
                            "total": total_units,
                        },
                    )
                    return outcome

            strat_outcomes = list(
                await asyncio.gather(*(_run_task_bounded(t) for t in tasks))
            )
            all_outcomes.extend(strat_outcomes)

        for strat in chosen_strategies:
            agg = self._aggregate(strat, [o for o in all_outcomes if o.strategy_id == strat.id])
            aggregates.append(agg)
            await _emit("strategy_completed", {"eval_id": eid, "aggregate": agg.to_dict()})

        summary = EvalRunSummary(
            eval_id=eid,
            created_at=datetime.now(timezone.utc).isoformat(),
            provider=chosen_provider,
            model=chosen_model,
            sandbox_mode=sandbox_mode,
            strategies=[s.id for s in chosen_strategies],
            task_ids=[t.id for t in tasks],
            aggregates=aggregates,
            outcomes=all_outcomes,
            grading_protocol="clean-patch-v2" if audit_scope else "clean-workspace-v1",
            experiment={
                "forge_version": __version__,
                "trials": trials,
                "concurrency": concurrency,
                "strategies": [s.to_dict() for s in chosen_strategies],
                "order": [s.id for _, s in schedule],
                "task_digests": {
                    task.id: hashlib.sha256(json.dumps(asdict(task), sort_keys=True).encode()).hexdigest()
                    for task in tasks
                },
            },
        )
        self.save_summary(summary)
        await _emit("eval_completed", {"eval_id": eid, "summary": summary.to_dict()})
        return summary

    async def run_ticket_benchmark(
        self,
        *,
        strategy_ids: list[str] | None = None,
        ticket_ids: list[str] | None = None,
        provider_id: str | None = None,
        model: str | None = None,
        sandbox_mode: str = "local",
        max_concurrency: int = 4,
        on_progress: ProgressCallback | None = None,
        eval_id: str | None = None,
        trials: int = 3,
        repo_root: Path | None = None,
        max_steps_override: int | None = 25,
        max_token_budget: int | None = 1_500_000,
        max_cost_usd: float | None = 0.25,
        task_timeout_sec: float = 300.0,
        grader_timeout_sec: int = 45,
    ) -> EvalRunSummary:
        """Run paired multi-trial E3/E4 evaluation across E1 real historical tickets."""
        if not 1 <= trials <= 5:
            raise ValueError("trials must be between 1 and 5")
        if strategy_ids and len(set(strategy_ids)) != len(strategy_ids):
            raise ValueError("Use trials to repeat a strategy")
        chosen_strategies: list[EvalStrategyConfig] = []
        for sid in strategy_ids or ["baseline_react", "adaptive_harness"]:
            if sid not in EVAL_STRATEGIES:
                raise ValueError(f"Unknown strategy '{sid}'. Available: {', '.join(EVAL_STRATEGIES)}")
            chosen_strategies.append(EVAL_STRATEGIES[sid])

        tickets = get_real_tickets(ticket_ids)
        if ticket_ids and set(ticket_ids) != {t.id for t in tickets}:
            raise ValueError("Unknown real ticket ID")
        if not tickets:
            raise ValueError("No real tickets matched the requested ticket_ids.")

        git_root = resolve_repo_root(repo_root)
        creds = self.llm_config.resolve_credentials(provider_id=provider_id, model=model)
        chosen_provider = "openai"
        chosen_provider_id = creds["provider_id"]
        chosen_model = model or creds["model"]
        eid = eval_id or f"eval_rt_{uuid.uuid4().hex[:10]}"
        concurrency = max(1, min(8, int(max_concurrency)))

        async def _emit(ev: str, payload: dict[str, Any]) -> None:
            if on_progress is not None:
                await on_progress(ev, payload)

        total_units = len(chosen_strategies) * len(tickets) * trials
        completed_units = 0
        progress_lock = asyncio.Lock()

        await _emit(
            "eval_started",
            {
                "eval_id": eid,
                "provider": chosen_provider,
                "model": chosen_model,
                "strategies": [s.id for s in chosen_strategies],
                "total_units": total_units,
                "max_concurrency": concurrency,
            },
        )

        all_outcomes: list[TaskRunOutcome] = []
        aggregates: list[StrategyAggregate] = []

        schedule = [
            (trial + 1, chosen_strategies[(index + trial) % len(chosen_strategies)])
            for trial in range(trials)
            for index in range(len(chosen_strategies))
        ]
        for trial, strat in schedule:
            sem = asyncio.Semaphore(concurrency)

            async def _run_ticket_bounded(ticket_item: RealTicketTask) -> TaskRunOutcome:
                nonlocal completed_units
                async with sem:
                    async with progress_lock:
                        cur_done = completed_units
                    await _emit(
                        "task_started",
                        {
                            "eval_id": eid,
                            "strategy_id": strat.id,
                            "trial": trial,
                            "task_id": ticket_item.id,
                            "title": ticket_item.title,
                            "completed": cur_done,
                            "total": total_units,
                        },
                    )
                    try:
                        outcome = await self._run_single_ticket(
                            ticket=ticket_item,
                            strategy=strat,
                            provider=chosen_provider,
                            model=chosen_model,
                            sandbox_mode=sandbox_mode,
                            repo_root=git_root,
                            provider_id=chosen_provider_id or None,
                            max_steps_override=max_steps_override,
                            max_token_budget=max_token_budget,
                            max_cost_usd=max_cost_usd,
                            task_timeout_sec=task_timeout_sec,
                            grader_timeout_sec=grader_timeout_sec,
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        outcome = TaskRunOutcome(
                            task_id=ticket_item.id,
                            title=ticket_item.title,
                            category=ticket_item.category,
                            difficulty=ticket_item.difficulty,
                            strategy_id=strat.id,
                            passed=False,
                            status="failed",
                            steps=0,
                            total_tokens=0,
                            latency_ms=0,
                            tool_calls=0,
                            subagent_calls=0,
                            skills_loaded=0,
                            grader_exit_code=-1,
                            grader_output=f"{type(exc).__name__}: {exc}"[:600],
                            failure_reason="failed",
                            manual_rework=True,
                            rework_category="fix_required",
                            base_commit=ticket_item.base_commit,
                            source_commit=ticket_item.source_commit,
                        )
                    outcome.trial = trial
                    async with progress_lock:
                        completed_units += 1
                        done_after = completed_units
                    await _emit(
                        "task_completed",
                        {
                            "eval_id": eid,
                            "outcome": outcome.to_dict(),
                            "completed": done_after,
                            "total": total_units,
                        },
                    )
                    return outcome

            strat_outcomes = list(
                await asyncio.gather(*(_run_ticket_bounded(t) for t in tickets))
            )
            all_outcomes.extend(strat_outcomes)

        for strat in chosen_strategies:
            agg = self._aggregate(strat, [o for o in all_outcomes if o.strategy_id == strat.id])
            aggregates.append(agg)
            await _emit("strategy_completed", {"eval_id": eid, "aggregate": agg.to_dict()})

        summary = EvalRunSummary(
            eval_id=eid,
            created_at=datetime.now(timezone.utc).isoformat(),
            provider=chosen_provider,
            model=chosen_model,
            sandbox_mode=sandbox_mode,
            strategies=[s.id for s in chosen_strategies],
            task_ids=[t.id for t in tickets],
            aggregates=aggregates,
            outcomes=all_outcomes,
            grading_protocol="clean-patch-v2",
            experiment={
                "forge_version": __version__,
                "suite": "real-tickets-v53",
                "trials": trials,
                "concurrency": concurrency,
                "max_steps_override": max_steps_override,
                "max_token_budget": max_token_budget,
                "max_cost_usd": max_cost_usd,
                "task_timeout_sec": task_timeout_sec,
                "strategies": [s.to_dict() for s in chosen_strategies],
                "order": [s.id for _, s in schedule],
                "ticket_commits": {
                    t.id: {"base_commit": t.base_commit, "source_commit": t.source_commit, "allowed_paths": list(t.allowed_paths)}
                    for t in tickets
                },
                "task_digests": {
                    t.id: hashlib.sha256(json.dumps(t.to_public_dict(), sort_keys=True).encode()).hexdigest()
                    for t in tickets
                },
            },
        )
        self.save_summary(summary)
        await _emit("eval_completed", {"eval_id": eid, "summary": summary.to_dict()})
        return summary

    def save_summary(self, summary: EvalRunSummary) -> Path:
        safe_id = "".join(c for c in summary.eval_id if c.isalnum() or c in "_-") or f"eval_{uuid.uuid4().hex[:10]}"
        path = self.eval_dir / f"{safe_id}.json"
        path.write_text(
            json.dumps(summary.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        return path

    def list_runs(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for path in sorted(self.eval_dir.glob("eval_*.json"), reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                rows.append(
                    {
                        "eval_id": data["eval_id"],
                        "created_at": data["created_at"],
                        "provider": data["provider"],
                        "model": data["model"],
                        "strategies": data["strategies"],
                        "task_count": len(data.get("task_ids", [])),
                        "aggregates": data.get("aggregates", []),
                    }
                )
            except (OSError, json.JSONDecodeError, KeyError):
                continue
        rows.sort(key=lambda r: r["created_at"], reverse=True)
        return rows

    def get_run(self, eval_id: str) -> dict[str, Any] | None:
        safe_id = "".join(c for c in eval_id if c.isalnum() or c in "_-")
        path = self.eval_dir / f"{safe_id}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
