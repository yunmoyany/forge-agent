"""Mini-SWE-Bench multi-strategy evaluation runner with isolated sandboxes and objective pytest grading."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.context import ContextManager, count_workspace_files
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMClient
from forge_agent.core.loop import AgentHarness
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.core.subagent import build_explorer_subagent_tool
from forge_agent.eval.grader import grade_submission
from forge_agent.eval.mock_llm import BenchmarkMockLLMClient
from forge_agent.eval.tasks import BenchmarkTask, get_tasks
from forge_agent.sandbox import create_sandbox
from forge_agent.skills.loader import SkillRegistry, build_load_skill_tool, default_skill_dirs
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry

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
    max_steps: int = 12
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
        compact_threshold_tokens=120000,
        doom_loop_threshold=6,
        max_steps=12,
    ),
    "compact_guided": EvalStrategyConfig(
        id="compact_guided",
        label="Skills + Compaction",
        description="ReAct enhanced with SKILL.md progressive disclosure, compaction, and doom-loop guardrails.",
        enable_skills=True,
        enable_explorer=False,
        compact_threshold_tokens=16000,
        doom_loop_threshold=3,
        max_steps=12,
    ),
    "full_harness": EvalStrategyConfig(
        id="full_harness",
        label="Full ForgeAgent Harness",
        description="Always-on extensions: Progressive Skills + Read-Only Explorer Subagent + Context Compaction + Guardrails.",
        enable_skills=True,
        enable_explorer=True,
        compact_threshold_tokens=16000,
        doom_loop_threshold=3,
        max_steps=12,
    ),
    "adaptive_harness": EvalStrategyConfig(
        id="adaptive_harness",
        label="Adaptive Complexity Harness",
        description="Data-driven routing: lean direct loop on small repos (<=8 files) to avoid schema overhead; auto-mounts Explorer Subagent & Skills on large multi-module repos.",
        enable_skills=True,
        enable_explorer=True,
        compact_threshold_tokens=16000,
        doom_loop_threshold=3,
        max_steps=12,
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
    cache_hit_rate: float = 0.0
    estimated_cost_usd: float = 0.0
    failure_reason: str = ""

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
    avg_cache_hit_rate: float = 0.0
    total_cost_usd: float = 0.0
    avg_cost_usd: float = 0.0
    failure_breakdown: dict[str, int] = field(default_factory=dict)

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

    def to_dict(self) -> dict[str, Any]:
        return {
            "eval_id": self.eval_id,
            "grading_protocol": "clean-workspace-v1",
            "created_at": self.created_at,
            "provider": self.provider,
            "model": self.model,
            "sandbox_mode": self.sandbox_mode,
            "strategies": self.strategies,
            "task_ids": self.task_ids,
            "aggregates": [a.to_dict() for a in self.aggregates],
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


class EvalRunner:
    """Executes Mini-SWE-Bench tasks across multiple Harness strategies and persists benchmark reports."""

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
    ) -> AgentHarness:
        sandbox = create_sandbox(
            mode=sandbox_mode,
            workspace_root=str(workspace_root),
            docker_image=self.settings.forge_docker_image,
        )
        registry = build_default_registry()
        skills_catalog = ""

        # Adaptive complexity gating: avoid schema/subagent cold-start overhead on tiny repos
        is_complex_repo = (
            strategy.adaptive_file_threshold <= 0
            or count_workspace_files(workspace_root) > strategy.adaptive_file_threshold
        )
        mount_skills = strategy.enable_skills and is_complex_repo
        mount_explorer = strategy.enable_explorer and is_complex_repo

        if mount_skills:
            user_skills_dir = self.settings.resolved_db_path().parent / "skills"
            skill_reg = SkillRegistry(
                default_skill_dirs(
                    workspace_root=workspace_root,
                    extra_dirs=self.settings.parsed_skills_dirs(),
                    user_skills_dir=user_skills_dir,
                )
            )
            if skill_reg.list_skills():
                registry.register(build_load_skill_tool(skill_reg))
                skills_catalog = skill_reg.format_catalog()

        if mount_explorer:
            registry.register(
                build_explorer_subagent_tool(
                    llm=llm,
                    sandbox=sandbox,
                    max_steps=self.settings.forge_subagent_max_steps,
                )
            )

        # Eval runs inside an isolated ephemeral temp workspace -> auto-approve file edits
        hooks = HookEngine(
            [
                SecurityPolicyHook(
                    require_approval_for_edits=False,
                    read_only_tools=registry.read_only_names(),
                )
            ]
        )
        context_mgr = ContextManager(
            tool_output_max_chars=self.settings.forge_tool_output_max_chars,
            compact_threshold_tokens=strategy.compact_threshold_tokens,
            skills_catalog=skills_catalog,
        )
        return AgentHarness(
            llm=llm,
            tools=registry,
            sandbox=sandbox,
            store=store,
            hooks=hooks,
            context_manager=context_mgr,
            approval_manager=ApprovalManager(),
            max_steps=strategy.max_steps,
            max_token_budget=self.settings.forge_max_token_budget,
            doom_loop_threshold=strategy.doom_loop_threshold,
        )

    async def _run_single(
        self,
        task: BenchmarkTask,
        strategy: EvalStrategyConfig,
        provider: str,
        model: str,
        sandbox_mode: str,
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

            llm: LLMClient
            if provider == "mock":
                llm = BenchmarkMockLLMClient(task=task, strategy_id=strategy.id, model=model)
            else:
                llm = self.llm_config.build_client(provider="openai", model=model)

            harness = self._build_strategy_harness(
                strategy=strategy,
                llm=llm,
                workspace_root=ws,
                sandbox_mode=sandbox_mode,
                store=store,
            )

            async def _eval_auto_approve(_req: dict[str, Any]) -> ApprovalResult:
                return ApprovalResult(approved=True, comment="Auto-approved inside isolated eval sandbox")

            run_res = await harness.run(
                session_id=session["id"],
                user_input=(
                    task.prompt + "\nFinal grading uses the original tests and only accepts changes to: "
                    + ", ".join(task.editable_files)
                ),
                inline_approval_resolver=_eval_auto_approve,
            )

            grade = await grade_submission(
                task, ws, sandbox_mode, self.settings.forge_docker_image
            )
            passed = grade.exit_code == 0 and not grade.timed_out
            grader_out = (grade.stdout + ("\n" + grade.stderr if grade.stderr else "")).strip()[:600]

            traces = store.get_traces(session["id"])
            tool_calls = sum(1 for t in traces if t["kind"] in {"tool", "mcp"})
            subagent_calls = sum(1 for t in traces if t["kind"] == "subagent")
            skills_loaded = sum(1 for t in traces if t["kind"] == "skill")
            subagent_tokens = sum(
                int(t.get("prompt_tokens", 0)) for t in traces if t["kind"] == "subagent"
            )
            total_tokens = run_res.total_tokens + subagent_tokens
            prompt_tokens = run_res.prompt_tokens
            cached_tokens = run_res.cached_tokens
            cache_hit_rate = (
                round((cached_tokens / prompt_tokens) * 100.0, 1) if prompt_tokens > 0 else 0.0
            )
            if passed:
                failure_reason = ""
            elif run_res.status == "stuck":
                failure_reason = "stuck_loop"
            elif run_res.status in {"max_steps_exceeded", "budget_exceeded", "failed"}:
                failure_reason = run_res.status
            elif grade.timed_out:
                failure_reason = "grader_timeout"
            elif "SyntaxError" in grader_out or "IndentationError" in grader_out:
                failure_reason = "syntax_error"
            elif any(
                t["kind"] == "tool"
                and t["name"] in {"edit_file", "multi_edit", "apply_patch"}
                and t["status"] == "error"
                for t in traces
            ):
                failure_reason = "patch_error"
            elif not any(
                t["kind"] == "tool"
                and t["name"] in {"write_file", "edit_file", "multi_edit", "apply_patch"}
                and t["status"] == "ok"
                for t in traces
            ):
                failure_reason = "location_error"
            else:
                failure_reason = "tests_failed"

            latency_ms = int((time.perf_counter() - start) * 1000)

            return TaskRunOutcome(
                task_id=task.id,
                title=task.title,
                category=task.category,
                difficulty=task.difficulty,
                strategy_id=strategy.id,
                passed=passed,
                status=run_res.status,
                steps=run_res.steps,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
                tool_calls=tool_calls,
                subagent_calls=subagent_calls,
                skills_loaded=skills_loaded,
                grader_exit_code=grade.exit_code,
                grader_output=grader_out,
                prompt_tokens=prompt_tokens,
                cached_tokens=cached_tokens,
                cache_hit_rate=cache_hit_rate,
                estimated_cost_usd=run_res.estimated_cost_usd,
                failure_reason=failure_reason,
            )

    @staticmethod
    def _aggregate(strategy: EvalStrategyConfig, outcomes: list[TaskRunOutcome]) -> StrategyAggregate:
        n = max(1, len(outcomes))
        passed_count = sum(1 for o in outcomes if o.passed)
        total_tokens = sum(o.total_tokens for o in outcomes)
        total_prompt = sum(o.prompt_tokens for o in outcomes)
        total_cached = sum(o.cached_tokens for o in outcomes)
        avg_cache_hit = (
            round((total_cached / total_prompt) * 100.0, 1) if total_prompt > 0 else 0.0
        )
        total_cost = round(sum(o.estimated_cost_usd for o in outcomes), 6)
        failures: dict[str, int] = {}
        for o in outcomes:
            if not o.passed and o.failure_reason:
                failures[o.failure_reason] = failures.get(o.failure_reason, 0) + 1
        return StrategyAggregate(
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
            total_cost_usd=total_cost,
            avg_cost_usd=round(total_cost / n, 6),
            failure_breakdown=failures,
        )

    async def run_benchmark(
        self,
        *,
        strategy_ids: list[str] | None = None,
        task_ids: list[str] | None = None,
        provider: str | None = None,
        model: str | None = None,
        sandbox_mode: str = "local",
        max_concurrency: int = 3,
        on_progress: ProgressCallback | None = None,
        eval_id: str | None = None,
    ) -> EvalRunSummary:
        chosen_strategies: list[EvalStrategyConfig] = []
        for sid in strategy_ids or ["baseline_react", "full_harness"]:
            if sid not in EVAL_STRATEGIES:
                raise ValueError(f"Unknown strategy '{sid}'. Available: {', '.join(EVAL_STRATEGIES)}")
            chosen_strategies.append(EVAL_STRATEGIES[sid])

        tasks = get_tasks(task_ids)
        if not tasks:
            raise ValueError("No benchmark tasks matched the requested task_ids.")

        chosen_provider = provider or self.llm_config.provider
        chosen_model = model or (
            "mock-eval-v1" if chosen_provider == "mock" else self.llm_config.model
        )
        eid = eval_id or f"eval_{uuid.uuid4().hex[:10]}"
        concurrency = max(1, min(8, int(max_concurrency)))

        async def _emit(ev: str, payload: dict[str, Any]) -> None:
            if on_progress is not None:
                await on_progress(ev, payload)

        total_units = len(chosen_strategies) * len(tasks)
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

        for strat in chosen_strategies:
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
                            "task_id": task_item.id,
                            "title": task_item.title,
                            "completed": cur_done,
                            "total": total_units,
                        },
                    )
                    outcome = await self._run_single(
                        task=task_item,
                        strategy=strat,
                        provider=chosen_provider,
                        model=chosen_model,
                        sandbox_mode=sandbox_mode,
                    )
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
            agg = self._aggregate(strat, strat_outcomes)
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
        )
        self.save_summary(summary)
        await _emit("eval_completed", {"eval_id": eid, "summary": summary.to_dict()})
        return summary

    def save_summary(self, summary: EvalRunSummary) -> Path:
        path = self.eval_dir / f"{summary.eval_id}.json"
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
