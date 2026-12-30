"""v0.56 Multi-Worker Parallel DAG Orchestrator (`delegate_workers_parallel`).

Dispatches 2-6 isolated Git Worktree `WorkerSubagent` tasks concurrently according to a validated
dependency DAG (`depends_on`), captures v0.54 `worker_handoff` records for every modified branch,
detects cross-worker file overlaps before adoption, and optionally runs `ReviewerSubagent`
automated code review gates across every produced handoff.
"""

from __future__ import annotations

import asyncio
import hashlib
import posixpath
import re
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.llm import LLMClient
from forge_agent.core.post_hooks import PostToolHookRunner
from forge_agent.core.redaction import redact_text
from forge_agent.core.reviewer import ReviewReport, ReviewerSubagent
from forge_agent.core.subagent import WorkerSubagent
from forge_agent.sandbox.base import SandboxBackend
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult

_WORKTREE_REL_PREFIX_RE = re.compile(
    r"^(?:\./)*\.forge/worktrees/[^/]+/(.+)$",
    re.IGNORECASE if sys.platform == "win32" else 0,
)


def _normalize_worktree_slug(raw: str, *, max_len: int = 49) -> str:
    """Normalize and deterministically bound a worktree branch/dir slug to <= 49 chars."""
    src = (raw or "").strip()
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", src.lower()).strip("-_")
    if not cleaned or not cleaned[0].isalnum():
        digest = hashlib.sha1((src or "worker").encode("utf-8", errors="replace")).hexdigest()[:8]
        cleaned = f"w-{digest}" if not cleaned else f"w-{cleaned}"
    if len(cleaned) <= max_len:
        return cleaned
    digest = hashlib.sha1(src.encode("utf-8", errors="replace")).hexdigest()[:8]
    prefix_len = max(1, max_len - 1 - len(digest))
    prefix = cleaned[:prefix_len].rstrip("-_")
    if not prefix or not prefix[0].isalnum():
        prefix = "w"
    return f"{prefix}-{digest}"


@dataclass(slots=True)
class ParallelWorkerTask:
    id: str
    task: str
    focus_paths: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    branch_name: str = ""
    require_verification: bool = False


@dataclass(slots=True)
class ParallelWorkerOutcome:
    task_id: str
    status: str  # "reported" | "verified" | "failed" | "skipped_upstream_failed" | "error"
    subagent_id: str = ""
    worktree_path: str = ""
    worktree_branch: str = ""
    base_commit: str = ""
    handoff_id: str = ""
    files_modified: list[str] = field(default_factory=list)
    report: str = ""
    steps: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    latency_ms: int = 0
    review: dict[str, Any] | None = None
    handoff: dict[str, Any] | None = None
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "status": self.status,
            "subagent_id": self.subagent_id,
            "worktree_path": self.worktree_path,
            "worktree_branch": self.worktree_branch,
            "base_commit": self.base_commit,
            "handoff_id": self.handoff_id,
            "files_modified": list(self.files_modified),
            "report": self.report,
            "steps": self.steps,
            "total_tokens": self.total_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
            "latency_ms": self.latency_ms,
            "review": self.review,
            "error": self.error,
        }


@dataclass(slots=True)
class ParallelOrchestrationReport:
    batch_id: str
    outcomes: list[ParallelWorkerOutcome] = field(default_factory=list)
    overlapping_paths: dict[str, list[str]] = field(default_factory=dict)
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    wall_latency_ms: int = 0

    @property
    def succeeded_count(self) -> int:
        return sum(1 for o in self.outcomes if o.status in {"reported", "verified"})

    @property
    def all_succeeded(self) -> bool:
        return bool(self.outcomes) and self.succeeded_count == len(self.outcomes)

    @property
    def has_blocking_reviews(self) -> bool:
        for o in self.outcomes:
            if not isinstance(o.review, dict):
                continue
            if (
                "error" in o.review
                or int(o.review.get("blocking_count") or 0) > 0
                or str(o.review.get("verdict") or "").strip().lower() == "request_changes"
                or not o.review.get("structured_valid", True)
                or bool(o.review.get("incomplete_reason"))
            ):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "total_tasks": len(self.outcomes),
            "succeeded_count": self.succeeded_count,
            "all_succeeded": self.all_succeeded,
            "overlapping_paths": {k: list(v) for k, v in self.overlapping_paths.items()},
            "has_overlaps": bool(self.overlapping_paths),
            "has_blocking_reviews": self.has_blocking_reviews,
            "total_tokens": self.total_tokens,
            "total_cost_usd": round(self.total_cost_usd, 6),
            "wall_latency_ms": self.wall_latency_ms,
            "outcomes": [o.to_dict() for o in self.outcomes],
        }

    def render_markdown(self) -> str:
        lines = [
            f"[Parallel Workers {self.batch_id} | succeeded={self.succeeded_count}/{len(self.outcomes)} | "
            f"overlaps={len(self.overlapping_paths)} | tokens={self.total_tokens} | wall={self.wall_latency_ms}ms]"
        ]
        if self.overlapping_paths:
            lines.append("WARNING — Cross-worker overlapping files (adopt carefully or inspect conflicts):")
            for path, tids in sorted(self.overlapping_paths.items()):
                lines.append(f"  * {path}: touched by {', '.join(tids)}")
        for o in self.outcomes:
            hoff = f" handoff={o.handoff_id}" if o.handoff_id else ""
            rev_str = ""
            if isinstance(o.review, dict):
                if o.review.get("error"):
                    rev_str = " review=ERROR"
                else:
                    rev_str = f" review={o.review.get('verdict')} (blocking={o.review.get('blocking_count', 0)})"
            files = ", ".join(o.files_modified) if o.files_modified else "none"
            lines.append(f"- [{o.task_id}] status={o.status} files=[{files}]{hoff}{rev_str}")
            if o.error:
                lines.append(f"    error: {o.error[:240]}")
            elif o.report:
                snippet = " ".join(o.report.split())[:240]
                lines.append(f"    summary: {snippet}")
            if isinstance(o.review, dict):
                if o.review.get("error"):
                    lines.append(f"    review_error: {str(o.review['error'])[:240]}")
                elif o.review.get("summary"):
                    lines.append(f"    review_summary: {str(o.review['summary'])[:240]}")
        return "\n".join(lines)


def validate_worker_dag(tasks: list[ParallelWorkerTask]) -> list[list[ParallelWorkerTask]]:
    """Validate task IDs, dependencies, and acyclicity; return topological execution waves."""
    if not tasks:
        raise ValueError("At least 1 worker task is required.")
    if len(tasks) > 6:
        raise ValueError("At most 6 parallel worker tasks are allowed per batch.")

    by_id: dict[str, ParallelWorkerTask] = {}
    seen_id_slugs: dict[str, str] = {}
    seen_branch_slugs: dict[str, str] = {}
    for t in tasks:
        tid = (t.id or "").strip()
        if not tid:
            raise ValueError("Every parallel worker task must have a non-empty 'id'.")
        if tid in by_id:
            raise ValueError(f"Duplicate parallel worker task id '{tid}'.")
        if not (t.task or "").strip():
            raise ValueError(f"Parallel worker task '{tid}' has an empty 'task' description.")
        id_slug = _normalize_worktree_slug(tid, max_len=32)
        if id_slug in seen_id_slugs:
            raise ValueError(
                f"Duplicate normalized task slug '{id_slug}' for tasks '{seen_id_slugs[id_slug]}' and '{tid}'."
            )
        seen_id_slugs[id_slug] = tid
        clean_branch = (t.branch_name or "").strip()
        if clean_branch:
            b_slug = _normalize_worktree_slug(clean_branch, max_len=49)
            if b_slug in seen_branch_slugs:
                raise ValueError(
                    f"Duplicate normalized worktree branch slug '{b_slug}' for tasks '{seen_branch_slugs[b_slug]}' and '{tid}'."
                )
            seen_branch_slugs[b_slug] = tid
        t.id = tid
        t.depends_on = list(dict.fromkeys(str(d).strip() for d in (t.depends_on or []) if str(d or "").strip()))
        by_id[tid] = t

    indegree: dict[str, int] = {tid: 0 for tid in by_id}
    dependents: dict[str, list[str]] = {tid: [] for tid in by_id}
    for tid, t in by_id.items():
        for dep in t.depends_on:
            dep_clean = dep.strip()
            if dep_clean == tid:
                raise ValueError(f"Task '{tid}' cannot depend on itself.")
            if dep_clean not in by_id:
                raise ValueError(f"Task '{tid}' depends on unknown task '{dep_clean}'.")
            indegree[tid] += 1
            dependents[dep_clean].append(tid)

    waves: list[list[ParallelWorkerTask]] = []
    ready = [by_id[tid] for tid, deg in indegree.items() if deg == 0]
    visited = 0
    while ready:
        waves.append(ready)
        visited += len(ready)
        next_ready: list[ParallelWorkerTask] = []
        for cur in ready:
            for nxt in dependents[cur.id]:
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    next_ready.append(by_id[nxt])
        ready = next_ready

    if visited != len(by_id):
        raise ValueError("Dependency cycle detected in parallel worker DAG.")
    return waves


def _canonicalize_worker_path(raw_path: str, *, worktree_path: str = "") -> str:
    norm = str(raw_path or "").strip().replace("\\", "/")
    if not norm:
        return ""
    is_win = sys.platform == "win32"
    if worktree_path:
        wt_candidates: list[str] = [str(worktree_path).strip().replace("\\", "/").rstrip("/")]
        try:
            wt_res = Path(worktree_path).resolve().as_posix().rstrip("/")
            if wt_res and wt_res not in wt_candidates:
                wt_candidates.append(wt_res)
        except OSError:
            pass
        for wt_pref in wt_candidates:
            if not wt_pref:
                continue
            head = wt_pref + "/"
            if is_win:
                if norm.lower().startswith(head.lower()):
                    norm = norm[len(head) :]
                    break
            else:
                if norm.startswith(head):
                    norm = norm[len(head) :]
                    break
    m = _WORKTREE_REL_PREFIX_RE.match(norm)
    if m:
        norm = m.group(1)
    while norm.startswith("./"):
        norm = norm[2:]
    norm = re.sub(r"/+", "/", norm)
    if not norm or norm == ".":
        return ""
    norm = posixpath.normpath(norm)
    if norm in {"", "."}:
        return ""
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def detect_overlapping_paths(outcomes: list[ParallelWorkerOutcome]) -> dict[str, list[str]]:
    """Identify any workspace-relative file paths modified by 2 or more parallel workers."""
    touch_map: dict[str, list[str]] = {}
    display_by_key: dict[str, str] = {}
    is_win = sys.platform == "win32"
    for o in outcomes:
        raw_paths: list[str] = list(o.files_modified or [])
        hoff = getattr(o, "handoff", None)
        if isinstance(hoff, dict):
            raw_paths.extend(str(p) for p in (hoff.get("changed_paths") or []) if p)
        for rel in raw_paths:
            norm = _canonicalize_worker_path(rel, worktree_path=o.worktree_path)
            if not norm:
                continue
            cmp_key = norm.lower() if is_win else norm
            display_by_key.setdefault(cmp_key, norm)
            lst = touch_map.setdefault(cmp_key, [])
            if o.task_id not in lst:
                lst.append(o.task_id)
    return {display_by_key[k]: tids for k, tids in touch_map.items() if len(tids) >= 2}


class ParallelWorkerOrchestrator:
    """Executes a validated DAG of isolated Git Worktree WorkerSubagents with optional auto-review."""

    def __init__(
        self,
        *,
        llm: LLMClient,
        sandbox: SandboxBackend,
        reviewer_llm: LLMClient | None = None,
        store: SessionStore | None = None,
        post_hooks: PostToolHookRunner | None = None,
        max_steps: int = 20,
        max_concurrency: int = 3,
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
        self.reviewer_llm = reviewer_llm or llm
        self.sandbox = sandbox
        self.store = store
        self.post_hooks = post_hooks
        self.permission_store = permission_store
        self.deny_data_dirs = tuple(Path(p) for p in (deny_data_dirs or ()))
        self.allow_container_secrets = bool(allow_container_secrets)
        self.lsp_manager = lsp_manager
        self.max_steps = max_steps
        self.max_concurrency = max(1, min(6, int(max_concurrency)))
        self.tool_output_max_chars = tool_output_max_chars
        self.doom_loop_threshold = doom_loop_threshold
        self.compact_threshold_tokens = compact_threshold_tokens
        self.compact_threshold_ratio = compact_threshold_ratio

    async def run_batch(
        self,
        tasks: list[ParallelWorkerTask],
        *,
        parent_ctx: ToolContext | None = None,
        session_id: str = "",
        run_id: str = "",
        auto_review: bool = False,
    ) -> ParallelOrchestrationReport:
        t0 = time.perf_counter()
        batch_id = f"pbatch_{uuid.uuid4().hex[:8]}"
        waves = validate_worker_dag(tasks)
        sem = asyncio.Semaphore(self.max_concurrency)

        eff_session_id = (parent_ctx.session_id if parent_ctx else "") or session_id
        eff_run_id = (parent_ctx.run_id if parent_ctx else "") or run_id or batch_id

        def _record_worker_usage(rec: dict[str, Any]) -> None:
            if self.store is None or not eff_session_id:
                return
            try:
                self.store.add_trace(
                    session_id=eff_session_id,
                    run_id=eff_run_id,
                    step=0,
                    kind="llm",
                    name=str(rec.get("model") or "worker"),
                    status="ok",
                    latency_ms=int(rec.get("latency_ms") or 0),
                    prompt_tokens=int(rec.get("prompt_tokens") or 0),
                    completion_tokens=int(rec.get("completion_tokens") or 0),
                    metadata=rec,
                )
            except Exception:
                pass

        can_record = self.store is not None and bool(eff_session_id)
        if parent_ctx is None and eff_session_id:
            parent_ctx = ToolContext(
                workspace_root=Path(self.sandbox.workspace_root).resolve(),
                sandbox=self.sandbox,
                session_id=eff_session_id,
                run_id=eff_run_id,
                record_usage=_record_worker_usage if can_record else None,
                deny_data_dirs=self.deny_data_dirs,
                allow_container_secrets=self.allow_container_secrets,
                lsp_manager=self.lsp_manager,
            )
        elif parent_ctx is not None and parent_ctx.record_usage is None and can_record:
            from dataclasses import replace as _dc_replace

            parent_ctx = _dc_replace(parent_ctx, record_usage=_record_worker_usage)

        outcomes_by_id: dict[str, ParallelWorkerOutcome] = {}
        effective_lsp_manager = (
            self.lsp_manager
            if self.lsp_manager is not None
            else getattr(parent_ctx, "lsp_manager", None)
        )

        async def _run_one(item: ParallelWorkerTask) -> ParallelWorkerOutcome:
            # Skip if any upstream dependency failed
            failed_deps = [
                dep
                for dep in item.depends_on
                if dep in outcomes_by_id
                and outcomes_by_id[dep].status not in {"reported", "verified"}
            ]
            if failed_deps:
                return ParallelWorkerOutcome(
                    task_id=item.id,
                    status="skipped_upstream_failed",
                    error=f"Skipped because upstream task(s) failed: {', '.join(failed_deps)}",
                )

            prompt = item.task.strip()
            if item.depends_on:
                dep_notes = []
                for dep in item.depends_on:
                    prev = outcomes_by_id.get(dep)
                    if prev is not None:
                        dep_notes.append(
                            f"- Upstream '{dep}' ({prev.status}, modified={prev.files_modified}): "
                            + " ".join(prev.report.split())[:300]
                        )
                if dep_notes:
                    prompt = (
                        f"{prompt}\n\n[Upstream Completed Tasks Context]\n"
                        + "\n".join(dep_notes)
                    )

            async with sem:
                worker = WorkerSubagent(
                    llm=self.llm,
                    sandbox=self.sandbox,
                    max_steps=self.max_steps,
                    max_token_budget=None,
                    tool_output_max_chars=self.tool_output_max_chars,
                    doom_loop_threshold=self.doom_loop_threshold,
                    compact_threshold_tokens=self.compact_threshold_tokens,
                    compact_threshold_ratio=self.compact_threshold_ratio,
                    store=self.store,
                    permission_store=self.permission_store,
                    deny_data_dirs=self.deny_data_dirs,
                    allow_container_secrets=self.allow_container_secrets,
                    lsp_manager=effective_lsp_manager,
                )
                raw_branch = item.branch_name.strip() or f"{batch_id}-{item.id}"
                branch = _normalize_worktree_slug(raw_branch, max_len=49)
                try:
                    res = await worker.execute_task(
                        task=prompt,
                        focus_paths=item.focus_paths,
                        use_worktree=True,
                        branch_name=branch,
                        parent_ctx=parent_ctx,
                        verifier=self.post_hooks if item.require_verification else None,
                    )
                    return ParallelWorkerOutcome(
                        task_id=item.id,
                        status=res.status,
                        subagent_id=res.subagent_id,
                        worktree_path=res.worktree_path,
                        worktree_branch=res.worktree_branch,
                        base_commit=res.base_commit,
                        handoff_id=res.handoff_id,
                        files_modified=list(res.files_modified),
                        report=res.report,
                        steps=res.steps,
                        total_tokens=res.total_tokens,
                        estimated_cost_usd=res.estimated_cost_usd,
                        latency_ms=res.latency_ms,
                    )
                except Exception as exc:
                    return ParallelWorkerOutcome(
                        task_id=item.id,
                        status="error",
                        error=redact_text(f"{type(exc).__name__}: {exc}"),
                    )

        for wave in waves:
            wave_results = await asyncio.gather(*(_run_one(item) for item in wave))
            for out in wave_results:
                outcomes_by_id[out.task_id] = out

        ordered = [outcomes_by_id[t.id] for t in tasks]
        handoffs_by_id: dict[str, dict[str, Any]] = {}
        if self.store is not None:
            for o in ordered:
                if o.handoff_id:
                    try:
                        hoff = self.store.get_worker_handoff(o.handoff_id)
                        if isinstance(hoff, dict):
                            handoffs_by_id[o.handoff_id] = hoff
                            o.handoff = {
                                "id": hoff.get("id", o.handoff_id),
                                "changed_paths": list(hoff.get("changed_paths") or []),
                            }
                    except Exception:
                        pass

        overlaps = detect_overlapping_paths(ordered)

        total_tokens = sum(o.total_tokens for o in ordered)
        total_cost = sum(o.estimated_cost_usd for o in ordered)

        # Optional automated ReviewerSubagent audit across all produced handoffs (runs in parallel!)
        if auto_review and self.store is not None:
            async def _review_outcome(o: ParallelWorkerOutcome) -> tuple[ParallelWorkerOutcome, ReviewReport | None]:
                try:
                    if not o.handoff_id:
                        return o, None
                    hoff = handoffs_by_id.get(o.handoff_id) or (
                        self.store.get_worker_handoff(o.handoff_id) if self.store else None
                    )
                    if hoff is None or not str(hoff.get("patch_text") or "").strip():
                        return o, None
                    wt_dir = Path(o.worktree_path) if o.worktree_path else None
                    rev_sandbox: SandboxBackend = (
                        LocalSandbox(wt_dir)
                        if (wt_dir is not None and wt_dir.is_dir())
                        else self.sandbox
                    )
                    reviewer = ReviewerSubagent(
                        llm=self.reviewer_llm,
                        sandbox=rev_sandbox,
                        max_steps=5,
                        tool_output_max_chars=min(24_000, self.tool_output_max_chars),
                        store=self.store,
                        permission_store=self.permission_store,
                        deny_data_dirs=self.deny_data_dirs,
                        allow_container_secrets=self.allow_container_secrets,
                        lsp_manager=effective_lsp_manager,
                    )
                    async with sem:
                        rep = await reviewer.review(
                            diff_text=str(hoff.get("patch_text") or ""),
                            focus_paths=list(hoff.get("changed_paths") or []),
                            instructions=f"Subtask '{o.task_id}': {hoff.get('task_prompt', '')}",
                            handoff_id=o.handoff_id,
                            session_id=eff_session_id,
                            run_id=eff_run_id,
                            parent_ctx=parent_ctx,
                        )
                        return o, rep
                except Exception as exc:
                    o.review = {"error": redact_text(f"{type(exc).__name__}: {exc}")}
                    return o, None

            reviewed_pairs = await asyncio.gather(*(_review_outcome(o) for o in ordered))
            for o, rep in reviewed_pairs:
                if rep is not None:
                    o.review = rep.to_dict()
                    total_tokens += rep.total_tokens
                    total_cost += rep.estimated_cost_usd

        return ParallelOrchestrationReport(
            batch_id=batch_id,
            outcomes=ordered,
            overlapping_paths=overlaps,
            total_tokens=total_tokens,
            total_cost_usd=round(total_cost, 6),
            wall_latency_ms=int((time.perf_counter() - t0) * 1000),
        )


def build_parallel_workers_tool(
    *,
    llm: LLMClient,
    sandbox: SandboxBackend,
    reviewer_llm: LLMClient | None = None,
    store: SessionStore | None = None,
    post_hooks: PostToolHookRunner | None = None,
    max_steps: int = 20,
    max_concurrency: int = 3,
    tool_output_max_chars: int = 30_000,
    doom_loop_threshold: int = 3,
    compact_threshold_tokens: int | None = None,
    compact_threshold_ratio: float = 0.60,
    permission_store: Any = None,
    deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    allow_container_secrets: bool = False,
    lsp_manager: Any = None,
) -> Tool:
    """Expose `delegate_workers_parallel` for multi-worker isolated Git Worktree DAG execution."""
    orchestrator = ParallelWorkerOrchestrator(
        llm=llm,
        reviewer_llm=reviewer_llm,
        sandbox=sandbox,
        store=store,
        post_hooks=post_hooks,
        max_steps=max_steps,
        max_concurrency=max_concurrency,
        tool_output_max_chars=tool_output_max_chars,
        doom_loop_threshold=doom_loop_threshold,
        compact_threshold_tokens=compact_threshold_tokens,
        compact_threshold_ratio=compact_threshold_ratio,
        permission_store=permission_store,
        deny_data_dirs=deny_data_dirs,
        allow_container_secrets=allow_container_secrets,
        lsp_manager=lsp_manager,
    )

    async def _run_parallel(args: dict[str, Any], ctx: ToolContext) -> ToolExecutionResult:
        raw_tasks = args.get("tasks")
        if not isinstance(raw_tasks, list) or not raw_tasks:
            return ToolExecutionResult("Error: non-empty 'tasks' array is required.", is_error=True)

        parsed_tasks: list[ParallelWorkerTask] = []
        for idx, item in enumerate(raw_tasks, start=1):
            if not isinstance(item, dict):
                return ToolExecutionResult(f"Error: tasks[{idx - 1}] must be an object.", is_error=True)
            tid = str(item.get("id") or f"w{idx}").strip()
            spec = str(item.get("task") or "").strip()
            fp = item.get("focus_paths") or []
            deps = item.get("depends_on") or []
            parsed_tasks.append(
                ParallelWorkerTask(
                    id=tid,
                    task=spec,
                    focus_paths=[str(p) for p in fp] if isinstance(fp, list) else [],
                    depends_on=[str(d) for d in deps] if isinstance(deps, list) else [],
                    branch_name=str(item.get("branch_name") or "").strip(),
                    require_verification=bool(item.get("require_verification", False)),
                )
            )

        auto_review = bool(args.get("auto_review", False))
        if getattr(ctx, "lsp_manager", None) is not None:
            orchestrator.lsp_manager = ctx.lsp_manager
        try:
            report = await orchestrator.run_batch(
                parsed_tasks,
                parent_ctx=ctx,
                auto_review=auto_review,
            )
        except ValueError as exc:
            return ToolExecutionResult(f"Error: {exc}", is_error=True)

        return ToolExecutionResult(
            output=report.render_markdown(),
            is_error=not report.all_succeeded,
            metadata=report.to_dict(),
        )

    return Tool(
        name="delegate_workers_parallel",
        description=(
            "Dispatch 2-6 independent or DAG-ordered coding subtasks in parallel across isolated Git Worktrees. "
            "Captures reviewable handoffs without touching the main working tree, detects cross-worker file overlaps, "
            "and optionally runs automated read-only AI code review on every handoff (`auto_review=true`)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "tasks": {
                    "type": "array",
                    "description": "Ordered list of worker subtasks (max 6) with unique IDs and optional depends_on DAG edges.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string", "description": "Unique short subtask identifier (e.g. 'auth', 'billing')."},
                            "task": {"type": "string", "description": "Self-contained engineering subtask specification."},
                            "focus_paths": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Target files/directories owned by this worker (keep disjoint across parallel workers).",
                            },
                            "depends_on": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Optional upstream task IDs that must complete before this worker starts.",
                            },
                            "branch_name": {"type": "string", "description": "Optional Git branch suffix."},
                            "require_verification": {
                                "type": "boolean",
                                "description": "Run configured Stop verification hooks inside this worker's worktree.",
                            },
                        },
                        "required": ["id", "task"],
                    },
                },
                "auto_review": {
                    "type": "boolean",
                    "description": "Automatically run the read-only ReviewerSubagent on every produced handoff (default false).",
                },
            },
            "required": ["tasks"],
        },
        handler=_run_parallel,
        read_only=False,
    )
