"""v0.59 Review-Driven Self-Heal Pipeline (`ReviewSelfHealPipeline`).

Closes the loop between read-only automated code review (`ReviewerSubagent`) and targeted
remediation (`WorkerSubagent`):
  Review current diff -> if blocking findings exist, dispatch focused Worker fix (+ optional verify_cmd)
  -> Re-review updated diff -> converge to `approve` (or halt deterministically at `max_fix_rounds`).
"""

from __future__ import annotations

import asyncio
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import LLMClient
from forge_agent.core.redaction import redact_text
from forge_agent.core.reviewer import (
    ReviewFinding,
    ReviewReport,
    ReviewerSubagent,
    collect_workspace_git_diff,
    compute_diff_hash,
)
from forge_agent.core.subagent import WorkerSubagent
from forge_agent.sandbox.base import SandboxBackend
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import ToolContext


@dataclass(slots=True)
class ReviewFixRound:
    round_num: int
    review_id: str
    verdict: str
    blocking_count: int
    fix_status: str = ""  # "" | "fixed" | "failed" | "no_change" | "max_rounds_reached"
    files_modified: list[str] = field(default_factory=list)
    tokens: int = 0
    cost_usd: float = 0.0
    diff_hash: str = ""
    summary: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    verify_passed: bool | None = None
    verify_output: str = ""
    latency_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "round_num": self.round_num,
            "review_id": self.review_id,
            "verdict": self.verdict,
            "blocking_count": self.blocking_count,
            "fix_status": self.fix_status,
            "files_modified": list(self.files_modified),
            "tokens": self.tokens,
            "cost_usd": round(self.cost_usd, 6),
            "diff_hash": self.diff_hash,
            "summary": self.summary,
            "findings": list(self.findings),
            "verify_passed": self.verify_passed,
            "verify_output": self.verify_output,
            "latency_ms": self.latency_ms,
        }


@dataclass(slots=True)
class ReviewFixPipelineReport:
    initial_verdict: str
    final_verdict: str
    rounds: list[ReviewFixRound] = field(default_factory=list)
    converged: bool = False
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    pipeline_id: str = ""
    wall_latency_ms: int = 0
    final_review: dict[str, Any] | None = None

    @property
    def final_blocking_count(self) -> int:
        if not self.rounds:
            return 0
        return self.rounds[-1].blocking_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "pipeline_id": self.pipeline_id,
            "initial_verdict": self.initial_verdict,
            "final_verdict": self.final_verdict,
            "final_blocking_count": self.final_blocking_count,
            "converged": self.converged,
            "round_count": len(self.rounds),
            "rounds": [r.to_dict() for r in self.rounds],
            "total_tokens": self.total_tokens,
            "total_cost_usd": round(self.total_cost_usd, 6),
            "wall_latency_ms": self.wall_latency_ms,
            "final_review": self.final_review,
        }

    def render_markdown(self) -> str:
        status = "CONVERGED" if self.converged else "NOT_CONVERGED"
        lines = [
            f"[Review Self-Heal {self.pipeline_id} | {status} | "
            f"{self.initial_verdict} -> {self.final_verdict} | rounds={len(self.rounds)} | "
            f"tokens={self.total_tokens}]",
        ]
        for r in self.rounds:
            fix_note = f" | fix={r.fix_status}" if r.fix_status else ""
            ver_note = (
                f" | verify={'PASS' if r.verify_passed else 'FAIL'}"
                if r.verify_passed is not None
                else ""
            )
            lines.append(
                f"  - Round {r.round_num}: verdict={r.verdict} blocking={r.blocking_count} "
                f"diff={r.diff_hash or 'none'}{fix_note}{ver_note}"
            )
        return "\n".join(lines)


def _format_fix_prompt(
    report: ReviewReport,
    *,
    instructions: str = "",
    verify_cmd: str = "",
    round_num: int = 1,
) -> str:
    blocking: list[ReviewFinding] = [
        f for f in report.findings if f.severity in {"critical", "high"}
    ]
    actionable = blocking or list(report.findings)
    parts = [
        f"Automated Code Review (Round {round_num}) rejected the current uncommitted diff "
        f"(verdict={report.verdict}, blocking={report.blocking_count}).",
        f"Reviewer summary: {report.summary}",
        "",
        "Fix EVERY blocking finding listed below directly in the workspace without introducing new bugs "
        "or unrelated refactors:",
    ]
    if actionable:
        for idx, f in enumerate(actionable, start=1):
            loc = f"{f.file}:{f.line}" if f.line else f.file
            sug = f"\n   Suggested fix: {f.suggestion}" if f.suggestion else ""
            parts.append(
                f"{idx}. [{f.severity.upper()}][{f.category}] {loc}: {f.message}{sug}"
            )
    else:
        parts.append("- Address the reviewer summary concerns completely and cleanly.")

    if instructions.strip():
        parts.extend(["", f"Original review/task context:\n{instructions.strip()}"])

    if verify_cmd.strip():
        parts.extend(
            [
                "",
                f"After applying the fix, run this exact verification command via `run_bash` and ensure it exits 0:\n"
                f"`{verify_cmd.strip()}`",
            ]
        )
    parts.extend(
        [
            "",
            "Keep changes minimal, handle edge cases cleanly, do not weaken or delete existing tests, "
            "and summarize the exact files modified when done.",
        ]
    )
    return "\n".join(parts)


class ReviewSelfHealPipeline:
    """Bounded Review -> Auto-Fix -> Re-Review convergence pipeline."""

    def __init__(
        self,
        llm: LLMClient,
        sandbox: SandboxBackend | None = None,
        *,
        reviewer_llm: LLMClient | None = None,
        worker_llm: LLMClient | None = None,
        store: SessionStore | None = None,
        review_max_steps: int = 6,
        worker_max_steps: int = 10,
        permission_store: Any = None,
        permission_mode: str | None = None,
        deny_data_dirs: tuple[Path, ...] | list[Path] | None = None,
    ) -> None:
        self.llm = llm
        self.reviewer_llm = reviewer_llm or llm
        self.worker_llm = worker_llm or llm
        self.sandbox = sandbox
        self.store = store
        self.review_max_steps = max(2, min(10, int(review_max_steps)))
        self.worker_max_steps = max(2, min(15, int(worker_max_steps)))
        self.permission_store = permission_store
        self.permission_mode = (permission_mode or "auto").strip().lower() or "auto"
        self.deny_data_dirs = tuple(Path(d) for d in (deny_data_dirs or ()))

    async def run(
        self,
        *,
        workspace_root: Path | None = None,
        instructions: str = "",
        focus_paths: list[str] | None = None,
        max_fix_rounds: int = 2,
        verify_cmd: str = "",
        session_id: str = "",
        run_id: str = "",
    ) -> ReviewFixPipelineReport:
        t0 = time.perf_counter()
        pipeline_id = f"heal_{uuid.uuid4().hex[:10]}"
        eff_run_id = run_id or pipeline_id
        bounded_fix_rounds = max(0, min(3, int(max_fix_rounds)))

        if workspace_root is not None:
            ws = Path(workspace_root).resolve()
            active_sandbox: SandboxBackend = (
                self.sandbox
                if (self.sandbox is not None and Path(self.sandbox.workspace_root).resolve() == ws)
                else LocalSandbox(ws)
            )
        elif self.sandbox is not None:
            active_sandbox = self.sandbox
            ws = Path(self.sandbox.workspace_root).resolve()
        else:
            raise ValueError("Either workspace_root or sandbox must be provided.")

        reviewer = ReviewerSubagent(
            llm=self.reviewer_llm,
            sandbox=active_sandbox,
            max_steps=self.review_max_steps,
            store=self.store,
            permission_store=self.permission_store,
            deny_data_dirs=self.deny_data_dirs,
        )

        rounds: list[ReviewFixRound] = []
        total_tokens = 0
        total_cost_usd = 0.0
        final_report: ReviewReport | None = None
        converged = False
        fix_attempts = 0
        clean_verify = (verify_cmd or "").strip()
        last_verify_passed: bool | None = None
        last_verify_note = ""
        verify_policy = SecurityPolicyHook(
            require_approval_for_edits=True,
            permission_mode=self.permission_mode,
            permission_store=self.permission_store,
            deny_data_dirs=self.deny_data_dirs,
            is_windows=bool(active_sandbox.mode == "local" and sys.platform == "win32"),
        )

        def _record_worker_usage(rec: dict[str, Any]) -> None:
            if self.store is None or not session_id:
                return
            try:
                self.store.add_trace(
                    session_id=session_id,
                    run_id=eff_run_id,
                    step=len(rounds) + 1,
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

        async def _execute_verify_cmd() -> tuple[bool, str]:
            vdecision = verify_policy.evaluate("run_bash", {"command": clean_verify})
            policy_blocked = vdecision.action == HookAction.DENY or (
                vdecision.action == HookAction.REQUIRE_APPROVAL and self.permission_mode == "strict"
            )
            if policy_blocked:
                return (
                    False,
                    redact_text(
                        f"Verification command blocked by security policy ({vdecision.action.value}): {vdecision.reason}"
                    )[:1200],
                )
            try:
                cmd_res = await active_sandbox.run_command(clean_verify, timeout=90)
                ok = cmd_res.exit_code == 0 and not getattr(cmd_res, "timed_out", False)
                combined_out = "\n".join(
                    part for part in (cmd_res.stdout.strip(), cmd_res.stderr.strip()) if part
                )
                return ok, redact_text(combined_out)[:1200]
            except Exception as exc:
                return False, redact_text(f"Verification error: {exc}")[:1000]

        for round_num in range(1, bounded_fix_rounds + 2):
            r_t0 = time.perf_counter()
            rev_instructions = instructions
            if last_verify_passed is False and clean_verify:
                rev_instructions = (
                    (instructions + "\n\n") if instructions else ""
                ) + (
                    f"Previous verification command `{clean_verify}` FAILED. Review the diff critically; "
                    f"do not approve until the verification failure is fixed. Output:\n{last_verify_note[:800]}"
                )
            rev = await reviewer.review(
                focus_paths=focus_paths,
                instructions=rev_instructions,
                session_id=session_id,
                run_id=eff_run_id,
            )
            final_report = rev
            round_tokens = rev.total_tokens
            round_cost = float(rev.estimated_cost_usd or 0.0)
            total_tokens += round_tokens
            total_cost_usd += round_cost

            entry = ReviewFixRound(
                round_num=round_num,
                review_id=rev.review_id,
                verdict=rev.verdict,
                blocking_count=rev.blocking_count,
                diff_hash=rev.diff_hash,
                summary=rev.summary,
                findings=[f.to_dict() for f in rev.findings],
                tokens=round_tokens,
                cost_usd=round_cost,
            )

            # Empty diff: on round 1 there is nothing to heal; after a fix attempt (`fix_attempts > 0`),
            # an empty diff means the worker cleanly reverted the buggy change back to HEAD — verify and converge!
            if not rev.diff_hash:
                if fix_attempts > 0:
                    if clean_verify and last_verify_passed is None:
                        entry.verify_passed, entry.verify_output = await _execute_verify_cmd()
                        last_verify_passed = entry.verify_passed
                        last_verify_note = entry.verify_output
                    if not (clean_verify and last_verify_passed is False):
                        entry.verdict = "approve"
                        entry.summary = (
                            "Working tree diff is clean after autofix and verification passed."
                            if clean_verify
                            else "Working tree diff is clean after autofix."
                        )
                        converged = True
                    else:
                        converged = False
                else:
                    converged = rev.verdict == "approve"
                entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)
                rounds.append(entry)
                break

            # If a verify_cmd was requested and has not yet been checked, run it before allowing convergence
            # so a clean-looking review cannot falsely pass while deterministic tests fail.
            if (
                clean_verify
                and last_verify_passed is None
                and rev.blocking_count == 0
                and rev.verdict != "request_changes"
            ):
                entry.verify_passed, entry.verify_output = await _execute_verify_cmd()
                last_verify_passed = entry.verify_passed
                last_verify_note = entry.verify_output

            # Never converge when an explicit verify_cmd has failed and remains unpassed.
            verify_still_failing = bool(clean_verify and last_verify_passed is False)

            # Converged: approved with zero blocking issues and passing verification!
            if rev.verdict == "approve" and rev.blocking_count == 0 and not verify_still_failing:
                entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)
                rounds.append(entry)
                converged = True
                break

            # Non-blocking comment verdict without blocking findings also needs no code mutation.
            if rev.blocking_count == 0 and rev.verdict != "request_changes" and not verify_still_failing:
                entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)
                rounds.append(entry)
                converged = True
                break

            # Check hard fix-round cap before spending more tokens.
            if fix_attempts >= bounded_fix_rounds:
                entry.fix_status = "max_rounds_reached"
                entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)
                rounds.append(entry)
                break

            fix_attempts += 1
            fix_prompt = _format_fix_prompt(
                rev,
                instructions=instructions,
                verify_cmd=clean_verify,
                round_num=round_num,
            )
            if verify_still_failing:
                fix_prompt += (
                    f"\n\n[Previous Verification Failure]\n`{clean_verify}` failed with output:\n"
                    f"{last_verify_note[:1200]}\nFix the underlying defect so the verification command passes."
                )
            fix_focus = list(
                dict.fromkeys(
                    [
                        f.file
                        for f in rev.findings
                        if f.file and f.file != "(diff)"
                    ]
                    + list(rev.files_reviewed)
                    + list(focus_paths or [])
                )
            )
            worker = WorkerSubagent(
                llm=self.worker_llm,
                sandbox=active_sandbox,
                max_steps=self.worker_max_steps,
                store=self.store,
                permission_store=self.permission_store,
                deny_data_dirs=self.deny_data_dirs,
            )
            parent_ctx = ToolContext(
                workspace_root=ws,
                sandbox=active_sandbox,
                session_id=session_id,
                run_id=eff_run_id,
                step=round_num,
                record_usage=_record_worker_usage if (self.store is not None and session_id) else None,
            )
            try:
                wrk_res = await worker.execute_task(
                    task=fix_prompt,
                    focus_paths=fix_focus,
                    use_worktree=False,
                    parent_ctx=parent_ctx,
                )
                entry.files_modified = list(wrk_res.files_modified)
                entry.tokens += wrk_res.total_tokens
                entry.cost_usd += float(wrk_res.estimated_cost_usd or 0.0)
                total_tokens += wrk_res.total_tokens
                total_cost_usd += float(wrk_res.estimated_cost_usd or 0.0)
                entry.fix_status = "fixed" if wrk_res.status in {"reported", "verified"} else "failed"
            except Exception as exc:
                entry.fix_status = "failed"
                entry.verify_output = redact_text(f"Worker fix failed: {exc}")[:1000]

            if clean_verify:
                entry.verify_passed, entry.verify_output = await _execute_verify_cmd()
                last_verify_passed = entry.verify_passed
                last_verify_note = entry.verify_output

            after_diff, _ = await asyncio.to_thread(collect_workspace_git_diff, ws)
            after_hash = compute_diff_hash(after_diff)
            entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)

            if after_hash == rev.diff_hash and not entry.files_modified:
                entry.fix_status = "no_change"
                rounds.append(entry)
                break

            rounds.append(entry)

        initial_verdict = rounds[0].verdict if rounds else "comment"
        final_verdict = rounds[-1].verdict if rounds else "comment"
        wall_ms = int((time.perf_counter() - t0) * 1000)

        pipeline_report = ReviewFixPipelineReport(
            pipeline_id=pipeline_id,
            initial_verdict=initial_verdict,
            final_verdict=final_verdict,
            rounds=rounds,
            converged=converged,
            total_tokens=total_tokens,
            total_cost_usd=round(total_cost_usd, 6),
            wall_latency_ms=wall_ms,
            final_review=final_report.to_dict() if final_report is not None else None,
        )

        if self.store is not None and session_id:
            try:
                if self.store.get_session(session_id) is not None:
                    self.store.add_trace(
                        session_id=session_id,
                        run_id=eff_run_id,
                        step=len(rounds),
                        kind="pipeline",
                        name="review_self_heal",
                        status="ok" if converged else "blocked",
                        latency_ms=wall_ms,
                        prompt_tokens=0,
                        completion_tokens=0,
                        metadata={
                            "pipeline_id": pipeline_id,
                            "initial_verdict": initial_verdict,
                            "final_verdict": final_verdict,
                            "converged": converged,
                            "rounds": len(rounds),
                            "total_tokens": total_tokens,
                            "total_cost_usd": round(total_cost_usd, 6),
                        },
                    )
            except Exception:
                pass

        return pipeline_report
