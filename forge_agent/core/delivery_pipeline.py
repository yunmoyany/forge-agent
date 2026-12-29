"""v0.59 Review-Driven Self-Heal Pipeline (`ReviewSelfHealPipeline`).

Closes the loop between read-only automated code review (`ReviewerSubagent`) and targeted
remediation (`WorkerSubagent`):
  Review current diff -> if blocking findings exist, dispatch focused Worker fix (+ optional verify_cmd)
  -> Re-review updated diff -> converge to `approve` (or halt deterministically at `max_fix_rounds`).
"""

from __future__ import annotations

import asyncio
import re
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.core.hooks import HookAction, SecurityPolicyHook, parse_shell_command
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
from forge_agent.sandbox.base import SAFE_GIT_GLOBAL_FLAGS, SandboxBackend
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import ToolContext

_QUOTED_INTERPRETER_EVAL_RE = re.compile(
    r"""^\s*["']?(?:[^"'\s]*[\\/])?(?:python(?:3(?:\.\d+)?)?|py|node|ruby|perl|php|bash|sh|zsh|pwsh|powershell)(?:\.exe)?["']?"""
    r"""\s+(?:.*\s)?(?:-c|-e|--eval|-Command|-EncodedCommand|-enc)\b""",
    re.IGNORECASE,
)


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
    worker_error: str = ""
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
            "worker_error": self.worker_error,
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
    fatal_error: str = ""

    @property
    def estimated_cost_usd(self) -> float:
        return self.total_cost_usd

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
            "fatal_error": self.fatal_error,
        }

    def render_markdown(self) -> str:
        status = "ERROR" if self.fatal_error else ("CONVERGED" if self.converged else "NOT_CONVERGED")
        lines = [
            f"[Review Self-Heal {self.pipeline_id} | {status} | "
            f"{self.initial_verdict} -> {self.final_verdict} | rounds={len(self.rounds)} | "
            f"tokens={self.total_tokens}]",
        ]
        if self.fatal_error:
            lines.append(f"  Fatal error: {redact_text(self.fatal_error)[:240]}")
        for r in self.rounds:
            fix_note = f" | fix={r.fix_status}" if r.fix_status else ""
            ver_note = (
                f" | verify={'PASS' if r.verify_passed else 'FAIL'}"
                if r.verify_passed is not None
                else ""
            )
            err_note = f" | worker_error={redact_text(r.worker_error)[:120]}" if r.worker_error else ""
            lines.append(
                f"  - Round {r.round_num}: verdict={r.verdict} blocking={r.blocking_count} "
                f"diff={r.diff_hash or 'none'}{fix_note}{ver_note}{err_note}"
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
        allow_container_secrets: bool = False,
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
        self.allow_container_secrets = bool(allow_container_secrets)

    async def run(
        self,
        *,
        workspace_root: Path | None = None,
        instructions: str = "",
        focus_paths: list[str] | None = None,
        max_fix_rounds: int = 2,
        verify_cmd: str = "",
        base: str = "",
        session_id: str = "",
        run_id: str = "",
    ) -> ReviewFixPipelineReport:
        from forge_agent.core.ci_gate import collect_ci_git_diff, validate_git_ref

        t0 = time.perf_counter()
        pipeline_id = f"heal_{uuid.uuid4().hex[:10]}"
        eff_run_id = run_id or pipeline_id
        bounded_fix_rounds = max(0, min(3, int(max_fix_rounds)))
        clean_base = validate_git_ref(base)

        if workspace_root is not None:
            ws = Path(workspace_root).resolve()
            if clean_base and not ws.is_dir():
                raise ValueError(f"Workspace directory does not exist: '{ws}'")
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

        merged_deny_dirs: list[Path] = list(self.deny_data_dirs)
        if self.store is not None and getattr(self.store, "db_path", None) is not None:
            db_parent = Path(self.store.db_path).parent
            if db_parent not in merged_deny_dirs:
                merged_deny_dirs.append(db_parent)
        eff_deny_dirs = tuple(merged_deny_dirs)

        def _snapshot_baseline_sha() -> str:
            def _git_quick(args: list[str]) -> tuple[int, str, str]:
                try:
                    proc = subprocess.run(
                        ["git", *SAFE_GIT_GLOBAL_FLAGS, *args],
                        cwd=str(ws),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=10.0,
                    )
                    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
                except (OSError, subprocess.SubprocessError) as exc:
                    return 1, "", str(exc)

            if not ws.is_dir():
                return ""
            if clean_base:
                rc_chk, base_sha, err_chk = _git_quick(["rev-parse", "--verify", f"{clean_base}^{{commit}}"])
                if rc_chk != 0:
                    raise ValueError(
                        f"Git base ref '{clean_base}' could not be resolved in '{ws}': {err_chk or 'unknown ref'}"
                    )
                rc_mb, mb_sha, _ = _git_quick(["merge-base", clean_base, "HEAD"])
                if rc_mb == 0 and mb_sha:
                    return mb_sha
                return base_sha
            rc_head, head_sha, _ = _git_quick(["rev-parse", "--verify", "HEAD"])
            return head_sha if (rc_head == 0 and head_sha) else ""

        baseline_sha = await asyncio.to_thread(_snapshot_baseline_sha)

        async def _collect_round_diff() -> tuple[str, list[str]]:
            if baseline_sha:
                return await asyncio.to_thread(
                    collect_ci_git_diff, ws, base=baseline_sha, focus_paths=focus_paths
                )
            return await asyncio.to_thread(
                collect_workspace_git_diff, ws, focus_paths=focus_paths
            )

        reviewer = ReviewerSubagent(
            llm=self.reviewer_llm,
            sandbox=active_sandbox,
            max_steps=self.review_max_steps,
            store=self.store,
            permission_store=self.permission_store,
            permission_mode=self.permission_mode,
            deny_data_dirs=eff_deny_dirs,
            allow_container_secrets=self.allow_container_secrets,
        )

        rounds: list[ReviewFixRound] = []
        total_tokens = 0
        total_cost_usd = 0.0
        final_report: ReviewReport | None = None
        converged = False
        fatal_error = ""
        fix_attempts = 0
        clean_verify = (verify_cmd or "").strip()
        last_verify_passed: bool | None = None
        last_verify_note = ""
        is_windows_local = bool(active_sandbox.mode == "local" and sys.platform == "win32")
        verify_policy = SecurityPolicyHook(
            require_approval_for_edits=True,
            permission_mode=self.permission_mode,
            permission_store=self.permission_store,
            deny_data_dirs=eff_deny_dirs,
            is_windows=is_windows_local,
            allow_container_secrets=self.allow_container_secrets,
            workspace_root=ws,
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
            policy_blocked = False
            if vdecision.action == HookAction.DENY:
                policy_blocked = True
            elif vdecision.action == HookAction.REQUIRE_APPROVAL:
                # `ReviewSelfHealPipeline` is an explicitly user-invoked non-interactive auto-fix job with no
                # HITL prompt loop. `strict` blocks all unapproved commands; `default`/`auto` still execute ordinary
                # test commands (e.g. quoted `python -m pytest -q`) while blocking high-risk shell operations.
                if self.permission_mode == "strict":
                    policy_blocked = True
                elif self.permission_mode in {"auto", "default"}:
                    parsed_vcmd = parse_shell_command(clean_verify, is_windows=is_windows_local)
                    has_high_risk = (
                        parsed_vcmd.has_redirection
                        or parsed_vcmd.has_substitution
                        or any(p.search(clean_verify) for p in SecurityPolicyHook.AUTO_HIGH_RISK_PATTERNS)
                    )
                    if not has_high_risk:
                        for clause in parsed_vcmd.clauses:
                            stripped_clause = clause.lstrip().lstrip('"\'')
                            if (
                                any(p.search(clause) for p in SecurityPolicyHook.AUTO_HIGH_RISK_PATTERNS)
                                or any(p.search(stripped_clause) for p in SecurityPolicyHook.AUTO_HIGH_RISK_PATTERNS)
                                or _QUOTED_INTERPRETER_EVAL_RE.search(clause)
                            ):
                                has_high_risk = True
                                break
                    if has_high_risk:
                        policy_blocked = True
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

            round_diff, round_changed_files = await _collect_round_diff()
            eff_focus = list(dict.fromkeys(list(focus_paths or []) + list(round_changed_files)))
            if not round_diff.strip():
                rev = ReviewReport(
                    review_id=f"rev_{uuid.uuid4().hex[:10]}",
                    verdict="comment",
                    summary="No code changes detected to review.",
                    findings=[],
                    diff_hash="",
                    files_reviewed=eff_focus,
                    model=str(getattr(self.reviewer_llm, "model", "") or ""),
                )
                reviewer._persist(rev, session_id=session_id, run_id=eff_run_id)
            else:
                rev = await reviewer.review(
                    diff_text=round_diff,
                    focus_paths=eff_focus,
                    instructions=rev_instructions,
                    session_id=session_id,
                    run_id=eff_run_id,
                )

            final_report = rev
            round_tokens = rev.total_tokens
            round_cost = float(rev.estimated_cost_usd or 0.0)
            total_tokens += round_tokens
            total_cost_usd += round_cost
            review_valid = bool(
                getattr(rev, "structured_valid", True)
                and not getattr(rev, "incomplete_reason", "")
            )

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

            # Empty diff:
            # - On round 1 (`fix_attempts == 0`): if clean_verify is set, run it and converge iff it passes;
            #   otherwise converge cleanly (consistent with `forge ci review` exit 0 on empty diff).
            # - After a fix attempt (`fix_attempts > 0`): worker reverted changes back to baseline — verify & converge!
            if not rev.diff_hash:
                if clean_verify and last_verify_passed is None:
                    entry.verify_passed, entry.verify_output = await _execute_verify_cmd()
                    last_verify_passed = entry.verify_passed
                    last_verify_note = entry.verify_output
                if fix_attempts > 0:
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
                    if clean_verify:
                        converged = bool(last_verify_passed is True)
                        entry.summary = (
                            "No code changes detected and verification passed."
                            if converged
                            else "No code changes detected, but verification command failed."
                        )
                    else:
                        converged = True
                entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)
                rounds.append(entry)
                break

            # If a verify_cmd was requested and has not yet been checked, run it before allowing convergence
            # so a clean-looking review cannot falsely pass while deterministic tests fail.
            if (
                clean_verify
                and last_verify_passed is None
                and review_valid
                and rev.blocking_count == 0
                and rev.verdict != "request_changes"
            ):
                entry.verify_passed, entry.verify_output = await _execute_verify_cmd()
                last_verify_passed = entry.verify_passed
                last_verify_note = entry.verify_output

            # Never converge when an explicit verify_cmd has failed and remains unpassed.
            verify_still_failing = bool(clean_verify and last_verify_passed is False)

            # Never converge on non-empty diff when review output was unparsed/truncated (`not review_valid`).
            # Converged: approved with zero blocking issues and passing verification!
            if review_valid and rev.verdict == "approve" and rev.blocking_count == 0 and not verify_still_failing:
                entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)
                rounds.append(entry)
                converged = True
                break

            # Non-blocking comment verdict without blocking findings also needs no code mutation.
            if review_valid and rev.blocking_count == 0 and rev.verdict != "request_changes" and not verify_still_failing:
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
            # Non-interactive pipeline worker authorization: `default` (the session default) must not turn every
            # write_file/pytest call into an unresolvable REQUIRE_APPROVAL inside the worker loop. In `default`/`auto`
            # we run bounded `auto` worker rules, which STILL enforce user `permission_store` DENY rules, secret
            # paths, `deny_data_dirs` and `AUTO_HIGH_RISK_PATTERNS`. `strict` and `turbo` pass through unchanged.
            worker_permission_mode = (
                self.permission_mode if self.permission_mode in {"strict", "turbo"} else "auto"
            )
            worker = WorkerSubagent(
                llm=self.worker_llm,
                sandbox=active_sandbox,
                max_steps=self.worker_max_steps,
                store=self.store,
                permission_store=self.permission_store,
                permission_mode=worker_permission_mode,
                deny_data_dirs=eff_deny_dirs,
                allow_container_secrets=self.allow_container_secrets,
            )
            parent_ctx = ToolContext(
                workspace_root=ws,
                sandbox=active_sandbox,
                session_id=session_id,
                run_id=eff_run_id,
                step=round_num,
                record_usage=_record_worker_usage if (self.store is not None and session_id) else None,
            )
            worker_exc_failed = False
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
                worker_exc_failed = True
                err_msg = redact_text(f"Worker fix failed: {exc}")[:1000]
                entry.fix_status = "failed"
                entry.worker_error = err_msg
                fatal_error = err_msg

            if worker_exc_failed:
                entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)
                rounds.append(entry)
                break

            if clean_verify:
                entry.verify_passed, entry.verify_output = await _execute_verify_cmd()
                last_verify_passed = entry.verify_passed
                last_verify_note = entry.verify_output

            after_diff, _ = await _collect_round_diff()
            after_hash = compute_diff_hash(after_diff)
            entry.latency_ms = int((time.perf_counter() - r_t0) * 1000)

            if after_hash == rev.diff_hash and not entry.files_modified:
                entry.fix_status = "no_change"
                if (
                    review_valid
                    and rev.blocking_count == 0
                    and rev.verdict != "request_changes"
                    and last_verify_passed is True
                ):
                    converged = True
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
            fatal_error=fatal_error,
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
                        status="error" if fatal_error else ("ok" if converged else "blocked"),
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
                            "fatal_error": fatal_error,
                        },
                    )
            except Exception:
                pass

        return pipeline_report
