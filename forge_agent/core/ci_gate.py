"""v0.62 Headless CI / GitHub PR Automated Review & Self-Heal Gate (`forge ci review/autofix`).

Provides deterministic, zero-prompt CI gate execution:
  - Safe base-ref Git diff collection (guarded with `--no-pager --no-optional-locks -c core.fsmonitor=false`
    and `--no-ext-diff --no-textconv`)
  - Severity threshold gating (`critical | high | medium | low | none`) -> exit code `0` (pass) / `2` (blocked)
  - GitHub PR Comment friendly Markdown + machine-readable JSON output (always redacted via `redact_text`)
"""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from forge_agent.core.delivery_pipeline import ReviewFixPipelineReport, ReviewSelfHealPipeline
from forge_agent.core.hooks import matches_denied_secret_path
from forge_agent.core.permissions import PermissionRuleStore
from forge_agent.core.redaction import redact_text
from forge_agent.core.reviewer import (
    ReviewFinding,
    ReviewReport,
    ReviewerSubagent,
    _extract_changed_files_from_diff,
    collect_workspace_git_diff,
    compute_diff_hash,
)
from forge_agent.sandbox.base import (
    SAFE_GIT_DIFF_FLAGS,
    SAFE_GIT_GLOBAL_FLAGS,
    SandboxBackend,
    resolve_safe_path,
)
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore

CI_EXIT_PASS = 0
CI_EXIT_ERROR = 1
CI_EXIT_BLOCKED = 2

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}
VALID_FAIL_ON_LEVELS: tuple[str, ...] = ("critical", "high", "medium", "low", "none")
VALID_OUTPUT_FORMATS: tuple[str, ...] = ("markdown", "json")
_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@^~:-]{1,200}$")


def validate_git_ref(ref: str) -> str:
    """Validate a git base ref to prevent option/flag injection."""
    clean = (ref or "").strip()
    if not clean:
        return ""
    if clean.startswith("-") or ".." in clean or not _SAFE_GIT_REF_RE.match(clean):
        raise ValueError(
            f"Invalid git base ref '{clean}'. Use a branch, tag, or commit ref without leading '-' or '..'."
        )
    return clean


def _run_safe_git(ws: Path, args: list[str], *, timeout: float = 15.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", *SAFE_GIT_GLOBAL_FLAGS, *args],
            cwd=str(ws),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def collect_ci_git_diff(
    workspace_root: Path,
    *,
    base: str = "",
    max_chars: int = 80_000,
) -> tuple[str, list[str]]:
    """Collect redacted unified diff against `base` ref (branch/PR) or uncommitted workspace diff.

    When `base` is provided, resolves `git merge-base <base> HEAD` (falling back to `<base>`) so PR branches
    include both committed branch changes and any local working-tree modifications without noise from newer
    commits on the base branch.
    """
    ws = Path(workspace_root).resolve()
    clean_base = validate_git_ref(base)
    if not clean_base:
        raw_diff, files = collect_workspace_git_diff(ws, max_chars=max_chars)
        return redact_text(raw_diff), files

    rc_check, _, err_check = _run_safe_git(ws, ["rev-parse", "--verify", f"{clean_base}^{{commit}}"])
    if rc_check != 0:
        raise ValueError(
            f"Git base ref '{clean_base}' could not be resolved in '{ws}': {err_check.strip() or 'unknown ref'}"
        )

    chunks: list[str] = []
    changed_files: list[str] = []

    # Use merge-base against HEAD when available (matches GitHub PR `base...HEAD` plus local edits).
    rc_mb, mb_out, _ = _run_safe_git(ws, ["merge-base", clean_base, "HEAD"])
    compare_ref = mb_out.strip() if (rc_mb == 0 and mb_out.strip()) else clean_base

    rc_diff, diff_out, _ = _run_safe_git(
        ws, ["diff", *SAFE_GIT_DIFF_FLAGS, "--no-color", compare_ref]
    )
    if rc_diff == 0 and diff_out.strip():
        chunks.append(diff_out)
    else:
        rc_d2, diff_head, _ = _run_safe_git(
            ws, ["diff", *SAFE_GIT_DIFF_FLAGS, "--no-color", f"{clean_base}...HEAD"]
        )
        if rc_d2 == 0 and diff_head.strip():
            chunks.append(diff_head)

    # Also include safe, small untracked text files if present.
    rc_u, untracked_raw, _ = _run_safe_git(ws, ["ls-files", "--others", "--exclude-standard"])
    if rc_u == 0 and untracked_raw.strip():
        for rel in [ln.strip() for ln in untracked_raw.splitlines() if ln.strip()][:12]:
            if rel.startswith(".forge/") or rel.endswith(
                (".db", ".sqlite", ".pyc", ".png", ".jpg", ".zip")
            ):
                continue
            try:
                fp = resolve_safe_path(ws, rel)
            except (PermissionError, OSError):
                continue
            if fp.is_symlink() or matches_denied_secret_path(rel, resolved_path=fp):
                continue
            try:
                if not fp.is_file() or fp.stat().st_size > 32_000:
                    continue
                body = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            added_lines = "\n".join(f"+{ln}" for ln in body.splitlines())
            chunks.append(
                f"diff --git a/{rel} b/{rel}\nnew file\n--- /dev/null\n+++ b/{rel}\n"
                f"@@ -0,0 +1,{len(body.splitlines())} @@\n{added_lines}\n"
            )
            if rel not in changed_files:
                changed_files.append(rel)

    full_diff = redact_text("\n".join(chunks).strip())
    for p in _extract_changed_files_from_diff(full_diff):
        if p not in changed_files:
            changed_files.append(p)
    if len(full_diff) > max_chars:
        omitted = len(full_diff) - max_chars
        full_diff = full_diff[:max_chars] + f"\n\n... [diff truncated, {omitted} chars omitted]"
    return full_diff, changed_files


def evaluate_ci_fail_gate(
    report: ReviewReport,
    *,
    fail_on: str = "high",
) -> tuple[bool, list[ReviewFinding]]:
    """Return `(passed, matching_findings)` for a `--fail-on` severity threshold."""
    lvl = (fail_on or "high").strip().lower()
    if lvl not in VALID_FAIL_ON_LEVELS:
        raise ValueError(
            f"Invalid --fail-on level '{fail_on}'. Expected one of: {', '.join(VALID_FAIL_ON_LEVELS)}"
        )
    if lvl == "none":
        return True, []
    min_rank = _SEVERITY_RANK[lvl]
    matched = [f for f in report.findings if _SEVERITY_RANK.get(f.severity, 0) >= min_rank]
    return len(matched) == 0, matched


def _md_cell(text: str) -> str:
    return redact_text(str(text or "")).replace("|", "\\|").replace("\r\n", " ").replace("\n", " ").strip()


def build_ci_review_payload(
    report: ReviewReport,
    *,
    base: str = "",
    fail_on: str = "high",
) -> dict[str, Any]:
    """Build redacted, machine-readable JSON payload for `forge ci review`."""
    passed, matched = evaluate_ci_fail_gate(report, fail_on=fail_on)
    exit_code = CI_EXIT_PASS if passed else CI_EXIT_BLOCKED
    review_dict = report.to_dict()
    review_dict["summary"] = redact_text(str(review_dict.get("summary") or ""))
    for f in review_dict.get("findings") or []:
        if isinstance(f, dict):
            f["message"] = redact_text(str(f.get("message") or ""))
            f["suggestion"] = redact_text(str(f.get("suggestion") or ""))
    return {
        "command": "ci review",
        "passed": passed,
        "exit_code": exit_code,
        "fail_on": fail_on.lower(),
        "base": base,
        "diff_hash": report.diff_hash,
        "matching_findings_count": len(matched),
        "review": review_dict,
    }


def render_ci_review_markdown(
    report: ReviewReport,
    *,
    base: str = "",
    fail_on: str = "high",
) -> str:
    """Render GitHub PR Comment friendly Markdown for `forge ci review`."""
    passed, matched = evaluate_ci_fail_gate(report, fail_on=fail_on)
    status_label = "PASS" if passed else "BLOCKED"
    verdict_badge = {
        "approve": "APPROVE",
        "request_changes": "REQUEST_CHANGES",
        "comment": "COMMENT",
    }.get(report.verdict, report.verdict.upper())
    scope_desc = f"`{base}...HEAD`" if base else "uncommitted workspace diff"
    lines = [
        f"## ForgeAgent CI Code Review — {status_label}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Status | **{status_label}** (verdict: `{verdict_badge}`) |",
        f"| Gate | `--fail-on {fail_on.lower()}` (matched: {len(matched)} / total: {len(report.findings)}) |",
        f"| Scope | {scope_desc} (`diff_hash={report.diff_hash or 'none'}`) |",
        f"| Files Reviewed | {len(report.files_reviewed)} |",
        f"| Usage | model=`{report.model or 'n/a'}` · tokens={report.total_tokens} · est=${report.estimated_cost_usd:.4f} |",
        "",
        "### Summary",
        redact_text(report.summary or "(no summary)"),
    ]
    if report.findings:
        lines.extend(
            [
                "",
                "### Findings",
                "| Severity | Category | Location | Details |",
                "| --- | --- | --- | --- |",
            ]
        )
        for f in report.findings:
            loc = f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"
            detail = _md_cell(f.message)
            if f.suggestion:
                detail += f" — **Fix:** {_md_cell(f.suggestion)}"
            lines.append(
                f"| `{f.severity.upper()}` | `{f.category}` | {loc} | {detail} |"
            )
    else:
        lines.extend(["", "_No findings reported._"])
    return "\n".join(lines).strip() + "\n"


def build_ci_autofix_payload(
    report: ReviewFixPipelineReport,
    *,
    verify_cmd: str = "",
    max_fix_rounds: int = 2,
) -> dict[str, Any]:
    """Build redacted, machine-readable JSON payload for `forge ci autofix`."""
    passed = bool(report.converged)
    exit_code = CI_EXIT_PASS if passed else CI_EXIT_BLOCKED
    pipe_dict = report.to_dict()
    for r in pipe_dict.get("rounds") or []:
        if isinstance(r, dict):
            r["summary"] = redact_text(str(r.get("summary") or ""))
            r["verify_output"] = redact_text(str(r.get("verify_output") or ""))
    return {
        "command": "ci autofix",
        "passed": passed,
        "exit_code": exit_code,
        "verify_cmd": verify_cmd,
        "max_fix_rounds": max_fix_rounds,
        "pipeline": pipe_dict,
    }


def render_ci_autofix_markdown(
    report: ReviewFixPipelineReport,
    *,
    verify_cmd: str = "",
) -> str:
    """Render GitHub Actions / PR friendly Markdown for `forge ci autofix`."""
    status_label = "CONVERGED" if report.converged else "BLOCKED"
    lines = [
        f"## ForgeAgent CI Autofix — {status_label}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Status | **{status_label}** (`{report.initial_verdict}` -> `{report.final_verdict}`) |",
        f"| Rounds | {len(report.rounds)} |",
        f"| Final Blocking | {report.final_blocking_count} |",
        f"| Verify Command | `{_md_cell(verify_cmd) or 'none'}` |",
        f"| Usage | tokens={report.total_tokens} · est=${report.estimated_cost_usd:.4f} · {report.wall_latency_ms}ms |",
        "",
        "### Round History",
        "| Round | Verdict | Blocking | Fix Status | Verify | Files Modified |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in report.rounds:
        ver_str = "PASS" if r.verify_passed is True else ("FAIL" if r.verify_passed is False else "n/a")
        files_str = ", ".join(f"`{p}`" for p in r.files_modified[:6]) or "-"
        lines.append(
            f"| {r.round_num} | `{r.verdict}` | {r.blocking_count} | `{r.fix_status or '-'}` | `{ver_str}` | {files_str} |"
        )
    return "\n".join(lines).strip() + "\n"


@dataclass(slots=True)
class CIGateOutcome:
    exit_code: int
    passed: bool
    rendered: str
    payload: dict[str, Any]


async def run_ci_review(
    *,
    workspace_root: Path,
    llm: Any,
    sandbox: SandboxBackend | None = None,
    store: SessionStore | None = None,
    permission_store: PermissionRuleStore | None = None,
    deny_data_dirs: tuple[Path, ...] | None = None,
    base: str = "",
    fail_on: str = "high",
    output_format: str = "markdown",
    max_steps: int = 6,
    focus_paths: list[str] | None = None,
    instructions: str = "",
) -> CIGateOutcome:
    """Execute headless `forge ci review` and return structured outcome with CI exit code."""
    fmt = (output_format or "markdown").strip().lower()
    if fmt not in VALID_OUTPUT_FORMATS:
        raise ValueError(
            f"Invalid --format '{output_format}'. Expected one of: {', '.join(VALID_OUTPUT_FORMATS)}"
        )
    lvl = (fail_on or "high").strip().lower()
    if lvl not in VALID_FAIL_ON_LEVELS:
        raise ValueError(
            f"Invalid --fail-on '{fail_on}'. Expected one of: {', '.join(VALID_FAIL_ON_LEVELS)}"
        )

    ws = Path(workspace_root).resolve()
    diff_text, changed_files = await asyncio.to_thread(collect_ci_git_diff, ws, base=base)
    eff_focus = list(focus_paths or changed_files)
    active_sandbox = sandbox or LocalSandbox(ws)

    if not diff_text.strip():
        report = ReviewReport(
            review_id=f"rev_{uuid.uuid4().hex[:10]}",
            verdict="comment",
            summary="No code changes detected to review.",
            findings=[],
            diff_hash="",
            files_reviewed=[],
            model=getattr(llm, "model", ""),
        )
    else:
        reviewer = ReviewerSubagent(
            llm=llm,
            sandbox=active_sandbox,
            max_steps=max_steps,
            store=store,
            permission_store=permission_store,
            deny_data_dirs=deny_data_dirs,
        )
        report = await reviewer.review(
            diff_text=diff_text,
            focus_paths=eff_focus,
            instructions=instructions,
            run_id=f"ci_rev_{uuid.uuid4().hex[:8]}",
        )

    payload = build_ci_review_payload(report, base=base, fail_on=lvl)
    rendered = (
        json.dumps(payload, ensure_ascii=False, indent=2)
        if fmt == "json"
        else render_ci_review_markdown(report, base=base, fail_on=lvl)
    )
    return CIGateOutcome(
        exit_code=int(payload["exit_code"]),
        passed=bool(payload["passed"]),
        rendered=rendered,
        payload=payload,
    )


async def run_ci_autofix(
    *,
    workspace_root: Path,
    reviewer_llm: Any,
    worker_llm: Any | None = None,
    sandbox: SandboxBackend | None = None,
    store: SessionStore | None = None,
    permission_store: PermissionRuleStore | None = None,
    deny_data_dirs: tuple[Path, ...] | None = None,
    verify_cmd: str = "",
    max_fix_rounds: int = 2,
    review_max_steps: int = 6,
    worker_max_steps: int = 12,
    permission_mode: str = "auto",
    output_format: str = "markdown",
    focus_paths: list[str] | None = None,
    instructions: str = "",
) -> CIGateOutcome:
    """Execute headless `forge ci autofix` via `ReviewSelfHealPipeline` and return CI gate outcome."""
    fmt = (output_format or "markdown").strip().lower()
    if fmt not in VALID_OUTPUT_FORMATS:
        raise ValueError(
            f"Invalid --format '{output_format}'. Expected one of: {', '.join(VALID_OUTPUT_FORMATS)}"
        )

    ws = Path(workspace_root).resolve()
    active_sandbox = sandbox or LocalSandbox(ws)
    eff_worker_llm = worker_llm or reviewer_llm
    pipeline = ReviewSelfHealPipeline(
        llm=eff_worker_llm,
        sandbox=active_sandbox,
        reviewer_llm=reviewer_llm,
        worker_llm=eff_worker_llm,
        store=store,
        permission_store=permission_store,
        deny_data_dirs=deny_data_dirs,
        permission_mode=permission_mode,
        review_max_steps=review_max_steps,
        worker_max_steps=worker_max_steps,
    )
    pipe_report = await pipeline.run(
        workspace_root=ws,
        focus_paths=focus_paths,
        instructions=instructions,
        verify_cmd=verify_cmd,
        max_fix_rounds=max_fix_rounds,
        run_id=f"ci_fix_{uuid.uuid4().hex[:8]}",
    )
    payload = build_ci_autofix_payload(
        pipe_report, verify_cmd=verify_cmd, max_fix_rounds=max_fix_rounds
    )
    rendered = (
        json.dumps(payload, ensure_ascii=False, indent=2)
        if fmt == "json"
        else render_ci_autofix_markdown(pipe_report, verify_cmd=verify_cmd)
    )
    return CIGateOutcome(
        exit_code=int(payload["exit_code"]),
        passed=bool(payload["passed"]),
        rendered=rendered,
        payload=payload,
    )
