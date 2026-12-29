"""Interrupted-Run Crash Recovery Auditor & Duplicate-Execution Prevention (v0.55 R3).

Audits sessions whose process exited abruptly mid-run across three critical interruption points:
  1. `awaiting_approval` — interrupted while blocked on HITL approval (`approval_required`).
     Old approvals are durably expired and rejected with 409 if replayed; tool never ran.
  2. `after_file_write` — interrupted after a mutating file tool wrote to disk (with or without
     the follow-up tool message / post-hook completing). File checkpoints are verified live on disk.
  3. `after_test_result` — interrupted after a test command (`run_bash`) or `Stop` verification
     hook returned results, before final answer synthesis / run completion.

Produces:
  - `completed_actions`: verified actions already finished before crash (do NOT repeat)
  - `uncertain_actions`: in-flight / unconfirmed / expired items to inspect before acting
  - `expired_approvals`: durable old approval records now invalidated
  - `preserved_drafts` & `queued_prompts`: user input preserved without auto-execution
  - `fact_aware_tool_notes`: exact per-`tool_call_id` placeholders for `sanitize_tool_call_history`
  - `protected_writes`: map of `rel_path -> checkpoint_info` to block duplicate re-writes on recovery
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from forge_agent.core.checkpoints import file_version
from forge_agent.core.redaction import redact_text

if TYPE_CHECKING:
    from forge_agent.storage.store import SessionStore

_FILE_WRITE_TOOLS = {"write_file", "edit_file", "multi_edit", "apply_patch"}
_EXIT_CODE_RE = re.compile(r"\bexit_code=(-?\d+)")
_APPLY_PATCH_HEADER_RE = re.compile(
    r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$"
)
_SYNTHETIC_USER_NAMES = frozenset(
    {
        "scoped_rules",
        "stuck_guard",
        "step_budget_guard",
        "failure_reflexion",
        "mode_switch",
        "stop_gate",
        "continuation",
        "context_compaction",
    }
)
_SYNTHETIC_USER_PREFIXES = (
    "[Scoped Rules Activated]",
    "[Scoped Rules Applied]",
    "[Stuck Guard]",
    "[Step Budget Guard]",
    "[Failure Reflexion Guard]",
    "[Mode Switch]",
    "[Execution Mode Update]",
    "[Active Task Checklist]",
    "[Stop Completion Gate Blocked",
    "Output limit reached. Continue exactly where you stopped",
)

_DELIVERABLE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_:/])"
    r"(?P<path>"
    r"(?:/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z0-9]{1,10})"
    r"|(?:(?:\./)?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]{1,10})"
    r")"
    r"(?![A-Za-z0-9_./])"
)
_DELIVERABLE_EXTS = frozenset(
    {
        "txt",
        "md",
        "json",
        "jsonl",
        "yaml",
        "yml",
        "toml",
        "csv",
        "tsv",
        "xml",
        "html",
        "py",
        "sh",
        "bash",
        "js",
        "ts",
        "mjs",
        "cjs",
        "c",
        "cc",
        "cpp",
        "h",
        "hpp",
        "rs",
        "go",
        "java",
        "sql",
        "conf",
        "cfg",
        "ini",
        "env",
        "out",
        "log",
        "bin",
        "png",
        "jpg",
        "svg",
        "pdf",
        "patch",
        "diff",
        "tar",
        "gz",
        "zip",
    }
)
_URL_SCHEME_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_HIGH_SIGNAL_ERROR_RE = re.compile(
    r"(?:AssertionError|SyntaxError|IndentationError|NameError|TypeError|ValueError|"
    r"ImportError|ModuleNotFoundError|FileNotFoundError|PermissionError|RuntimeError|"
    r"KeyError|AttributeError|ZeroDivisionError|Traceback|FAILED\b|ERROR\b|Error:|"
    r"Exception:|No such file|command not found|exit_code=-?[1-9]|timed out|denied)",
    re.IGNORECASE,
)
_VOLATILE_TOKEN_RE = re.compile(
    r"(?:0x[0-9a-fA-F]+|\b\d+(?:\.\d+)?(?:ms|s)\b|\bline\s+\d+\b|\b[0-9a-f]{8,}\b)"
)


def extract_requested_deliverable_paths(user_input: str, *, limit: int = 8) -> list[str]:
    """Extract likely deliverable file paths referenced in a task instruction (excluding URLs)."""
    if not user_input or limit <= 0:
        return []
    cleaned = _URL_SCHEME_RE.sub(" ", str(user_input))
    results: list[str] = []
    seen: set[str] = set()
    for match in _DELIVERABLE_PATH_RE.finditer(cleaned):
        raw = match.group("path").strip().strip("`'\".,;:()[]")
        if not raw or raw.startswith("//") or ".." in raw.split("/"):
            continue
        ext = raw.rsplit(".", 1)[-1].lower() if "." in raw else ""
        if ext not in _DELIVERABLE_EXTS:
            continue
        # Skip version numbers like `v0.61.0` or `3.12`
        base_name = raw.rsplit("/", 1)[-1]
        if re.fullmatch(r"v?\d+(?:\.\d+)+", base_name, re.IGNORECASE):
            continue
        if raw not in seen:
            seen.add(raw)
            results.append(raw)
            if len(results) >= limit:
                break
    return results


def _extract_error_excerpt(output: str, max_chars: int = 220) -> str:
    text = redact_text(str(output or "")).strip()
    if not text:
        return "(no error output)"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in reversed(lines):
        if _HIGH_SIGNAL_ERROR_RE.search(ln):
            return ln[:max_chars]
    for ln in lines:
        if not ln.startswith("--- ") and not ln.startswith("[sandbox="):
            return ln[:max_chars]
    return lines[0][:max_chars]


def extract_failure_signature(
    tool_name: str,
    arguments: dict[str, Any],
    output: str,
    *,
    metadata: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build a stable `(signature, summary_dict)` for a failed tool call (redacted & normalized)."""
    target = redact_text(_extract_tool_call_path(tool_name, arguments or {}))[:120]
    exit_code: int | None = None
    if isinstance(metadata, dict) and isinstance(metadata.get("exit_code"), int):
        exit_code = int(metadata["exit_code"])
    if exit_code is None:
        exit_code = _parse_exit_code(output)
    excerpt = _extract_error_excerpt(output)

    # Normalize volatile numbers/durations/line refs so repeating the same failing approach hashes identically.
    norm_target = " ".join(target.split())[:80].lower()
    norm_excerpt = _VOLATILE_TOKEN_RE.sub("#", excerpt).lower()
    norm_excerpt = " ".join(norm_excerpt.split())[:140]
    sig_raw = f"{tool_name}|{norm_target}|{exit_code}|{norm_excerpt}"
    sig = hashlib.sha1(sig_raw.encode("utf-8", errors="ignore")).hexdigest()[:16]
    record = {
        "signature": sig,
        "tool": tool_name,
        "target": target,
        "exit_code": exit_code,
        "excerpt": excerpt,
    }
    return sig, record


def build_failure_reflexion_prompt(
    recent_failures: list[dict[str, Any]],
    *,
    trigger_reason: str = "repeated_failure",
    deliverable_paths: list[str] | None = None,
    stuck_notes: list[str] | None = None,
) -> str:
    """Render an append-only structured `[Failure Reflexion Guard]` prompt that forces strategy pivot."""
    lines = [
        f"[Failure Reflexion Guard] Triggered ({trigger_reason}).",
        "Recent failing attempts:",
    ]
    shown = recent_failures[-3:]
    if shown:
        for idx, rec in enumerate(shown, start=1):
            tool = str(rec.get("tool") or "tool")
            target = str(rec.get("target") or "").strip()
            ec = rec.get("exit_code")
            excerpt = str(rec.get("excerpt") or "").strip()
            parts = [f"{idx}. tool={tool}"]
            if target:
                parts.append(f"target={target!r}")
            if ec is not None:
                parts.append(f"exit_code={ec}")
            parts.append(f"error={excerpt}")
            lines.append("  " + " | ".join(parts))
    else:
        lines.append("  (Repeated stuck pattern detected without new progress.)")

    if stuck_notes:
        for note in stuck_notes[:2]:
            clean_note = redact_text(str(note or "").strip())
            if clean_note:
                lines.append(f"Loop note: {clean_note}")

    lines.extend(
        [
            "Before issuing your next tool call, pause and explicitly state in 2 concise sentences:",
            "1. Falsified hypothesis: what exact assumption did the failures above disprove?",
            "2. New distinct strategy: what fundamentally different diagnostic or implementation path will you take next (do NOT repeat the same command, edit pattern, or heuristic)?",
        ]
    )
    if deliverable_paths:
        lines.append(
            "Target deliverable path(s) referenced in the task: "
            + ", ".join(deliverable_paths[:6])
        )
    return "\n".join(lines)


def build_step_budget_guard_prompt(
    step: int,
    max_steps: int,
    *,
    deliverable_paths: list[str] | None = None,
) -> str:
    """Render `[Step Budget Guard]` with concrete deliverable file reminders when detected."""
    remaining_steps = max(0, int(max_steps) - int(step))
    lines = [
        f"[Step Budget Guard] You have used {step}/{max_steps} steps "
        f"({remaining_steps} steps remaining). Stop open-ended exploration, "
        "finalize and write all required deliverable files now, run a final "
        "verification check, and conclude with your summary."
    ]
    if deliverable_paths:
        lines.append(
            "Ensure these required deliverable path(s) exist and are verified before stopping: "
            + ", ".join(deliverable_paths[:8])
        )
    return "\n".join(lines)


def _is_synthetic_user_message(msg: dict[str, Any]) -> bool:
    """Identify harness-injected synthetic `role="user"` messages so recovery anchors on the real user turn."""
    if msg.get("role") != "user":
        return False
    name = str(msg.get("name") or "").strip()
    if name in _SYNTHETIC_USER_NAMES:
        return True
    content = str(msg.get("content") or "").lstrip()
    return any(content.startswith(prefix) for prefix in _SYNTHETIC_USER_PREFIXES)


def _clean_patch_path(raw: str) -> str:
    from forge_agent.core.rules import strip_dot_slash

    cleaned = raw.strip().split("\t", 1)[0].strip().strip('"').strip("'")
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    cleaned = strip_dot_slash(cleaned)
    if cleaned in {"", "/dev/null", "dev/null"}:
        return ""
    return cleaned


def _extract_apply_patch_paths(tc_args: dict[str, Any]) -> list[str]:
    patch_text = str(tc_args.get("patch") or tc_args.get("diff") or "")
    if not patch_text:
        return []
    paths: list[str] = []
    seen: set[str] = set()
    lines = patch_text.replace("\r\n", "\n").splitlines()
    for idx, line in enumerate(lines):
        m = _APPLY_PATCH_HEADER_RE.match(line)
        if m:
            p = _clean_patch_path(m.group(1))
            if p and p not in seen:
                seen.add(p)
                paths.append(p)
            continue
        if line.startswith("+++ "):
            p = _clean_patch_path(line[4:])
            if not p and idx > 0 and lines[idx - 1].startswith("--- "):
                p = _clean_patch_path(lines[idx - 1][4:])
            if p and p not in seen:
                seen.add(p)
                paths.append(p)
    return paths


def _parse_args_json(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            val = json.loads(raw)
            if isinstance(val, dict):
                return val
        except ValueError:
            pass
    return {}


def _extract_tool_call_path(tc_name: str, tc_args: dict[str, Any]) -> str:
    from forge_agent.core.rules import strip_dot_slash

    if tc_name in {"write_file", "edit_file", "multi_edit"}:
        return strip_dot_slash(str(tc_args.get("path") or "").strip())
    if tc_name == "apply_patch":
        paths = _extract_apply_patch_paths(tc_args)
        return paths[0] if paths else ""
    if tc_name == "run_bash":
        return str(tc_args.get("command") or "").strip()[:120]
    return ""


def _parse_exit_code(text: str) -> int | None:
    m = _EXIT_CODE_RE.search(text or "")
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def inspect_session_recovery(
    store: SessionStore,
    session_id: str,
    workspace_root: Path,
    active_run_id: str | None = None,
) -> dict[str, Any]:
    """Audit interrupted run state, expire orphaned approvals, and classify completed vs uncertain actions."""
    active_ids = (active_run_id,) if active_run_id else ()
    expired_now = store.expire_orphaned_approvals(session_id=session_id, active_run_ids=active_ids)

    progress = store.run_progress(session_id, active_run_id)
    drafts = store.drafts(session_id)
    queue = store.queued_prompts(session_id)

    if not progress or not progress.get("interrupted"):
        all_expired = [
            a for a in store.list_approval_requests(session_id) if a.get("status") == "expired"
        ]
        return {
            "interrupted": False,
            "run_id": progress["run_id"] if progress else "",
            "scenario": "none",
            "scenario_label": "正常",
            "step": int(progress["step"]) if progress else 0,
            "phase": progress["phase"] if progress else "",
            "tool": progress["tool"] if progress else "",
            "prompt": progress["prompt"] if progress else "",
            "completed_actions": [],
            "uncertain_actions": [],
            "expired_approvals": all_expired,
            "newly_expired_count": len(expired_now),
            "preserved_drafts": drafts,
            "queued_prompts": queue,
            "protected_writes": {},
            "fact_aware_tool_notes": {},
            "safe_resume_prompt": "",
            "recovery_context_note": "",
            "can_auto_execute": False,
        }

    rid = str(progress["run_id"])
    ws = workspace_root.resolve()
    phase = str(progress.get("phase") or "")
    last_tool = str(progress.get("tool") or "")

    run_traces = [t for t in store.get_traces(session_id) if t.get("run_id") == rid]
    # list_checkpoints returns newest-first (rowid DESC); reverse to chronological order
    # so repeated edits to the same file match checkpoints oldest-to-newest.
    run_checkpoints = list(
        reversed(
            [
                cp
                for cp in store.list_checkpoints(session_id, include_content=False)
                if cp.get("run_id") == rid
            ]
        )
    )
    run_snapshots = [
        s for s in store.list_workspace_snapshots(session_id) if s.get("run_id") == rid
    ]
    run_approvals = store.list_approval_requests(session_id, run_id=rid)
    expired_approvals = [a for a in run_approvals if a.get("status") == "expired"]

    # Inspect messages belonging to the interrupted turn (from the latest non-compacted real user message)
    active_msgs = store.get_messages(session_id, include_compacted=False)
    turn_start = 0
    for idx in range(len(active_msgs) - 1, -1, -1):
        if active_msgs[idx].get("role") == "user" and not _is_synthetic_user_message(active_msgs[idx]):
            turn_start = idx
            break
    turn_msgs = active_msgs[turn_start:] if active_msgs else []

    # If the interrupted run is still in `starting` with zero traces/checkpoints/snapshots/approvals
    # for `rid`, avoid misattributing messages that clearly belong to a prior turn (e.g. a different
    # prompt, a turn that already ended with a final assistant reply, or tool calls that already have
    # completed tool results from an earlier run).
    if (
        phase == "starting"
        and not run_traces
        and not run_checkpoints
        and not run_snapshots
        and not run_approvals
        and turn_msgs
    ):
        anchor_content = str(turn_msgs[0].get("content") or "").strip()
        progress_prompt = str(progress.get("prompt") or "").strip()
        prompt_mismatch = bool(
            progress_prompt
            and anchor_content
            and anchor_content != progress_prompt
            and not anchor_content.startswith(progress_prompt)
        )
        non_synth = [m for m in turn_msgs if not _is_synthetic_user_message(m)]
        ended_with_final_reply = bool(
            non_synth
            and non_synth[-1].get("role") == "assistant"
            and not non_synth[-1].get("tool_calls")
        )
        tc_ids_in_turn = [
            str(tc.get("id") or "")
            for m in turn_msgs
            if m.get("role") == "assistant" and m.get("tool_calls")
            for tc in m["tool_calls"]
            if isinstance(tc, dict) and tc.get("id")
        ]
        tool_result_ids_in_turn = {
            str(m.get("tool_call_id") or "")
            for m in turn_msgs
            if m.get("role") == "tool" and m.get("tool_call_id")
        }
        all_tools_already_finished = bool(
            tc_ids_in_turn and all(tid in tool_result_ids_in_turn for tid in tc_ids_in_turn)
        )
        if prompt_mismatch or ended_with_final_reply or all_tools_already_finished:
            turn_msgs = []

    tool_msgs_by_id: dict[str, dict[str, Any]] = {}
    assistant_tool_calls: list[dict[str, Any]] = []
    for msg in turn_msgs:
        role = msg.get("role")
        if role == "tool" and msg.get("tool_call_id"):
            tool_msgs_by_id[str(msg["tool_call_id"])] = msg
        elif role == "assistant" and msg.get("tool_calls"):
            for tc in msg["tool_calls"]:
                if not isinstance(tc, dict):
                    continue
                tc_id = str(tc.get("id") or "")
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                tc_name = str(fn.get("name") or "")
                tc_args = _parse_args_json(fn.get("arguments"))
                if tc_id:
                    assistant_tool_calls.append({"id": tc_id, "name": tc_name, "arguments": tc_args})

    approvals_by_tc_id: dict[str, dict[str, Any]] = {
        str(a.get("tool_call_id") or ""): a for a in run_approvals if a.get("tool_call_id")
    }
    traces_by_tc_id: dict[str, dict[str, Any]] = {}
    for tr in run_traces:
        tc_id = str((tr.get("metadata") or {}).get("tool_call_id") or "")
        if tc_id:
            traces_by_tc_id[tc_id] = tr

    # Index checkpoints by normalized rel_path (and verify current disk hash vs after_version)
    from forge_agent.core.rules import strip_dot_slash

    checkpoints_by_path: dict[str, list[dict[str, Any]]] = {}
    protected_writes: dict[str, dict[str, Any]] = {}
    for cp in run_checkpoints:
        rel_p = strip_dot_slash(str(cp.get("rel_path") or ""))
        if not rel_p:
            continue
        cur_ver = file_version(ws, rel_p)
        after_ver = cp.get("after_version")
        matches_disk = bool(after_ver and cur_ver == after_ver)
        enriched_cp = {
            **cp,
            "current_version": cur_ver,
            "on_disk_matches_checkpoint": matches_disk,
        }
        checkpoints_by_path.setdefault(rel_p, []).append(enriched_cp)
        if not cp.get("rolled_back") and matches_disk:
            protected_writes[rel_p] = {
                "checkpoint_id": cp["id"],
                "tool_name": cp["tool_name"],
                "after_version": after_ver,
                "run_id": rid,
            }

    completed_actions: list[dict[str, Any]] = []
    uncertain_actions: list[dict[str, Any]] = []
    fact_aware_tool_notes: dict[str, str] = {}
    used_checkpoint_ids: set[str] = set()

    for tc in assistant_tool_calls:
        tc_id = tc["id"]
        tc_name = tc["name"]
        tc_args = tc["arguments"]
        target = _extract_tool_call_path(tc_name, tc_args)
        tool_msg = tool_msgs_by_id.get(tc_id)
        apr = approvals_by_tc_id.get(tc_id)
        tr = traces_by_tc_id.get(tc_id)

        tr_status = str((tr or {}).get("status") or "").strip().lower()
        out_text_stripped = str(tool_msg.get("content") or "").lstrip() if tool_msg is not None else ""
        skip_cp_match = bool(
            (
                tool_msg is not None
                and (
                    tr_status in {"error", "denied", "rejected", "parse_error", "invalid_arguments"}
                    or out_text_stripped.startswith(
                        (
                            "Error:",
                            "Denied by security policy:",
                            "Rejected by user:",
                            "Invalid arguments for ",
                        )
                    )
                )
            )
            or (
                tool_msg is None
                and tr_status in {"error", "denied", "rejected", "parse_error", "invalid_arguments"}
            )
        )

        matched_cp: dict[str, Any] | None = None
        if tc_name in _FILE_WRITE_TOOLS and not skip_cp_match:
            candidate_targets = (
                _extract_apply_patch_paths(tc_args)
                if tc_name == "apply_patch"
                else ([target] if target else [])
            )
            for cand_target in candidate_targets:
                if checkpoints_by_path.get(cand_target):
                    for cand_cp in checkpoints_by_path[cand_target]:
                        if cand_cp["id"] not in used_checkpoint_ids:
                            matched_cp = cand_cp
                            break
                    if matched_cp is not None:
                        if not target:
                            target = cand_target
                        break

        if tool_msg is not None:
            out_text = str(tool_msg.get("content") or "")
            exit_code = _parse_exit_code(out_text) if tc_name == "run_bash" else None
            if matched_cp is not None:
                used_checkpoint_ids.add(matched_cp["id"])
                disk_note = (
                    "磁盘文件与写入版本一致"
                    if matched_cp["on_disk_matches_checkpoint"]
                    else "磁盘文件在中断后已发生变化"
                )
                completed_actions.append(
                    {
                        "kind": "file_write",
                        "tool_call_id": tc_id,
                        "tool": tc_name,
                        "target": target,
                        "checkpoint_id": matched_cp["id"],
                        "on_disk_matches_checkpoint": matched_cp["on_disk_matches_checkpoint"],
                        "summary": f"已完成文件写入 {tc_name}({target})，已生成检查点 {matched_cp['id']}（{disk_note}），切勿重复写入",
                    }
                )
            elif tc_name == "run_bash":
                code_str = f"exit_code={exit_code}" if exit_code is not None else "已返回输出"
                first_line = next((ln.strip() for ln in out_text.splitlines() if ln.strip()), "")[:140]
                completed_actions.append(
                    {
                        "kind": "command",
                        "tool_call_id": tc_id,
                        "tool": tc_name,
                        "target": target,
                        "exit_code": exit_code,
                        "summary": f"已完成命令/测试执行 run_bash({target}) -> {code_str}"
                        + (f"（{first_line}）" if first_line else ""),
                    }
                )
            elif tc_name in _FILE_WRITE_TOOLS and skip_cp_match:
                uncertain_actions.append(
                    {
                        "kind": "failed_write",
                        "tool_call_id": tc_id,
                        "tool": tc_name,
                        "target": target,
                        "summary": f"文件写入未成功或被拦截 {tc_name}" + (f"({target})" if target else ""),
                    }
                )
            else:
                completed_actions.append(
                    {
                        "kind": "tool",
                        "tool_call_id": tc_id,
                        "tool": tc_name,
                        "target": target,
                        "summary": f"已完成工具调用 {tc_name}" + (f"({target})" if target else ""),
                    }
                )
            continue

        # Tool call has NO recorded `role="tool"` message -> classify exact crash cause!
        if apr is not None and apr.get("status") == "expired":
            summary = (
                f"等待审批时中断：{tc_name}"
                + (f"({target})" if target else "")
                + f" 未执行，旧审批 {apr['id']} 已失效（禁止继续使用旧审批）"
            )
            uncertain_actions.append(
                {
                    "kind": "expired_approval",
                    "tool_call_id": tc_id,
                    "approval_id": apr["id"],
                    "tool": tc_name,
                    "target": target,
                    "executed": False,
                    "summary": summary,
                }
            )
            fact_aware_tool_notes[tc_id] = (
                f"[Interrupted while waiting for human approval ({apr['id']}): "
                f"tool '{tc_name}' was NOT executed and the old approval has expired. "
                "Do not assume it ran; ask or re-verify before attempting.]"
            )
        elif matched_cp is not None:
            used_checkpoint_ids.add(matched_cp["id"])
            disk_note = (
                "磁盘文件与检查点版本一致"
                if matched_cp["on_disk_matches_checkpoint"]
                else "磁盘文件在中断后已变动"
            )
            completed_actions.append(
                {
                    "kind": "file_write",
                    "tool_call_id": tc_id,
                    "tool": tc_name,
                    "target": target,
                    "checkpoint_id": matched_cp["id"],
                    "on_disk_matches_checkpoint": matched_cp["on_disk_matches_checkpoint"],
                    "summary": f"文件已写入磁盘 {tc_name}({target})（检查点 {matched_cp['id']}，{disk_note}），切勿重复写入",
                }
            )
            uncertain_actions.append(
                {
                    "kind": "partial_post_write",
                    "tool_call_id": tc_id,
                    "tool": tc_name,
                    "target": target,
                    "checkpoint_id": matched_cp["id"],
                    "summary": f"{tc_name}({target}) 已落盘，但在写入结果回传或 PostToolUse 钩子完成前进程中断，需核对结果与测试状态",
                }
            )
            fact_aware_tool_notes[tc_id] = (
                f"[Interrupted immediately after '{tc_name}' wrote '{target}' "
                f"(checkpoint {matched_cp['id']}; disk_matches={matched_cp['on_disk_matches_checkpoint']}). "
                "Do NOT repeat this write without reading the file first.]"
            )
        elif tr is not None:
            completed_actions.append(
                {
                    "kind": "trace_only",
                    "tool_call_id": tc_id,
                    "tool": tc_name,
                    "target": target,
                    "summary": f"轨迹记录 {tc_name} 已结束（status={tr.get('status')}），但对话结果在写入前中断",
                }
            )
            uncertain_actions.append(
                {
                    "kind": "missing_tool_message",
                    "tool_call_id": tc_id,
                    "tool": tc_name,
                    "target": target,
                    "summary": f"{tc_name} 结果未写入对话记录，请先核对工作区状态，避免重复执行",
                }
            )
            fact_aware_tool_notes[tc_id] = (
                f"[Interrupted after trace recorded '{tc_name}' ({tr.get('status')}) but before tool message persisted. "
                "Inspect workspace state before repeating.]"
            )
        else:
            uncertain_actions.append(
                {
                    "kind": "in_flight_tool",
                    "tool_call_id": tc_id,
                    "tool": tc_name,
                    "target": target,
                    "summary": f"工具 {tc_name}" + (f"({target})" if target else "") + " 在返回结果前中断，副作用不确定，请先核对文件再决定下一步",
                }
            )
            fact_aware_tool_notes[tc_id] = (
                f"[Interrupted while executing '{tc_name}' before any result was recorded; side effects are uncertain. "
                "Inspect current workspace files before re-running.]"
            )

    # Include any file checkpoints in this run not matched to an assistant tool call (e.g., multi-file apply_patch)
    for cp in run_checkpoints:
        if cp["id"] in used_checkpoint_ids:
            continue
        rel_p = str(cp.get("rel_path") or "").replace("\\", "/")
        cur_ver = file_version(ws, rel_p)
        matches_disk = bool(cp.get("after_version") and cur_ver == cp.get("after_version"))
        completed_actions.append(
            {
                "kind": "file_write",
                "tool": cp["tool_name"],
                "target": rel_p,
                "checkpoint_id": cp["id"],
                "on_disk_matches_checkpoint": matches_disk,
                "summary": f"已完成文件写入 {cp['tool_name']}({rel_p})（检查点 {cp['id']}），切勿重复写入",
            }
        )

    # Include any Stop verification hook traces that returned before crash
    stop_hook_traces = [t for t in run_traces if t.get("kind") == "hook" and t.get("name") == "stop_gate"]
    for st in stop_hook_traces:
        passed = st.get("status") == "ok"
        completed_actions.append(
            {
                "kind": "stop_verification",
                "tool": "stop_gate",
                "passed": passed,
                "summary": f"Stop 验收命令已返回结果（{'通过' if passed else '未通过'}），但进程在最终落库前中断",
            }
        )

    # Include any expired approvals not linked via tool_call_id (e.g., legacy or synthetic DB row)
    recorded_apr_ids = {u.get("approval_id") for u in uncertain_actions if u.get("approval_id")}
    for apr in expired_approvals:
        if apr["id"] in recorded_apr_ids:
            continue
        uncertain_actions.append(
            {
                "kind": "expired_approval",
                "approval_id": apr["id"],
                "tool": apr["tool_name"],
                "target": _extract_tool_call_path(apr["tool_name"], apr.get("arguments") or {}),
                "executed": False,
                "summary": f"等待审批时中断：{apr['tool_name']} 未执行，旧审批 {apr['id']} 已失效",
            }
        )

    if run_snapshots and not any(a.get("kind") == "command" for a in completed_actions):
        for snap in run_snapshots:
            completed_actions.append(
                {
                    "kind": "workspace_snapshot",
                    "tool": snap.get("trigger_tool", "run_bash"),
                    "snapshot_id": snap["id"],
                    "summary": f"已记录命令改动快照 {snap['id']}（{snap.get('label', '')}）",
                }
            )

    # Always note that final run completion/delivery did not finish before crash
    if not any(u["kind"] in {"expired_approval", "in_flight_tool", "partial_post_write"} for u in uncertain_actions):
        uncertain_actions.append(
            {
                "kind": "unfinished_completion",
                "tool": progress.get("tool") or progress.get("phase") or "",
                "summary": "前置动作或测试已返回结果，但进程在模型最终汇总与验收落库前中断，需核对最终状态并收尾（切勿重复写入已改动文件）",
            }
        )

    # Classify exact interruption scenario
    if phase == "approval_required" or any(u["kind"] == "expired_approval" for u in uncertain_actions):
        scenario = "awaiting_approval"
        scenario_label = "等待审批时中断"
    elif (
        last_tool in {"run_bash", "stop_gate"}
        or (
            phase == "post_hook_result"
            and last_tool not in _FILE_WRITE_TOOLS
            and any(a["kind"] in {"command", "stop_verification"} for a in completed_actions)
        )
        or (completed_actions and completed_actions[-1]["kind"] in {"command", "stop_verification"})
    ):
        scenario = "after_test_result"
        scenario_label = "测试/命令返回后中断"
    elif (
        last_tool in _FILE_WRITE_TOOLS
        or any(a["kind"] == "file_write" for a in completed_actions)
    ):
        scenario = "after_file_write"
        scenario_label = "写入文件后中断"
    elif any(u["kind"] == "in_flight_tool" for u in uncertain_actions):
        scenario = "mid_tool_execution"
        scenario_label = "工具执行中途中断"
    else:
        scenario = "mid_step"
        scenario_label = "运行步骤中途中断"

    completed_lines = [f"- [已完成] {a['summary']}" for a in completed_actions]
    uncertain_lines = [f"- [待核对/未完成] {u['summary']}" for u in uncertain_actions]
    safe_resume_lines = [
        f"上次运行在第 {int(progress['step'])} 步中断（{scenario_label}）。请先核对以下记录再继续，切勿重复执行已完成写入或已通过的操作：",
        *(completed_lines or ["- [已完成] 无已确认的写入或命令动作"]),
        *uncertain_lines,
        f"原任务：{progress.get('prompt', '')}",
    ]
    safe_resume_prompt = "\n".join(safe_resume_lines)

    recovery_note_lines = [
        f"[Interrupted Run Recovery Facts | previous_run={rid} | scenario={scenario}]",
        "The previous process was interrupted before completing the turn. Old approvals have expired.",
        "Completed actions already recorded on disk/store (DO NOT repeat or duplicate writes):",
        *(completed_lines or ["- None"]),
        "Uncertain / unfinished items to verify before acting:",
        *uncertain_lines,
    ]
    recovery_context_note = "\n".join(recovery_note_lines)

    return {
        "interrupted": True,
        "run_id": rid,
        "scenario": scenario,
        "scenario_label": scenario_label,
        "step": int(progress["step"]),
        "phase": phase,
        "tool": last_tool,
        "prompt": str(progress.get("prompt") or ""),
        "completed_actions": completed_actions,
        "uncertain_actions": uncertain_actions,
        "expired_approvals": expired_approvals,
        "newly_expired_count": len(expired_now),
        "preserved_drafts": drafts,
        "queued_prompts": queue,
        "protected_writes": protected_writes,
        "fact_aware_tool_notes": fact_aware_tool_notes,
        "safe_resume_prompt": safe_resume_prompt,
        "recovery_context_note": recovery_context_note,
        "can_auto_execute": False,
    }
