"""Real-development prompt cache benchmark for ForgeAgent (v0.52 C1-C4).

Runs four authentic coding scenarios against a frozen Git commit workspace
(default: yunmoyany/forge-agent @ a4754cbf8f1dbf25bef1219b8fd7ad02964f2916),
supporting unmodified baseline comparison via `--git-ref <ref>` (using
`git archive` in an isolated subprocess) as well as the current working tree.

Reports strip all source code and credentials, recording only frozen run
conditions, per-call token/cache/latency/cost metrics, objective pass/fail
verification outcomes, and structural prefix-diff root causes.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from dotenv import dotenv_values

FROZEN_REPO_COMMIT = "a4754cbf8f1dbf25bef1219b8fd7ad02964f2916"
ALL_SCENARIOS = ("short_qa", "continuous_dev", "cross_session_resume", "compaction_trigger")


@dataclass(frozen=True)
class ProviderSpec:
    provider_id: str
    base_url: str
    model: str
    api_key: str
    endpoint_label: str


def _safe_endpoint_label(base_url: str) -> str:
    parsed = urlparse(base_url)
    host = parsed.hostname or "unknown"
    path = parsed.path.rstrip("/") or ""
    return f"{parsed.scheme or 'https'}://{host}{path}"


def resolve_providers(provider_ids: list[str], env_file: Path = Path(".env")) -> list[ProviderSpec]:
    """Load cloud provider credentials from OS env and .env without ever echoing secrets."""
    env_vals = dotenv_values(env_file) if env_file.is_file() else {}
    specs: list[ProviderSpec] = []
    for pid in provider_ids:
        key_id = pid.strip().lower()
        if key_id == "deepseek":
            api_key = (os.environ.get("DEEPSEEK_API_KEY") or "").strip()
            base_url = (os.environ.get("DEEPSEEK_BASE_URL") or "https://api.deepseek.com/v1").strip()
            model = (os.environ.get("DEEPSEEK_MODEL") or "deepseek-chat").strip()
            if not api_key:
                raise RuntimeError("Missing DEEPSEEK_API_KEY in environment for provider 'deepseek'.")
            specs.append(
                ProviderSpec(
                    provider_id="deepseek",
                    base_url=base_url,
                    model=model,
                    api_key=api_key,
                    endpoint_label=_safe_endpoint_label(base_url),
                )
            )
        elif key_id in {"aliyun", "aliyun_qianwen", "qianwen", "aliyun_deepseek"}:
            api_key = (str(env_vals.get("OPENAI_API_KEY") or "") or os.environ.get("OPENAI_API_KEY", "")).strip()
            base_url = (
                str(env_vals.get("OPENAI_BASE_URL") or "")
                or os.environ.get("OPENAI_BASE_URL", "")
            ).strip()
            model = (
                str(env_vals.get("FORGE_MODEL") or "")
                or os.environ.get("FORGE_MODEL", "")
            ).strip()
            if not (api_key and base_url and model):
                raise RuntimeError(
                    "Missing OPENAI_API_KEY / OPENAI_BASE_URL / FORGE_MODEL in .env for 'aliyun_deepseek'."
                )
            specs.append(
                ProviderSpec(
                    provider_id="aliyun_deepseek",
                    base_url=base_url,
                    model=model,
                    api_key=api_key,
                    endpoint_label=_safe_endpoint_label(base_url),
                )
            )
        elif key_id in {"aliyun_qwen", "qwen"}:
            api_key = (str(env_vals.get("OPENAI_API_KEY") or "") or os.environ.get("OPENAI_API_KEY", "")).strip()
            base_url = (
                str(env_vals.get("OPENAI_BASE_URL") or "")
                or os.environ.get("OPENAI_BASE_URL", "")
            ).strip()
            model = (os.environ.get("ALIYUN_QWEN_MODEL") or "qwen4-35b-a3b").strip()
            if not (api_key and base_url):
                raise RuntimeError(
                    "Missing OPENAI_API_KEY / OPENAI_BASE_URL in .env for 'aliyun_qwen'."
                )
            specs.append(
                ProviderSpec(
                    provider_id="aliyun_qwen",
                    base_url=base_url,
                    model=model,
                    api_key=api_key,
                    endpoint_label=_safe_endpoint_label(base_url),
                )
            )
        else:
            raise ValueError(
                f"Unsupported provider id: {pid!r}. Choose from: deepseek, aliyun_deepseek, aliyun_qwen"
            )
    return specs


def _extract_git_archive(repo_root: Path, git_ref: str, dest: Path, paths: list[str] | None = None) -> None:
    cmd = ["git", "archive", "--format=tar", git_ref]
    if paths:
        cmd.extend(paths)
    raw = subprocess.check_output(cmd, cwd=repo_root)
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        tf.extractall(dest)


def _init_frozen_workspace(repo_root: Path, commit: str, dest: Path) -> None:
    _extract_git_archive(repo_root, commit, dest)
    # Initialize clean git repo so git_inspect works deterministically if invoked by the model.
    subprocess.run(["git", "init", "-q"], cwd=dest, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "bench@forge.local"], cwd=dest, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeBench"], cwd=dest, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=dest, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", f"frozen baseline {commit[:7]}"],
        cwd=dest,
        check=True,
        capture_output=True,
    )


def _json_len(obj: Any) -> int:
    return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))


def _sha256_json(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _classify_prefix_diff(
    prev_msgs: list[dict[str, Any]] | None,
    prev_tools_hash: str,
    curr_msgs: list[dict[str, Any]],
    curr_tools_hash: str,
) -> dict[str, Any]:
    """Compare consecutive main-agent requests without storing any message text."""
    curr_chars = _json_len(curr_msgs)
    if prev_msgs is None:
        return {
            "diff_cause": "cold_first_request",
            "first_diff_index": 0,
            "first_diff_role": curr_msgs[0].get("role", "") if curr_msgs else "",
            "prev_msg_count": 0,
            "curr_msg_count": len(curr_msgs),
            "retained_prefix_chars": 0,
            "uncached_tail_chars": curr_chars,
        }

    if prev_tools_hash != curr_tools_hash:
        return {
            "diff_cause": "tools_changed",
            "first_diff_index": -1,
            "first_diff_role": "tools",
            "prev_msg_count": len(prev_msgs),
            "curr_msg_count": len(curr_msgs),
            "retained_prefix_chars": 0,
            "uncached_tail_chars": curr_chars,
        }

    common_len = min(len(prev_msgs), len(curr_msgs))
    first_diff = None
    retained_chars = 0
    for idx in range(common_len):
        if prev_msgs[idx] == curr_msgs[idx]:
            retained_chars += _json_len(curr_msgs[idx])
        else:
            first_diff = idx
            break

    if first_diff is None:
        if len(curr_msgs) >= len(prev_msgs):
            return {
                "diff_cause": "pure_append",
                "first_diff_index": len(prev_msgs),
                "first_diff_role": curr_msgs[len(prev_msgs)].get("role", "") if len(curr_msgs) > len(prev_msgs) else "",
                "prev_msg_count": len(prev_msgs),
                "curr_msg_count": len(curr_msgs),
                "retained_prefix_chars": retained_chars,
                "uncached_tail_chars": max(0, curr_chars - retained_chars),
            }
        first_diff = len(curr_msgs)

    prev_m = prev_msgs[first_diff] if first_diff < len(prev_msgs) else {}
    curr_m = curr_msgs[first_diff] if first_diff < len(curr_msgs) else {}
    prev_role = str(prev_m.get("role") or "")
    curr_role = str(curr_m.get("role") or "")
    prev_text = str(prev_m.get("content") or "")
    curr_text = str(curr_m.get("content") or "")

    cause = "history_mutated"
    if first_diff == 0:
        cause = "system_prompt_changed"
    elif first_diff == 1:
        cause = "workspace_prefix_changed"
    elif "[Context Compaction Summary" in curr_text and curr_text != prev_text:
        cause = "compaction_rebase"
    elif len(curr_msgs) < len(prev_msgs) and any(
        "[Context Compaction Summary" in str(m.get("content") or "") for m in curr_msgs[2:4]
    ):
        cause = "compaction_rebase"
    elif prev_role == "tool" and curr_role == "tool" and curr_text.startswith("[Pruned stale "):
        cause = "tier1_tool_pruned"
    elif prev_role == "system" and first_diff == len(prev_msgs) - 1:
        cause = "tail_system_shifted"
    elif prev_role == "user" and prev_text.startswith("[Active Task Checklist]"):
        cause = "tail_todo_shifted"
    elif (
        prev_role == "user"
        and curr_role == "user"
        and first_diff == len(prev_msgs) - 1
        and curr_text
        and prev_text.startswith(curr_text + "\n")
    ):
        cause = "user_todo_annotation_mutated"
    elif prev_role == "user" and curr_role == "user" and prev_text != curr_text:
        cause = "user_message_mutated"

    return {
        "diff_cause": cause,
        "first_diff_index": first_diff,
        "first_diff_role": curr_role or prev_role,
        "prev_msg_count": len(prev_msgs),
        "curr_msg_count": len(curr_msgs),
        "retained_prefix_chars": retained_chars,
        "uncached_tail_chars": max(0, curr_chars - retained_chars),
    }


def _scenario_definition(scenario: str) -> dict[str, Any]:
    if scenario == "short_qa":
        return {
            "scenario": "short_qa",
            "group": "short_qa",
            "compact_threshold_tokens": 0,  # 0 = dynamic model-window scaling (60% / max 512k)
            "tool_output_max_chars": 30_000,
            "max_steps": 10,
            "reopen_between_turns": False,
            "turns": [
                (
                    "Read `forge_agent/core/cache_metrics.py` and explain concisely what `diagnose()` "
                    "returns when the tool list changes versus when historical messages are truncated. "
                    "Do not edit any files."
                ),
                (
                    "Now inspect `parse_cache_usage` in `forge_agent/core/llm.py` and list the exact "
                    "three field names it checks for cached token hits in priority order. Do not edit any files."
                ),
            ],
        }

    if scenario == "continuous_dev":
        return {
            "scenario": "continuous_dev",
            "group": "continuous_dev",
            "compact_threshold_tokens": 0,  # 0 = dynamic model-window scaling (60% / max 512k)
            "tool_output_max_chars": 30_000,
            "max_steps": 16,
            "reopen_between_turns": False,
            "turns": [
                (
                    "Read `forge_agent/core/cache_metrics.py` and lines 1-60 of `tests/test_v51_cache.py`. "
                    "Use `todo_write` to record task `t1` (inspect `cache_metrics.py` and `test_v51_cache.py`) and "
                    "mark `t1` as `completed` once you have inspected them. "
                    "Do not edit code yet; briefly summarize the existing helpers."
                ),
                (
                    "Add task `t2` (implement `miss_tokens` and `summarize_cache` in `cache_metrics.py`) via `todo_write` "
                    "(preserving prior completed items). Edit `forge_agent/core/cache_metrics.py` to add two pure functions: "
                    "`miss_tokens(hits: int, total: int) -> int` (returning `max(0, max(0, total) - min(max(0, hits), max(0, total)))`) "
                    "and `summarize_cache(hits: int, total: int) -> dict` returning "
                    "`{'hits': clamped_hits, 'misses': misses, 'total': safe_total, 'hit_rate': rate(clamped_hits, safe_total), "
                    "'reached_95': bool(safe_total > 0 and clamped_hits * 100 >= 95 * safe_total)}`. "
                    "Mark `t2` completed in `todo_write` and run `python -m pytest -q tests/test_v51_cache.py`."
                ),
                (
                    "Add task `t3` (unit tests for `miss_tokens` and `summarize_cache`) in `todo_write`, then add unit tests "
                    "in `tests/test_v51_cache.py` covering `(0, 0)`, `(9499, 10000)` (`reached_95 is False`), "
                    "`(9500, 10000)` (`reached_95 is True`), and out-of-range clamping (`hits > total` and `hits < 0`). "
                    "Mark `t3` completed and run `python -m pytest -q tests/test_v51_cache.py` to verify."
                ),
                (
                    "Add task `t4` (create `forge_agent/core/cache_report.py` with `format_cache_line`) in `todo_write`. "
                    "Create `forge_agent/core/cache_report.py` with `format_cache_line(label: str, hits: int, total: int) -> str` "
                    "built on `summarize_cache`: when `total <= 0`, return `f'{label}: unreported'`; otherwise include "
                    "hits, total, misses, `hit_rate`, and `'PASS>=95%'` or `'BELOW<95%'`. "
                    "Mark `t4` completed in `todo_write`."
                ),
                (
                    "Add task `t5` (add `aggregate_buckets` to `cache_report.py`) in `todo_write`. "
                    "Edit `forge_agent/core/cache_report.py` to add `aggregate_buckets(records: list[dict]) -> dict` "
                    "aggregating records (each having `category`, `prompt_tokens`, `cached_tokens`, `cache_reported`) into "
                    "per-category buckets (`first_main`, `warm_main`, `subagent`, `compaction`) plus `'overall'`. "
                    "Each bucket must include `calls`, `prompt_tokens`, `reported_prompt_tokens`, `cached_tokens`, "
                    "`uncached_tokens`, `coverage` (`rate(reported_prompt_tokens, prompt_tokens)`), "
                    "`hit_rate` (`rate(cached_tokens, reported_prompt_tokens)`), and "
                    "`reached_95` (`bool(prompt_tokens > 0 and reported_prompt_tokens == prompt_tokens and cached_tokens * 100 >= 95 * reported_prompt_tokens)`). "
                    "Mark `t5` completed in `todo_write`."
                ),
                (
                    "Add task `t6` (tests for `format_cache_line` and `aggregate_buckets`) in `todo_write`. "
                    "Add unit tests in `tests/test_v51_cache.py` for `format_cache_line` (both reported and `total == 0`) "
                    "and `aggregate_buckets` (mixing `first_main`, `warm_main`, `subagent`, `compaction`, and an unreported call). "
                    "Mark `t6` completed and run `python -m pytest -q tests/test_v51_cache.py`."
                ),
                (
                    "Add task `t7` (empty-input guard and final regression) in `todo_write`. "
                    "Ensure `aggregate_buckets([])` works cleanly without division errors, add a test asserting "
                    "`aggregate_buckets([])['overall']['calls'] == 0` in `tests/test_v51_cache.py`, "
                    "mark `t7` completed in `todo_write`, and run `python -m pytest -q tests/test_v51_cache.py`."
                ),
            ],
        }

    if scenario == "cross_session_resume":
        return {
            "scenario": "cross_session_resume",
            "group": "continuous_dev",
            "compact_threshold_tokens": 0,  # 0 = dynamic model-window scaling (60% / max 512k)
            "tool_output_max_chars": 30_000,
            "max_steps": 14,
            "reopen_between_turns": True,
            "turns": [
                (
                    "Read `forge_agent/core/redaction.py` and `tests/test_v30_redaction_and_git_inspect.py`. "
                    "Use `todo_write` to record task `r1` (inspect `redaction.py` and its tests) and mark `r1` completed. "
                    "Do not edit files yet; summarize what `redact_secrets` returns."
                ),
                (
                    "Resuming after restart — add task `r2` (add `is_clean_text` to `redaction.py`) in `todo_write` "
                    "(preserving prior completed items). Edit `forge_agent/core/redaction.py` to add "
                    "`is_clean_text(text: str) -> bool` returning `True` iff `redact_secrets(text)[1] == 0`. "
                    "Mark `r2` completed in `todo_write` and run `python -m pytest -q tests/test_v30_redaction_and_git_inspect.py`."
                ),
                (
                    "Resuming after restart — add task `r3` (add `count_redactions` to `redaction.py`) in `todo_write`. "
                    "Edit `forge_agent/core/redaction.py` to add `count_redactions(text: str) -> int` returning "
                    "`redact_secrets(text)[1]`. Mark `r3` completed in `todo_write`."
                ),
                (
                    "Resuming after restart — add task `r4` (add unit tests for `is_clean_text` and `count_redactions`) in `todo_write`. "
                    "Add unit tests in `tests/test_v30_redaction_and_git_inspect.py` covering `is_clean_text` and `count_redactions` "
                    "for both clean strings and strings containing a fake `sk-` API key. "
                    "Mark `r4` completed and run `python -m pytest -q tests/test_v30_redaction_and_git_inspect.py`."
                ),
                (
                    "Final check after restart — add task `r5` (empty-string edge test and final verification) in `todo_write`. "
                    "Add an assertion for `is_clean_text('') is True` and `count_redactions('') == 0` in "
                    "`tests/test_v30_redaction_and_git_inspect.py`, mark `r5` completed in `todo_write`, and run "
                    "`python -m pytest -q tests/test_v30_redaction_and_git_inspect.py`."
                ),
            ],
        }

    if scenario == "compaction_trigger":
        return {
            "scenario": "compaction_trigger",
            "group": "compaction",
            "compact_threshold_tokens": 11000,
            "tool_output_max_chars": 4000,
            "max_steps": 16,
            "reopen_between_turns": False,
            "turns": [
                (
                    "Read `forge_agent/core/context.py` lines 1-220 and `forge_agent/core/loop.py` lines 250-320. "
                    "Based ONLY on those two reads (do not read other files), summarize concisely where `bind_session` "
                    "is called and what keys `state` contains inside `bind_session`. Do not edit any files yet."
                ),
                (
                    "Read `forge_agent/core/context.py` lines 221-450 and `forge_agent/core/llm.py` lines 1-140. "
                    "Based ONLY on those reads, summarize how `under_pressure` pruning and `parse_cache_usage` work. "
                    "Do not edit files yet."
                ),
                (
                    "Read `forge_agent/core/context.py` lines 550-704 and `forge_agent/core/cache_metrics.py`. "
                    "Now edit `forge_agent/core/cache_metrics.py` to add "
                    "`cache_coverage_pct(reported_prompt: int, total_prompt: int) -> float | None` returning "
                    "`rate(reported_prompt, total_prompt)`. Run `python -m pytest -q tests/test_v51_cache.py`."
                ),
                (
                    "Add unit tests in `tests/test_v51_cache.py` verifying `cache_coverage_pct(500, 1000) == 50.0`, "
                    "`cache_coverage_pct(1000, 1000) == 100.0`, and `cache_coverage_pct(0, 0) is None`. "
                    "Run `python -m pytest -q tests/test_v51_cache.py` to confirm all pass."
                ),
            ],
        }

    raise ValueError(f"Unknown scenario: {scenario!r}")


def _verify_scenario(
    scenario: str,
    ws: Path,
    turn_statuses: list[str],
    turn_answers: list[str],
    compaction_count: int,
) -> tuple[bool, str]:
    if not turn_statuses or any(s != "completed" for s in turn_statuses):
        return False, f"turn_statuses={turn_statuses}"

    if scenario == "short_qa":
        a1 = (turn_answers[0] if len(turn_answers) > 0 else "").lower()
        a2 = (turn_answers[1] if len(turn_answers) > 1 else "").lower()
        ok1 = "tools" in a1 and "history" in a1
        ok2 = (
            "prompt_cache_hit_tokens" in a2
            and "cached_tokens" in a2
            and "cache_read_input_tokens" in a2
        )
        # Ensure workspace has no tracked edits
        diff = subprocess.run(["git", "status", "--porcelain"], cwd=ws, capture_output=True, text=True)
        clean = not bool(diff.stdout.strip())
        ok = ok1 and ok2 and clean
        return ok, f"qa1={ok1},qa2={ok2},clean={clean}"

    if scenario == "continuous_dev":
        probe = (
            "from forge_agent.core.cache_metrics import miss_tokens, summarize_cache\n"
            "from forge_agent.core.cache_report import format_cache_line, aggregate_buckets\n"
            "assert miss_tokens(95, 100) == 5\n"
            "assert miss_tokens(120, 100) == 0\n"
            "assert miss_tokens(-5, 100) == 100\n"
            "assert summarize_cache(9499, 10000)['reached_95'] is False\n"
            "assert summarize_cache(9500, 10000)['reached_95'] is True\n"
            "assert summarize_cache(0, 0)['reached_95'] is False\n"
            "assert 'unreported' in format_cache_line('x', 0, 0).lower()\n"
            "agg = aggregate_buckets([\n"
            "  {'category': 'first_main', 'prompt_tokens': 1000, 'cached_tokens': 0, 'cache_reported': True},\n"
            "  {'category': 'warm_main', 'prompt_tokens': 10000, 'cached_tokens': 9500, 'cache_reported': True},\n"
            "])\n"
            "assert agg['warm_main']['reached_95'] is True\n"
            "assert aggregate_buckets([])['overall']['calls'] == 0\n"
            "print('OK')\n"
        )
        p1 = subprocess.run([sys.executable, "-c", probe], cwd=ws, capture_output=True, text=True)
        p2 = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "tests/test_v51_cache.py"],
            cwd=ws,
            capture_output=True,
            text=True,
        )
        ok = p1.returncode == 0 and p2.returncode == 0
        summary_line = p2.stdout.strip().splitlines()[-1] if p2.stdout.strip() else f"rc={p2.returncode}"
        return ok, f"probe_rc={p1.returncode},pytest={summary_line}"

    if scenario == "cross_session_resume":
        probe = (
            "from forge_agent.core.redaction import is_clean_text, count_redactions\n"
            "assert is_clean_text('hello world') is True\n"
            "assert is_clean_text('') is True\n"
            "assert count_redactions('') == 0\n"
            "s = 'key=sk-1234567890abcdefghij123456'\n"
            "assert is_clean_text(s) is False\n"
            "assert count_redactions(s) >= 1\n"
            "print('OK')\n"
        )
        p1 = subprocess.run([sys.executable, "-c", probe], cwd=ws, capture_output=True, text=True)
        p2 = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "tests/test_v30_redaction_and_git_inspect.py"],
            cwd=ws,
            capture_output=True,
            text=True,
        )
        ok = p1.returncode == 0 and p2.returncode == 0
        summary_line = p2.stdout.strip().splitlines()[-1] if p2.stdout.strip() else f"rc={p2.returncode}"
        return ok, f"probe_rc={p1.returncode},pytest={summary_line}"

    if scenario == "compaction_trigger":
        probe = (
            "from forge_agent.core.cache_metrics import cache_coverage_pct\n"
            "assert cache_coverage_pct(500, 1000) == 50.0\n"
            "assert cache_coverage_pct(1000, 1000) == 100.0\n"
            "assert cache_coverage_pct(0, 0) is None\n"
            "print('OK')\n"
        )
        p1 = subprocess.run([sys.executable, "-c", probe], cwd=ws, capture_output=True, text=True)
        p2 = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "tests/test_v51_cache.py"],
            cwd=ws,
            capture_output=True,
            text=True,
        )
        ok = compaction_count >= 1 and p1.returncode == 0 and p2.returncode == 0
        summary_line = p2.stdout.strip().splitlines()[-1] if p2.stdout.strip() else f"rc={p2.returncode}"
        return ok, f"compactions={compaction_count},probe_rc={p1.returncode},pytest={summary_line}"

    return False, "unknown_scenario"


async def _run_single_trial_inproc(
    *,
    repo_root: Path,
    forge_src: Path | None,
    git_ref_label: str,
    provider: ProviderSpec,
    scenario: str,
    trial_num: int,
    per_trial_cost_cap: float,
) -> dict[str, Any]:
    if forge_src is not None:
        sys.path.insert(0, str(forge_src.resolve()))
    else:
        sys.path.insert(0, str(repo_root.resolve()))
    # Ensure core is imported before storage to support unmodified v0.51.0 (a4754cb) circular import order.
    import forge_agent  # noqa: E402
    import forge_agent.core  # noqa: E402
    from forge_agent.config import Settings  # noqa: E402
    from forge_agent.core.approval import ApprovalManager, ApprovalResult  # noqa: E402
    from forge_agent.core.factory import assemble_harness  # noqa: E402
    from forge_agent.core.llm import OpenAICompatibleClient, estimate_llm_cost_usd  # noqa: E402
    from forge_agent.sandbox.local import LocalSandbox  # noqa: E402
    from forge_agent.storage.store import SessionStore  # noqa: E402

    # Remove sensitive keys from child environment after reading ProviderSpec.
    os.environ.pop("DEEPSEEK_API_KEY", None)
    os.environ.pop("OPENAI_API_KEY", None)

    spec = _scenario_definition(scenario)
    trial_uid = uuid.uuid4().hex[:8]
    t_trial_start = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix=f"forge_c52_{trial_uid}_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        ws = tmp_path / f"ws_{scenario}_t{trial_num}_{trial_uid}"
        _init_frozen_workspace(repo_root, FROZEN_REPO_COMMIT, ws)
        db_path = tmp_path / "bench.db"

        explicit_compact: int | None = (
            spec["compact_threshold_tokens"]
            if spec["compact_threshold_tokens"] and spec["compact_threshold_tokens"] > 0
            else None
        )
        cfg_kwargs: dict[str, Any] = {
            "_env_file": None,
            "forge_db_path": str(db_path),
            "forge_skills_dirs": "",
            "forge_enable_explorer_subagent": True,
            "forge_subagent_max_steps": 15,
            "forge_adaptive_gating_threshold": 8,
            "forge_max_steps": spec["max_steps"],
            "forge_max_token_budget": 5_000_000,
            "forge_max_cost_usd": per_trial_cost_cap,
            "forge_tool_output_max_chars": spec["tool_output_max_chars"],
            "forge_temperature": 0.0,
        }
        if explicit_compact is not None:
            cfg_kwargs["forge_compact_threshold_tokens"] = explicit_compact
        elif "forge_auto_compact_threshold" in Settings.model_fields:
            cfg_kwargs["forge_auto_compact_threshold"] = True
        cfg = Settings(**cfg_kwargs)
        if explicit_compact is None:
            cfg.model_fields_set.discard("forge_compact_threshold_tokens")

        raw_client = OpenAICompatibleClient(
            api_key=provider.api_key,
            base_url=provider.base_url,
            model=provider.model,
            temperature=0.0,
        )

        # Forensic telemetry observer wrapping llm.complete without altering wire payloads.
        observed_calls: list[dict[str, Any]] = []
        state = {
            "turn": 0,
            "prev_main_msgs": None,
            "prev_main_tools_hash": "",
            "main_call_index": 0,
        }

        class ObservingLLM:
            def __init__(self, inner: OpenAICompatibleClient) -> None:
                self._inner = inner
                self.model = inner.model
                self.base_url = inner.base_url

            async def complete(
                self,
                messages: list[dict[str, Any]],
                tools: list[dict[str, Any]],
                on_delta=None,
                on_reasoning_delta=None,
            ):
                # Infer call category cleanly from system prompt (never stores source text).
                sys0 = str(messages[0].get("content") or "") if messages else ""
                if "engineering context condenser" in sys0:
                    category = "compaction"
                elif "Explorer Subagent" in sys0 or "Worker Subagent" in sys0:
                    category = "subagent"
                else:
                    category = "first_main" if state["main_call_index"] == 0 else "warm_main"

                tools_hash = _sha256_json(tools)
                if category in {"first_main", "warm_main"}:
                    diff_info = _classify_prefix_diff(
                        state["prev_main_msgs"], state["prev_main_tools_hash"], messages, tools_hash
                    )
                else:
                    diff_info = {
                        "diff_cause": category,
                        "first_diff_index": 0,
                        "first_diff_role": "system",
                        "prev_msg_count": 0,
                        "curr_msg_count": len(messages),
                        "retained_prefix_chars": 0,
                        "uncached_tail_chars": _json_len(messages),
                    }

                resp = await self._inner.complete(
                    messages=messages,
                    tools=tools,
                    on_delta=on_delta,
                    on_reasoning_delta=on_reasoning_delta,
                )

                if category in {"first_main", "warm_main"}:
                    # Deep-copy minimal JSON snapshot in memory for next step's diff comparison.
                    state["prev_main_msgs"] = json.loads(json.dumps(messages, ensure_ascii=False))
                    state["prev_main_tools_hash"] = tools_hash
                    state["main_call_index"] += 1

                cost_usd = estimate_llm_cost_usd(
                    resp.model or self.model,
                    resp.prompt_tokens,
                    resp.completion_tokens,
                    resp.cached_tokens,
                    base_url=self.base_url,
                )
                uncached = (
                    max(0, resp.prompt_tokens - resp.cached_tokens) if resp.has_cache_usage else resp.prompt_tokens
                )
                observed_calls.append(
                    {
                        "call_seq": len(observed_calls) + 1,
                        "turn": state["turn"],
                        "category": category,
                        "requested_model": self.model,
                        "response_model": str(getattr(resp, "response_model", "") or resp.model or self.model),
                        "prompt_tokens": resp.prompt_tokens,
                        "cached_tokens": resp.cached_tokens if resp.has_cache_usage else 0,
                        "uncached_tokens": uncached,
                        "completion_tokens": resp.completion_tokens,
                        "cache_reported": bool(resp.has_cache_usage),
                        "latency_ms": resp.latency_ms,
                        "cost_usd": cost_usd,
                        "finish_reason": resp.finish_reason,
                        "tool_call_count": len(resp.tool_calls),
                        "has_reasoning": bool(resp.reasoning_content),
                        "tools_count": len(tools),
                        **diff_info,
                    }
                )
                return resp

            async def aclose(self) -> None:
                await self._inner.aclose()

        llm = ObservingLLM(raw_client)
        store = SessionStore(db_path)
        sid = store.create_session(
            workspace=str(ws),
            model=provider.model,
            title=f"v52-{scenario}-t{trial_num}",
        )["id"]

        import inspect as _inspect
        _ah_params = _inspect.signature(assemble_harness).parameters

        def _make_harness(active_store: SessionStore):
            extra_kw = {"session_id": sid} if "session_id" in _ah_params else {}
            return assemble_harness(
                cfg=cfg,
                llm=llm,
                sandbox=LocalSandbox(ws),
                store=active_store,
                approvals=ApprovalManager(),
                require_approval_for_edits=False,
                permission_mode="auto",
                enable_skills=True,
                enable_explorer=True,
                enable_worker_subagent=True,
                include_todo_tool=True,
                adaptive_file_threshold=8,
                compact_threshold_tokens=explicit_compact,
                max_steps=spec["max_steps"],
                use_user_permissions=False,
                use_user_post_hooks=False,
                use_personal_context=False,
                **extra_kw,
            )

        agent, _ = _make_harness(store)
        tool_schemas = agent.tools.to_openai_schemas()
        frozen_tools = {
            "tool_names": sorted(agent.tools.list_names()),
            "tools_count": len(tool_schemas),
            "tools_schema_sha256": _sha256_json(tool_schemas),
            "tools_schema_chars": _json_len(tool_schemas),
        }

        async def _headless_approval(_req: dict[str, Any]) -> ApprovalResult:
            return ApprovalResult(
                approved=False,
                comment="Headless policy: use built-in file tools (read_file/edit_file/write_file/grep_search) or standard pytest.",
            )

        turn_statuses: list[str] = []
        turn_answers: list[str] = []
        turn_summaries: list[dict[str, Any]] = []
        try:
            for turn_idx, prompt in enumerate(spec["turns"], start=1):
                state["turn"] = turn_idx
                if spec["reopen_between_turns"] and turn_idx > 1:
                    store = SessionStore(db_path)
                    agent, _ = _make_harness(store)
                res = await agent.run(sid, prompt, inline_approval_resolver=_headless_approval)
                turn_statuses.append(res.status)
                turn_answers.append(res.final_answer)
                turn_summaries.append(
                    {
                        "turn": turn_idx,
                        "status": res.status,
                        "steps": res.steps,
                        "prompt_tokens": res.prompt_tokens,
                        "cached_tokens": res.cached_tokens,
                        "cache_prompt_tokens": res.cache_prompt_tokens,
                        "completion_tokens": res.completion_tokens,
                        "cost_usd": res.estimated_cost_usd,
                    }
                )
                if res.status != "completed":
                    break
        finally:
            await llm.aclose()

        # Enrich observed calls with ForgeAgent's own recorded cache_reason from traces (order-aligned).
        traces = store.get_traces(sid)
        llm_traces = [t for t in traces if t["kind"] == "llm"]
        compaction_count = sum(1 for t in traces if t["kind"] == "compaction")
        for idx, call in enumerate(observed_calls):
            if idx < len(llm_traces):
                meta = llm_traces[idx].get("metadata") or {}
                call["forge_cache_reason"] = str(meta.get("cache_reason") or meta.get("purpose") or "")
                call["forge_cache_warm"] = bool(meta.get("cache_warm"))
            else:
                call["forge_cache_reason"] = ""
                call["forge_cache_warm"] = False

        success, verification_detail = _verify_scenario(
            scenario, ws, turn_statuses, turn_answers, compaction_count
        )
        session_stats = store.get_session_stats(sid)
        elapsed_ms = int((time.perf_counter() - t_trial_start) * 1000)

        return {
            "forge_version": forge_agent.__version__,
            "forge_ref": git_ref_label,
            "forge_module_origin": "git_archive" if forge_src is not None else "worktree",
            "provider_id": provider.provider_id,
            "endpoint": provider.endpoint_label,
            "requested_model": provider.model,
            "scenario": scenario,
            "scenario_group": spec["group"],
            "trial": trial_num,
            "success": success,
            "verification_detail": verification_detail,
            "compaction_count": compaction_count,
            "elapsed_ms": elapsed_ms,
            "compact_threshold_tokens": spec["compact_threshold_tokens"],
            "tool_output_max_chars": spec["tool_output_max_chars"],
            "max_steps": spec["max_steps"],
            "per_trial_cost_cap_usd": per_trial_cost_cap,
            "frozen_tools": frozen_tools,
            "turn_summaries": turn_summaries,
            "session_stats": {
                "llm_calls": session_stats.get("llm_calls"),
                "cache_hit_rate": session_stats.get("cache_hit_rate"),
                "cache_coverage": session_stats.get("cache_coverage"),
                "warm_cache_hit_rate": session_stats.get("warm_cache_hit_rate"),
                "warm_cache_coverage": session_stats.get("warm_cache_coverage"),
                "estimated_cost_usd": session_stats.get("estimated_cost_usd"),
            },
            "calls": observed_calls,
        }


def _summarize_calls(calls: list[dict[str, Any]]) -> dict[str, Any]:
    total_prompt = sum(c["prompt_tokens"] for c in calls)
    reported_prompt = sum(c["prompt_tokens"] for c in calls if c["cache_reported"])
    cached = sum(c["cached_tokens"] for c in calls if c["cache_reported"])
    uncached = sum(c["uncached_tokens"] for c in calls)
    completion = sum(c["completion_tokens"] for c in calls)
    cost = round(sum(c["cost_usd"] for c in calls), 6)
    latency_ms = sum(c["latency_ms"] for c in calls)
    coverage = round(100.0 * reported_prompt / total_prompt, 3) if total_prompt else None
    hit_rate = round(100.0 * cached / reported_prompt, 3) if reported_prompt else None
    reached_95 = bool(
        total_prompt > 0 and reported_prompt == total_prompt and cached * 100 >= 95 * reported_prompt
    )
    insufficient_data = bool(calls and reported_prompt < total_prompt)
    return {
        "calls": len(calls),
        "prompt_tokens": total_prompt,
        "reported_prompt_tokens": reported_prompt,
        "cached_tokens": cached,
        "uncached_tokens": uncached,
        "completion_tokens": completion,
        "coverage_pct": coverage,
        "hit_rate_pct": hit_rate,
        "reached_95": reached_95,
        "insufficient_data": insufficient_data,
        "cost_usd": cost,
        "latency_ms": latency_ms,
    }


def aggregate_report(trials: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    by_provider_scenario: dict[str, Any] = {}
    by_provider_continuous: dict[str, Any] = {}
    miss_by_cause: dict[str, dict[str, Any]] = {}

    providers = sorted({t["provider_id"] for t in trials})
    scenarios = [s for s in ALL_SCENARIOS if any(t["scenario"] == s for t in trials)]

    for pid in providers:
        p_trials = [t for t in trials if t["provider_id"] == pid]
        for sc in scenarios:
            st = [t for t in p_trials if t["scenario"] == sc]
            if not st:
                continue
            calls = [c for t in st for c in t["calls"]]
            cats = {
                cat: _summarize_calls([c for c in calls if c["category"] == cat])
                for cat in ("first_main", "warm_main", "subagent", "compaction")
            }
            overall = _summarize_calls(calls)
            successes = sum(1 for t in st if t["success"])
            cost_per_success = (
                round(overall["cost_usd"] / successes, 6) if successes > 0 else None
            )
            by_provider_scenario[f"{pid}:{sc}"] = {
                "provider_id": pid,
                "scenario": sc,
                "trials": len(st),
                "successes": successes,
                "success_rate_pct": round(100.0 * successes / len(st), 1),
                "cost_per_success_usd": cost_per_success,
                "overall": overall,
                "categories": cats,
            }

        # Combined continuous development acceptance view (continuous_dev + cross_session_resume)
        cont_trials = [t for t in p_trials if t["scenario_group"] == "continuous_dev"]
        if cont_trials:
            cont_calls = [c for t in cont_trials for c in t["calls"]]
            cont_cats = {
                cat: _summarize_calls([c for c in cont_calls if c["category"] == cat])
                for cat in ("first_main", "warm_main", "subagent", "compaction")
            }
            cont_overall = _summarize_calls(cont_calls)
            cont_ok = sum(1 for t in cont_trials if t["success"])
            by_provider_continuous[pid] = {
                "provider_id": pid,
                "trials": len(cont_trials),
                "successes": cont_ok,
                "success_rate_pct": round(100.0 * cont_ok / len(cont_trials), 1),
                "cost_per_success_usd": round(cont_overall["cost_usd"] / cont_ok, 6) if cont_ok else None,
                "overall": cont_overall,
                "categories": cont_cats,
                "acceptance_passed": bool(
                    cont_cats["warm_main"]["reached_95"] and not cont_cats["warm_main"]["insufficient_data"]
                ),
            }

    for t in trials:
        for c in t["calls"]:
            cause = c["diff_cause"]
            bucket = miss_by_cause.setdefault(
                cause, {"cause": cause, "calls": 0, "prompt_tokens": 0, "cached_tokens": 0, "uncached_tokens": 0}
            )
            bucket["calls"] += 1
            bucket["prompt_tokens"] += c["prompt_tokens"]
            bucket["cached_tokens"] += c["cached_tokens"]
            bucket["uncached_tokens"] += c["uncached_tokens"]

    ranked_misses = sorted(miss_by_cause.values(), key=lambda x: x["uncached_tokens"], reverse=True)
    return {
        "meta": meta,
        "continuous_dev_acceptance": by_provider_continuous,
        "by_provider_scenario": by_provider_scenario,
        "ranked_misses_by_cause": ranked_misses,
        "trials": trials,
    }


def _write_calls_csv(trials: list[dict[str, Any]], csv_path: Path) -> None:
    fields = [
        "forge_version",
        "forge_ref",
        "provider_id",
        "requested_model",
        "response_model",
        "scenario",
        "trial",
        "call_seq",
        "turn",
        "category",
        "prompt_tokens",
        "cached_tokens",
        "uncached_tokens",
        "completion_tokens",
        "cache_reported",
        "latency_ms",
        "cost_usd",
        "diff_cause",
        "first_diff_index",
        "first_diff_role",
        "forge_cache_reason",
        "tools_count",
        "tool_call_count",
        "trial_success",
    ]
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for t in trials:
            for c in t["calls"]:
                writer.writerow(
                    {
                        "forge_version": t["forge_version"],
                        "forge_ref": t["forge_ref"],
                        "provider_id": t["provider_id"],
                        "requested_model": c["requested_model"],
                        "response_model": c["response_model"],
                        "scenario": t["scenario"],
                        "trial": t["trial"],
                        "call_seq": c["call_seq"],
                        "turn": c["turn"],
                        "category": c["category"],
                        "prompt_tokens": c["prompt_tokens"],
                        "cached_tokens": c["cached_tokens"],
                        "uncached_tokens": c["uncached_tokens"],
                        "completion_tokens": c["completion_tokens"],
                        "cache_reported": c["cache_reported"],
                        "latency_ms": c["latency_ms"],
                        "cost_usd": c["cost_usd"],
                        "diff_cause": c["diff_cause"],
                        "first_diff_index": c["first_diff_index"],
                        "first_diff_role": c["first_diff_role"],
                        "forge_cache_reason": c.get("forge_cache_reason", ""),
                        "tools_count": c["tools_count"],
                        "tool_call_count": c["tool_call_count"],
                        "trial_success": t["success"],
                    }
                )


def _run_trial_worker_subprocess(
    *,
    script_path: Path,
    repo_root: Path,
    forge_src: Path | None,
    git_ref_label: str,
    provider_id: str,
    scenario: str,
    trial_num: int,
    per_trial_cost_cap: float,
    out_file: Path,
) -> dict[str, Any]:
    cmd = [
        sys.executable,
        str(script_path),
        "--worker",
        "--repo-root",
        str(repo_root),
        "--git-ref-label",
        git_ref_label,
        "--provider",
        provider_id,
        "--scenario",
        scenario,
        "--trial",
        str(trial_num),
        "--per-trial-cost-cap",
        str(per_trial_cost_cap),
        "--worker-out",
        str(out_file),
    ]
    if forge_src is not None:
        cmd.extend(["--forge-src", str(forge_src)])
    env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
    last_err: Exception | None = None
    for attempt in range(2):
        try:
            proc = subprocess.run(cmd, cwd=repo_root, env=env, capture_output=True, text=True, timeout=360)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Worker failed ({provider_id}/{scenario}/t{trial_num}, rc={proc.returncode}):\n"
                    f"STDOUT:\n{proc.stdout[-800:]}\nSTDERR:\n{proc.stderr[-800:]}"
                )
            return json.loads(out_file.read_text(encoding="utf-8"))
        except subprocess.TimeoutExpired as exc:
            last_err = exc
            if attempt == 0:
                print(f"  [TIMEOUT 360s] retrying {provider_id}/{scenario}/t{trial_num} once...", flush=True)
                continue
    raise RuntimeError(f"Worker timed out twice for {provider_id}/{scenario}/t{trial_num}") from last_err


def main() -> None:
    parser = argparse.ArgumentParser(description="ForgeAgent v0.52 real-dev prompt cache benchmark")
    parser.add_argument("--providers", default="aliyun_deepseek,aliyun_qwen", help="Comma-separated provider ids")
    parser.add_argument("--scenarios", default=",".join(ALL_SCENARIOS), help="Comma-separated scenario ids")
    parser.add_argument("--trials", type=int, default=3, help="Independent trials per (provider, scenario)")
    parser.add_argument(
        "--git-ref",
        default="worktree",
        help="Target ForgeAgent source: 'worktree' or a git commit/tag (e.g. a4754cbf8f1dbf25bef1219b8fd7ad02964f2916)",
    )
    parser.add_argument("--per-trial-cost-cap", type=float, default=0.15)
    parser.add_argument("--per-group-cost-cap", type=float, default=1.00)
    parser.add_argument("--output", type=Path, required=False)
    parser.add_argument("--csv-output", type=Path, required=False)

    # Internal single-trial worker flags
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--forge-src", type=Path, default=None)
    parser.add_argument("--git-ref-label", default="worktree")
    parser.add_argument("--provider", default="")
    parser.add_argument("--scenario", default="")
    parser.add_argument("--trial", type=int, default=1)
    parser.add_argument("--worker-out", type=Path, default=None)
    args = parser.parse_args()

    if args.worker:
        provider_spec = resolve_providers([args.provider], args.repo_root / ".env")[0]
        result = asyncio.run(
            _run_single_trial_inproc(
                repo_root=args.repo_root.resolve(),
                forge_src=args.forge_src,
                git_ref_label=args.git_ref_label,
                provider=provider_spec,
                scenario=args.scenario,
                trial_num=args.trial,
                per_trial_cost_cap=args.per_trial_cost_cap,
            )
        )
        assert args.worker_out is not None
        args.worker_out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        return

    if args.output is None:
        parser.error("--output is required in controller mode")

    repo_root = Path(__file__).resolve().parent.parent
    provider_ids = [p.strip() for p in args.providers.split(",") if p.strip()]
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    resolved_providers = resolve_providers(provider_ids, repo_root / ".env")

    with tempfile.TemporaryDirectory(prefix="forge_c52_ctrl_") as ctrl_tmp:
        ctrl_path = Path(ctrl_tmp)
        forge_src: Path | None = None
        git_ref_label = args.git_ref
        if args.git_ref != "worktree":
            forge_src = ctrl_path / "forge_src"
            _extract_git_archive(repo_root, args.git_ref, forge_src, paths=["forge_agent", "skills"])
        else:
            head_sha = subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"], cwd=repo_root, text=True
            ).strip()
            git_ref_label = f"worktree@{head_sha}"

        trials_data: list[dict[str, Any]] = []
        cost_by_provider: dict[str, float] = {p.provider_id: 0.0 for p in resolved_providers}

        for prov in resolved_providers:
            for sc in scenarios:
                for t_num in range(1, args.trials + 1):
                    if cost_by_provider[prov.provider_id] >= args.per_group_cost_cap:
                        print(
                            f"[BUDGET STOP] {prov.provider_id} reached group cap ${args.per_group_cost_cap:.2f}",
                            flush=True,
                        )
                        break
                    out_file = ctrl_path / f"res_{prov.provider_id}_{sc}_t{t_num}.json"
                    print(
                        f"[RUN] ref={git_ref_label} provider={prov.provider_id} model={prov.model} "
                        f"scenario={sc} trial={t_num}/{args.trials} ...",
                        flush=True,
                    )
                    trial_res = _run_trial_worker_subprocess(
                        script_path=Path(__file__).resolve(),
                        repo_root=repo_root,
                        forge_src=forge_src,
                        git_ref_label=git_ref_label,
                        provider_id=prov.provider_id,
                        scenario=sc,
                        trial_num=t_num,
                        per_trial_cost_cap=args.per_trial_cost_cap,
                        out_file=out_file,
                    )
                    trials_data.append(trial_res)
                    t_overall = _summarize_calls(trial_res["calls"])
                    t_warm = _summarize_calls(
                        [c for c in trial_res["calls"] if c["category"] == "warm_main"]
                    )
                    cost_by_provider[prov.provider_id] = round(
                        cost_by_provider[prov.provider_id] + t_overall["cost_usd"], 6
                    )
                    print(
                        f"  -> ok={trial_res['success']} ({trial_res['verification_detail']}) "
                        f"calls={t_overall['calls']} all_hit={t_overall['hit_rate_pct']}% "
                        f"warm_hit={t_warm['hit_rate_pct']}% warm_cov={t_warm['coverage_pct']}% "
                        f"uncached={t_overall['uncached_tokens']} cost=${t_overall['cost_usd']:.5f} "
                        f"time={trial_res['elapsed_ms']/1000:.1f}s",
                        flush=True,
                    )

        meta = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "frozen_repo_commit": FROZEN_REPO_COMMIT,
            "forge_ref": git_ref_label,
            "forge_version": trials_data[0]["forge_version"] if trials_data else "",
            "concurrency": 1,
            "trials_per_combo": args.trials,
            "per_trial_cost_cap_usd": args.per_trial_cost_cap,
            "per_group_cost_cap_usd": args.per_group_cost_cap,
            "temperature": 0.0,
            "adaptive_gating_threshold": 8,
            "providers": [
                {
                    "provider_id": p.provider_id,
                    "endpoint": p.endpoint_label,
                    "requested_model": p.model,
                }
                for p in resolved_providers
            ],
            "scenarios": [
                {
                    "scenario": sc,
                    "group": _scenario_definition(sc)["group"],
                    "compact_threshold_tokens": _scenario_definition(sc)["compact_threshold_tokens"],
                    "tool_output_max_chars": _scenario_definition(sc)["tool_output_max_chars"],
                    "max_steps": _scenario_definition(sc)["max_steps"],
                    "reopen_between_turns": _scenario_definition(sc)["reopen_between_turns"],
                    "turns": len(_scenario_definition(sc)["turns"]),
                }
                for sc in scenarios
            ],
        }
        report = aggregate_report(trials_data, meta)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.csv_output is not None:
            _write_calls_csv(trials_data, args.csv_output)
        print(f"\n[DONE] Saved report to {args.output}", flush=True)
        for pid, acc in report["continuous_dev_acceptance"].items():
            wm = acc["categories"]["warm_main"]
            ov = acc["overall"]
            print(
                f"  CONTINUOUS_DEV [{pid}]: pass={acc['acceptance_passed']} "
                f"warm_hit={wm['hit_rate_pct']}% warm_cov={wm['coverage_pct']}% "
                f"all_hit={ov['hit_rate_pct']}% uncached={ov['uncached_tokens']} "
                f"success={acc['successes']}/{acc['trials']} cost=${ov['cost_usd']:.5f}",
                flush=True,
            )


if __name__ == "__main__":
    main()
