"""Summarize a Harbor benchmark run (with ForgeAgent bridge metrics and failure attribution).

Usage:
    python scripts/summarize_harbor_run.py \
        --job-dir /path/to/jobs/forge_tb30_run1 \
        --tasks-dir /path/to/subset30 \
        --out-json /path/to/summary.json \
        --out-md /path/to/report.md
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import tomllib
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from forge_agent.core.redaction import redact_text as _forge_redact_text
except Exception:  # Standalone invocation without forge_agent on PYTHONPATH
    _forge_redact_text = None

_FALLBACK_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"Bearer\s+[A-Za-z0-9._-]{16,}|(?:api[_-]?key|token|secret)\s*[=:]\s*['\"]?[A-Za-z0-9._-]{12,}['\"]?)",
    re.IGNORECASE,
)


def _scrub_text(value: Any) -> str:
    text = str(value or "")
    if not text:
        return ""
    if _forge_redact_text is not None:
        text = _forge_redact_text(text)
    return _FALLBACK_SECRET_RE.sub("[REDACTED]", text)


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _parse_ts(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _task_meta(tasks_dir: Path, task_name: str) -> dict[str, Any]:
    p = tasks_dir / task_name / "task.toml"
    if not p.is_file():
        return {}
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
        return data.get("metadata") or {}
    except Exception:
        return {}


def _failed_tests(trial_dir: Path) -> list[str]:
    ctrf = _load_json(trial_dir / "verifier" / "ctrf.json")
    names: list[str] = []
    if ctrf:
        tests = ((ctrf.get("results") or {}).get("tests")) or []
        for t in tests:
            if t.get("status") == "failed":
                names.append(str(t.get("name") or t.get("file_path") or "unknown"))
    if not names:
        stdout_p = trial_dir / "verifier" / "test-stdout.txt"
        if stdout_p.is_file():
            for line in stdout_p.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("FAILED "):
                    names.append(line.split(" ")[1][:160])
    return names


def _is_agent_timed_out(
    *,
    exc_type: str,
    status: str,
    agent_elapsed_s: float | None,
    task_timeout_s: float,
) -> bool:
    if exc_type == "AgentTimeoutError":
        return True
    if status in ("cancelled", "timeout_or_cancelled"):
        return True
    if (
        agent_elapsed_s is not None
        and task_timeout_s
        and agent_elapsed_s >= task_timeout_s * 0.93
    ):
        return True
    return False


def _classify_failure(
    *,
    reward: float | None,
    exc_type: str,
    f_summary: dict[str, Any] | None,
    agent_elapsed_s: float | None,
    task_timeout_s: float,
    failed_tests: list[str],
) -> str:
    if reward == 1.0:
        return "passed"
    if exc_type:
        return f"exception:{exc_type}"
    status = (f_summary or {}).get("status", "")
    if agent_elapsed_s and task_timeout_s and agent_elapsed_s >= task_timeout_s * 0.93:
        return "agent_timeout"
    if status and status != "completed":
        return f"harness_status:{status}"
    if failed_tests:
        return "verification_failed"
    return "verification_failed_or_stopped_early"


def summarize(job_dir: Path, tasks_dir: Path) -> dict[str, Any]:
    expected_tasks: list[str] = []
    task_timeouts: dict[str, float] = {}
    if tasks_dir.is_dir():
        for td in sorted(p for p in tasks_dir.iterdir() if p.is_dir()):
            toml_path = td / "task.toml"
            if toml_path.is_file():
                expected_tasks.append(td.name)
                try:
                    cfg = tomllib.loads(toml_path.read_text(encoding="utf-8"))
                    task_timeouts[td.name] = float((cfg.get("agent") or {}).get("timeout_sec") or 900)
                except Exception:
                    task_timeouts[td.name] = 900.0

    outcomes: list[dict[str, Any]] = []
    seen_tasks: set[str] = set()
    detected_model: str | None = None
    detected_profile: str | None = None
    fallback_model: str | None = None
    trial_dirs = sorted(p for p in job_dir.iterdir() if p.is_dir()) if job_dir.is_dir() else []
    for trial_dir in trial_dirs:
        f_summary = _load_json(trial_dir / "agent" / "forge_summary.json")
        if detected_model is None and f_summary and f_summary.get("model"):
            detected_model = str(f_summary["model"])
        if detected_profile is None and f_summary and f_summary.get("harness_profile"):
            detected_profile = str(f_summary["harness_profile"])

        res = _load_json(trial_dir / "result.json")
        if not res:
            continue
        cfg = res.get("config") or {}
        if fallback_model is None:
            ag_cfg = cfg.get("agent") or {}
            if ag_cfg.get("model_name"):
                fallback_model = str(ag_cfg["model_name"])

        task_name = str((cfg.get("task") or {}).get("name") or res.get("task_name") or "").split("/")[-1]
        if not task_name:
            # Fallback: strip __<suffix> from directory name
            task_name = trial_dir.name.split("__")[0]
        seen_tasks.add(task_name)

        rewards = ((res.get("verifier_result") or {}).get("rewards")) or {}
        reward = rewards.get("reward")
        exc = res.get("exception_info") or {}
        exc_type = str(exc.get("exception_type") or "")
        ag_exec = res.get("agent_execution") or {}
        agent_elapsed = None
        st, en = _parse_ts(ag_exec.get("started_at")), _parse_ts(ag_exec.get("finished_at"))
        if st is not None and en is not None:
            agent_elapsed = round(en - st, 2)

        traces = _load_json(trial_dir / "agent" / "forge_traces.json")
        failed_tests = _failed_tests(trial_dir)
        meta = _task_meta(tasks_dir, task_name)
        to_sec = task_timeouts.get(task_name, 900.0)
        status = (f_summary or {}).get("status")
        agent_timed_out = _is_agent_timed_out(
            exc_type=exc_type,
            status=str(status or ""),
            agent_elapsed_s=agent_elapsed,
            task_timeout_s=to_sec,
        )
        failure_class = _classify_failure(
            reward=reward if isinstance(reward, (int, float)) else None,
            exc_type=exc_type,
            f_summary=f_summary,
            agent_elapsed_s=agent_elapsed,
            task_timeout_s=to_sec,
            failed_tests=failed_tests,
        )
        traces_list = traces if isinstance(traces, list) else []
        tool_calls = sum(1 for t in traces_list if t.get("kind") in {"tool", "mcp"})

        prompt_tokens = (f_summary or {}).get("prompt_tokens")
        completion_tokens = (f_summary or {}).get("completion_tokens")
        cached_tokens = (f_summary or {}).get("cached_tokens")
        has_token_counts = any(v is not None for v in (prompt_tokens, completion_tokens, cached_tokens))
        if has_token_counts:
            uncached_prompt_tokens: int | None = max(0, (prompt_tokens or 0) - (cached_tokens or 0))
            effective_tokens: int | None = uncached_prompt_tokens + (completion_tokens or 0)
        else:
            uncached_prompt_tokens = None
            effective_tokens = None

        outcomes.append(
            {
                "task": task_name,
                "trial_id": trial_dir.name,
                "reward": reward,
                "passed": reward == 1.0,
                "exception_type": exc_type or None,
                "agent_timed_out": agent_timed_out,
                "category": str(meta.get("category") or "unknown"),
                "difficulty": str(meta.get("difficulty") or "unknown"),
                "agent_elapsed_s": agent_elapsed,
                "verifier_reward_mode": res.get("verifier_environment_mode"),
                "steps": (f_summary or {}).get("steps"),
                "status": status,
                "total_tokens": (f_summary or {}).get("total_tokens"),
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "cached_tokens": cached_tokens,
                "cache_prompt_tokens": (f_summary or {}).get("cache_prompt_tokens"),
                "uncached_prompt_tokens": uncached_prompt_tokens,
                "effective_tokens": effective_tokens,
                "estimated_cost_usd": (f_summary or {}).get("estimated_cost_usd"),
                "tool_calls": tool_calls,
                "failure_class": failure_class,
                "failed_tests": [_scrub_text(t) for t in failed_tests[:12]],
                "error": _scrub_text((f_summary or {}).get("error")) or None,
                "final_answer": _scrub_text((f_summary or {}).get("final_answer") or "")[:500],
            }
        )

    for task_name in expected_tasks:
        if task_name in seen_tasks:
            continue
        meta = _task_meta(tasks_dir, task_name)
        outcomes.append(
            {
                "task": task_name,
                "trial_id": None,
                "reward": None,
                "passed": False,
                "exception_type": "MissingTrialResult",
                "agent_timed_out": False,
                "category": str(meta.get("category") or "unknown"),
                "difficulty": str(meta.get("difficulty") or "unknown"),
                "agent_elapsed_s": None,
                "verifier_reward_mode": None,
                "steps": None,
                "status": None,
                "total_tokens": None,
                "prompt_tokens": None,
                "completion_tokens": None,
                "cached_tokens": None,
                "cache_prompt_tokens": None,
                "uncached_prompt_tokens": None,
                "effective_tokens": None,
                "estimated_cost_usd": None,
                "tool_calls": 0,
                "failure_class": "missing_trial_result",
                "failed_tests": [],
                "error": "No trial result.json found in job_dir",
                "final_answer": "",
            }
        )

    n_total = len(outcomes)
    n_passed = sum(1 for o in outcomes if o["passed"])
    prompt_tokens_sum = sum(o.get("cache_prompt_tokens") or 0 for o in outcomes)
    cached_tokens_sum = sum(o.get("cached_tokens") or 0 for o in outcomes)
    n_agent_timeouts = sum(1 for o in outcomes if o.get("agent_timed_out"))
    n_budget_exceeded = sum(1 for o in outcomes if o.get("status") == "budget_exceeded")
    n_missing_trials = sum(1 for o in outcomes if o.get("failure_class") == "missing_trial_result")
    total_uncached_prompt_tokens = sum(o.get("uncached_prompt_tokens") or 0 for o in outcomes)
    total_effective_tokens = sum(o.get("effective_tokens") or 0 for o in outcomes)

    def _mean(vals: list[float]) -> float | None:
        vals = [v for v in vals if isinstance(v, (int, float))]
        return round(statistics.fmean(vals), 2) if vals else None

    def _group_rate(key: str) -> dict[str, dict[str, Any]]:
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for o in outcomes:
            groups[o[key]].append(o)
        out_g: dict[str, dict[str, Any]] = {}
        for k in sorted(groups):
            g = groups[k]
            out_g[k] = {
                "total": len(g),
                "passed": sum(1 for o in g if o["passed"]),
                "pass_rate": round(sum(1 for o in g if o["passed"]) / len(g), 4),
            }
        return out_g

    elapsed_vals = [o["agent_elapsed_s"] for o in outcomes if o.get("agent_elapsed_s") is not None]
    model_name = detected_model or fallback_model or "unknown"
    summary = {
        "job_dir": str(job_dir),
        "model": _scrub_text(model_name),
        "harness_profile": detected_profile or "minimal",
        "n_total": n_total,
        "n_passed": n_passed,
        "pass_rate": round(n_passed / n_total, 4) if n_total else 0.0,
        "n_exceptions": sum(1 for o in outcomes if o["exception_type"]),
        "n_agent_timeouts": n_agent_timeouts,
        "n_budget_exceeded": n_budget_exceeded,
        "n_missing_trials": n_missing_trials,
        "avg_steps": _mean([o["steps"] for o in outcomes if o.get("steps") is not None]),
        "avg_total_tokens": _mean([o["total_tokens"] for o in outcomes if o.get("total_tokens") is not None]),
        "total_tokens": sum(o.get("total_tokens") or 0 for o in outcomes),
        "total_uncached_prompt_tokens": total_uncached_prompt_tokens,
        "total_effective_tokens": total_effective_tokens,
        "overall_kv_cache_hit_rate": round(cached_tokens_sum / prompt_tokens_sum, 4) if prompt_tokens_sum else None,
        "avg_agent_elapsed_s": _mean([o["agent_elapsed_s"] for o in outcomes if o.get("agent_elapsed_s") is not None]),
        "median_agent_elapsed_s": round(statistics.median(elapsed_vals), 2) if elapsed_vals else None,
        "total_estimated_cost_usd": round(sum(o.get("estimated_cost_usd") or 0.0 for o in outcomes), 4),
        "failure_breakdown": dict(Counter(o["failure_class"] for o in outcomes)),
        "by_category": _group_rate("category"),
        "by_difficulty": _group_rate("difficulty"),
        "outcomes": sorted(outcomes, key=lambda o: o["task"]),
    }
    return summary


def render_markdown(summary: dict[str, Any], provider_label: str = "") -> str:
    provider_suffix = f"（{provider_label}）" if provider_label else ""
    avg_steps = summary["avg_steps"] if summary.get("avg_steps") is not None else "N/A"
    avg_total_tokens = summary["avg_total_tokens"] if summary.get("avg_total_tokens") is not None else "N/A"
    avg_elapsed = summary["avg_agent_elapsed_s"] if summary.get("avg_agent_elapsed_s") is not None else "N/A"
    median_elapsed = summary["median_agent_elapsed_s"] if summary.get("median_agent_elapsed_s") is not None else "N/A"
    lines = [
        f"# ForgeAgent × Terminal-Bench（{summary['n_total']} 题精选集）实测报告",
        "",
        f"- 模型：`{summary['model']}`{provider_suffix}",
        f"- 评测器：Harbor 官方隔离 Docker 环境 + 题目原生 `tests/test.sh` 隐藏判分",
        f"- **Pass@1：{summary['n_passed']}/{summary['n_total']}（{summary['pass_rate'] * 100:.1f}%）**",
        f"- 异常终止题数：{summary['n_exceptions']} ｜ Agent 超时题数：{summary.get('n_agent_timeouts', 0)} ｜ "
        f"预算触顶题数：{summary.get('n_budget_exceeded', 0)} ｜ 缺失结果题数：{summary.get('n_missing_trials', 0)}",
        f"- 平均步数：{avg_steps} ｜ 平均总 Token：{avg_total_tokens} ｜ 整体 KV-Cache 命中率："
        + (f"{summary['overall_kv_cache_hit_rate'] * 100:.2f}%" if summary["overall_kv_cache_hit_rate"] is not None else "N/A"),
        f"- 累计总 Token：{summary.get('total_tokens', 0):,} ｜ 未缓存输入 Token：{summary.get('total_uncached_prompt_tokens', 0):,} ｜ "
        f"有效 Token（未缓存输入 + 输出）：{summary.get('total_effective_tokens', 0):,}",
        f"- 平均单题 Agent 执行耗时：{avg_elapsed}s（中位数 {median_elapsed}s）",
        "",
        "## 难度维度通过率",
        "",
        "| 难度 | 通过 / 总数 | 通过率 |",
        "|---|---:|---:|",
    ]
    for k, v in summary["by_difficulty"].items():
        lines.append(f"| {k} | {v['passed']}/{v['total']} | {v['pass_rate'] * 100:.1f}% |")
    lines += [
        "",
        "## 任务类别通过率",
        "",
        "| 类别 | 通过 / 总数 | 通过率 |",
        "|---|---:|---:|",
    ]
    for k, v in summary["by_category"].items():
        lines.append(f"| {k} | {v['passed']}/{v['total']} | {v['pass_rate'] * 100:.1f}% |")

    lines += [
        "",
        "## 失败归因分布",
        "",
        "| 归因 | 数量 |",
        "|---|---:|",
    ]
    for k, v in sorted(summary["failure_breakdown"].items(), key=lambda kv: -kv[1]):
        lines.append(f"| {k} | {v} |")

    lines += [
        "",
        "## 逐题明细",
        "",
        "| 题目 | 结果 | 类别 / 难度 | 步数 | 工具调用 | 总 Token | 有效 Token | 缓存命中率 | Agent 耗时(s) | 失败测试 / 说明 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for o in summary["outcomes"]:
        if o["passed"]:
            tags: list[str] = []
            if o.get("agent_timed_out"):
                tags.append("timeout")
            if o.get("status") == "budget_exceeded":
                tags.append("budget_exceeded")
            result_status = f"PASS ({', '.join(tags)})" if tags else "PASS"
        else:
            result_status = "FAIL"
        cache_str = (
            f"{(o.get('cached_tokens') or 0) / o['cache_prompt_tokens'] * 100:.1f}%"
            if o.get("cache_prompt_tokens")
            else "-"
        )
        note = o["failure_class"]
        if o["passed"]:
            if o.get("agent_timed_out") and o.get("status") == "budget_exceeded":
                note = "passed (agent_timed_out, budget_exceeded)"
            elif o.get("agent_timed_out"):
                note = f"passed (agent_timed_out, status={o.get('status') or 'unknown'})"
            elif o.get("status") == "budget_exceeded":
                note = "passed (budget_exceeded)"
        else:
            if o["failed_tests"]:
                note = o["failed_tests"][0][:80] + (
                    f" 等 {len(o['failed_tests'])} 项" if len(o["failed_tests"]) > 1 else ""
                )
            if o.get("agent_timed_out") and "timeout" not in note.lower():
                note = f"{note} (agent_timed_out)"
        steps_str = str(o["steps"]) if o.get("steps") is not None else "-"
        total_tok_str = str(o["total_tokens"]) if o.get("total_tokens") is not None else "-"
        eff_tok_str = str(o["effective_tokens"]) if o.get("effective_tokens") is not None else "-"
        elapsed_str = str(o["agent_elapsed_s"]) if o.get("agent_elapsed_s") is not None else "-"
        lines.append(
            f"| `{o['task']}` | {result_status} | {o['category']} / {o['difficulty']} | {steps_str} | "
            f"{o.get('tool_calls') or 0} | {total_tok_str} | {eff_tok_str} | {cache_str} | "
            f"{elapsed_str} | {note} |"
        )
    return "\n".join(lines) + "\n"


def _num_delta(a: float | int | None, b: float | int | None, digits: int = 4) -> float | None:
    if a is None or b is None:
        return None
    return round(float(b) - float(a), digits)


def _pct_delta(base: float | int | None, head: float | int | None) -> float | None:
    if base is None or head is None or float(base) == 0.0:
        return None
    return round(((float(head) - float(base)) / float(base)) * 100.0, 2)


def compare_summaries(
    baseline: dict[str, Any],
    harness: dict[str, Any],
    *,
    strict_denominator: bool = True,
) -> dict[str, Any]:
    """Build a paired ablation comparison between two Harbor run summary JSON objects."""
    base_list = [
        str(o["task"])
        for o in (baseline.get("outcomes") or [])
        if isinstance(o, dict) and o.get("task")
    ]
    head_list = [
        str(o["task"])
        for o in (harness.get("outcomes") or [])
        if isinstance(o, dict) and o.get("task")
    ]
    base_has_dups = len(base_list) != len(set(base_list))
    head_has_dups = len(head_list) != len(set(head_list))
    base_outcomes = {
        str(o["task"]): o
        for o in (baseline.get("outcomes") or [])
        if isinstance(o, dict) and o.get("task")
    }
    head_outcomes = {
        str(o["task"]): o
        for o in (harness.get("outcomes") or [])
        if isinstance(o, dict) and o.get("task")
    }
    base_tasks = set(base_outcomes.keys())
    head_tasks = set(head_outcomes.keys())
    only_in_baseline = sorted(base_tasks - head_tasks)
    only_in_harness = sorted(head_tasks - base_tasks)
    common_tasks = sorted(base_tasks & head_tasks)
    denominator_match = bool(base_tasks) and (base_tasks == head_tasks) and not base_has_dups and not head_has_dups

    if strict_denominator and not denominator_match:
        dup_note = f", duplicate_trials=(baseline={base_has_dups}, harness={head_has_dups})"
        raise ValueError(
            "Ablation denominator mismatch: "
            f"baseline={len(base_list)} trials/{len(base_tasks)} tasks, harness={len(head_list)} trials/{len(head_tasks)} tasks, "
            f"only_in_baseline={only_in_baseline[:8]}, only_in_harness={only_in_harness[:8]}{dup_note}."
        )

    fixed: list[str] = []
    regressed: list[str] = []
    both_pass: list[str] = []
    both_fail: list[str] = []
    per_task: list[dict[str, Any]] = []

    for task in common_tasks:
        bo = base_outcomes[task]
        ho = head_outcomes[task]
        b_pass = bool(bo.get("passed"))
        h_pass = bool(ho.get("passed"))
        if not b_pass and h_pass:
            flip = "FIXED"
            fixed.append(task)
        elif b_pass and not h_pass:
            flip = "REGRESSED"
            regressed.append(task)
        elif b_pass and h_pass:
            flip = "BOTH_PASS"
            both_pass.append(task)
        else:
            flip = "BOTH_FAIL"
            both_fail.append(task)

        b_c_prompt = bo.get("cache_prompt_tokens") or 0
        h_c_prompt = ho.get("cache_prompt_tokens") or 0
        b_cache_rate = round((bo.get("cached_tokens") or 0) / b_c_prompt, 4) if b_c_prompt else None
        h_cache_rate = round((ho.get("cached_tokens") or 0) / h_c_prompt, 4) if h_c_prompt else None

        per_task.append(
            {
                "task": _scrub_text(task),
                "category": _scrub_text(ho.get("category") or bo.get("category") or "unknown"),
                "difficulty": _scrub_text(ho.get("difficulty") or bo.get("difficulty") or "unknown"),
                "flip": flip,
                "baseline_passed": b_pass,
                "harness_passed": h_pass,
                "baseline_steps": bo.get("steps"),
                "harness_steps": ho.get("steps"),
                "steps_delta": _num_delta(bo.get("steps"), ho.get("steps"), digits=1),
                "baseline_effective_tokens": bo.get("effective_tokens"),
                "harness_effective_tokens": ho.get("effective_tokens"),
                "effective_tokens_delta": _num_delta(
                    bo.get("effective_tokens"), ho.get("effective_tokens"), digits=0
                ),
                "baseline_cache_hit_rate": b_cache_rate,
                "harness_cache_hit_rate": h_cache_rate,
                "baseline_cost_usd": bo.get("estimated_cost_usd"),
                "harness_cost_usd": ho.get("estimated_cost_usd"),
                "baseline_failure_class": _scrub_text(bo.get("failure_class") or ""),
                "harness_failure_class": _scrub_text(ho.get("failure_class") or ""),
            }
        )

    n_common = len(common_tasks)
    base_passed = sum(1 for t in common_tasks if base_outcomes[t].get("passed"))
    head_passed = sum(1 for t in common_tasks if head_outcomes[t].get("passed"))
    base_rate = round(base_passed / n_common, 4) if n_common else 0.0
    head_rate = round(head_passed / n_common, 4) if n_common else 0.0

    def _agg_subset(outcomes_map: dict[str, dict[str, Any]]) -> dict[str, Any]:
        rows = [outcomes_map[t] for t in common_tasks]
        steps_vals = [r["steps"] for r in rows if isinstance(r.get("steps"), (int, float))]
        elapsed_vals = [r["agent_elapsed_s"] for r in rows if isinstance(r.get("agent_elapsed_s"), (int, float))]
        c_prompt = sum(int(r.get("cache_prompt_tokens") or 0) for r in rows)
        c_hits = sum(int(r.get("cached_tokens") or 0) for r in rows)
        return {
            "total_tokens": sum(int(r.get("total_tokens") or 0) for r in rows),
            "effective_tokens": sum(int(r.get("effective_tokens") or 0) for r in rows),
            "cost_usd": round(sum(float(r.get("estimated_cost_usd") or 0.0) for r in rows), 4),
            "kv_cache_hit_rate": round(c_hits / c_prompt, 4) if c_prompt else None,
            "avg_steps": round(statistics.fmean(steps_vals), 2) if steps_vals else None,
            "avg_elapsed_s": round(statistics.fmean(elapsed_vals), 2) if elapsed_vals else None,
            "timeouts": sum(1 for r in rows if r.get("agent_timed_out")),
        }

    b_agg = _agg_subset(base_outcomes)
    h_agg = _agg_subset(head_outcomes)

    return {
        "n_tasks": n_common,
        "denominator_match": denominator_match,
        "only_in_baseline": [_scrub_text(t) for t in only_in_baseline],
        "only_in_harness": [_scrub_text(t) for t in only_in_harness],
        "baseline_model": _scrub_text(baseline.get("model") or "unknown"),
        "harness_model": _scrub_text(harness.get("model") or "unknown"),
        "baseline_profile": _scrub_text(baseline.get("harness_profile") or "baseline_react"),
        "harness_profile": _scrub_text(harness.get("harness_profile") or "full_harness"),
        "baseline_passed": base_passed,
        "harness_passed": head_passed,
        "baseline_pass_rate": base_rate,
        "harness_pass_rate": head_rate,
        "pass_rate_delta": round(head_rate - base_rate, 4),
        "pass_rate_delta_pp": round((head_rate - base_rate) * 100.0, 2),
        "net_gain_tasks": len(fixed) - len(regressed),
        "fixed": [_scrub_text(t) for t in fixed],
        "regressed": [_scrub_text(t) for t in regressed],
        "both_pass": both_pass,
        "both_fail": both_fail,
        "baseline_kv_cache_hit_rate": b_agg["kv_cache_hit_rate"],
        "harness_kv_cache_hit_rate": h_agg["kv_cache_hit_rate"],
        "kv_cache_hit_rate_delta": _num_delta(b_agg["kv_cache_hit_rate"], h_agg["kv_cache_hit_rate"], digits=4),
        "baseline_effective_tokens": b_agg["effective_tokens"],
        "harness_effective_tokens": h_agg["effective_tokens"],
        "effective_tokens_delta": h_agg["effective_tokens"] - b_agg["effective_tokens"],
        "effective_tokens_delta_pct": _pct_delta(b_agg["effective_tokens"], h_agg["effective_tokens"]),
        "baseline_total_tokens": b_agg["total_tokens"],
        "harness_total_tokens": h_agg["total_tokens"],
        "total_tokens_delta": h_agg["total_tokens"] - b_agg["total_tokens"],
        "baseline_cost_usd": b_agg["cost_usd"],
        "harness_cost_usd": h_agg["cost_usd"],
        "cost_delta_usd": round(h_agg["cost_usd"] - b_agg["cost_usd"], 4),
        "cost_delta_pct": _pct_delta(b_agg["cost_usd"], h_agg["cost_usd"]),
        "baseline_avg_steps": b_agg["avg_steps"],
        "harness_avg_steps": h_agg["avg_steps"],
        "avg_steps_delta": _num_delta(b_agg["avg_steps"], h_agg["avg_steps"], digits=2),
        "baseline_avg_elapsed_s": b_agg["avg_elapsed_s"],
        "harness_avg_elapsed_s": h_agg["avg_elapsed_s"],
        "avg_elapsed_s_delta": _num_delta(b_agg["avg_elapsed_s"], h_agg["avg_elapsed_s"], digits=2),
        "baseline_timeouts": b_agg["timeouts"],
        "harness_timeouts": h_agg["timeouts"],
        "timeouts_delta": h_agg["timeouts"] - b_agg["timeouts"],
        "per_task": per_task,
    }


def render_ablation_markdown(
    comp: dict[str, Any],
    *,
    baseline_label: str = "",
    harness_label: str = "",
) -> str:
    """Render a zero-secret-leakage Markdown paired ablation table."""
    b_lbl = _scrub_text(baseline_label or comp.get("baseline_profile") or "baseline_react")
    h_lbl = _scrub_text(harness_label or comp.get("harness_profile") or "full_harness")

    def _fmt_pct(v: float | None) -> str:
        return f"{v * 100:.2f}%" if v is not None else "N/A"

    def _fmt_signed_pp(v: float | None) -> str:
        if v is None:
            return "N/A"
        sign = "+" if v > 0 else ""
        return f"{sign}{v * 100:.2f}pp"

    def _fmt_signed(v: float | int | None, suffix: str = "") -> str:
        if v is None:
            return "N/A"
        sign = "+" if v > 0 else ""
        return f"{sign}{v}{suffix}"

    eff_pct = comp.get("effective_tokens_delta_pct")
    cost_pct = comp.get("cost_delta_pct")
    eff_delta_str = _fmt_signed(comp.get("effective_tokens_delta"))
    if eff_pct is not None:
        eff_delta_str += f" ({'+' if eff_pct > 0 else ''}{eff_pct:.1f}%)"
    cost_delta_val = float(comp["cost_delta_usd"])
    if cost_delta_val > 0:
        cost_delta_str = f"+${cost_delta_val:.4f}"
    elif cost_delta_val < 0:
        cost_delta_str = f"-${abs(cost_delta_val):.4f}"
    else:
        cost_delta_str = "$0.0000"
    if cost_pct is not None:
        cost_delta_str += f" ({'+' if cost_pct > 0 else ''}{cost_pct:.1f}%)"

    lines = [
        f"# ForgeAgent Harbor 成对消融报告（{b_lbl} vs {h_lbl} · {comp['n_tasks']} 题）",
        "",
        f"- 基线模型 / 档位：`{comp['baseline_model']}` / `{b_lbl}`",
        f"- 对比模型 / 档位：`{comp['harness_model']}` / `{h_lbl}`",
        f"- 分母一致性校验：{'严格一致' if comp['denominator_match'] else '存在差异（仅统计交集）'}（共 {comp['n_tasks']} 题）",
        "",
        "## 核心指标对照",
        "",
        f"| 指标 | {b_lbl} | {h_lbl} | 差值（Harness - Baseline） |",
        "|---|---:|---:|---:|",
        f"| Pass@1 | {comp['baseline_passed']}/{comp['n_tasks']} ({comp['baseline_pass_rate'] * 100:.1f}%) | "
        f"{comp['harness_passed']}/{comp['n_tasks']} ({comp['harness_pass_rate'] * 100:.1f}%) | "
        f"{_fmt_signed(comp['net_gain_tasks'], ' 题')} ({'+' if comp['pass_rate_delta_pp'] > 0 else ''}{comp['pass_rate_delta_pp']:.2f}pp) |",
        f"| KV-Cache 命中率 | {_fmt_pct(comp['baseline_kv_cache_hit_rate'])} | "
        f"{_fmt_pct(comp['harness_kv_cache_hit_rate'])} | {_fmt_signed_pp(comp['kv_cache_hit_rate_delta'])} |",
        f"| 有效 Token（未缓存输入+输出） | {comp['baseline_effective_tokens']:,} | "
        f"{comp['harness_effective_tokens']:,} | {eff_delta_str} |",
        f"| 估算总费用 (USD) | ${comp['baseline_cost_usd']:.4f} | "
        f"${comp['harness_cost_usd']:.4f} | {cost_delta_str} |",
        f"| 平均步数 | {comp['baseline_avg_steps'] if comp['baseline_avg_steps'] is not None else 'N/A'} | "
        f"{comp['harness_avg_steps'] if comp['harness_avg_steps'] is not None else 'N/A'} | {_fmt_signed(comp['avg_steps_delta'])} |",
        f"| 平均耗时 (s) | {comp['baseline_avg_elapsed_s'] if comp['baseline_avg_elapsed_s'] is not None else 'N/A'} | "
        f"{comp['harness_avg_elapsed_s'] if comp['harness_avg_elapsed_s'] is not None else 'N/A'} | {_fmt_signed(comp['avg_elapsed_s_delta'], 's')} |",
        f"| Agent 超时题数 | {comp['baseline_timeouts']} | {comp['harness_timeouts']} | {_fmt_signed(comp['timeouts_delta'])} |",
        "",
        "## 翻转矩阵（Per-Task Flips）",
        "",
        f"- **FIXED（基线失败 → Harness 通过）**（{len(comp['fixed'])} 题）："
        + (", ".join(f"`{t}`" for t in comp["fixed"]) if comp["fixed"] else "无"),
        f"- **REGRESSED（基线通过 → Harness 失败）**（{len(comp['regressed'])} 题）："
        + (", ".join(f"`{t}`" for t in comp["regressed"]) if comp["regressed"] else "无"),
        f"- **BOTH_PASS**：{len(comp['both_pass'])} 题 ｜ **BOTH_FAIL**：{len(comp['both_fail'])} 题",
        "",
        "## 逐题对照表",
        "",
        f"| 题目 | 类别 / 难度 | 翻转状态 | {b_lbl} | {h_lbl} | 步数变化 | 有效 Token 变化 | 归因对比 |",
        "|---|---|---|---|---|---:|---:|---|",
    ]
    for row in comp["per_task"]:
        b_res = "PASS" if row["baseline_passed"] else "FAIL"
        h_res = "PASS" if row["harness_passed"] else "FAIL"
        s_delta = _fmt_signed(row["steps_delta"]) if row["steps_delta"] is not None else "-"
        t_delta = _fmt_signed(int(row["effective_tokens_delta"])) if row["effective_tokens_delta"] is not None else "-"
        reason = f"{row['baseline_failure_class']} -> {row['harness_failure_class']}"
        lines.append(
            f"| `{row['task']}` | {row['category']} / {row['difficulty']} | **{row['flip']}** | "
            f"{b_res} | {h_res} | {s_delta} | {t_delta} | {reason} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--job-dir", type=Path, required=False, default=None)
    ap.add_argument("--tasks-dir", type=Path, required=False, default=None)
    ap.add_argument(
        "--compare-json",
        type=Path,
        nargs=2,
        metavar=("BASELINE_JSON", "HARNESS_JSON"),
        default=None,
        help="Compare two Harbor summary JSON files and emit a paired ablation report",
    )
    ap.add_argument("--baseline-label", type=str, default="")
    ap.add_argument("--harness-label", type=str, default="")
    ap.add_argument(
        "--allow-denominator-mismatch",
        action="store_true",
        help="Allow comparing summaries whose task sets differ (intersections only); disabled by default.",
    )
    ap.add_argument("--out-json", type=Path)
    ap.add_argument("--out-md", type=Path)
    ap.add_argument("--model", type=str, default=None, help="Explicitly override auto-detected model name")
    ap.add_argument(
        "--provider-label",
        type=str,
        default="",
        help="Optional provider label appended in markdown report (omitted if empty)",
    )
    args = ap.parse_args(argv)

    if args.compare_json is not None:
        base_path, head_path = args.compare_json
        base_data = _load_json(base_path)
        head_data = _load_json(head_path)
        if base_data is None:
            raise SystemExit(f"Error: failed to read baseline summary JSON: {base_path}")
        if head_data is None:
            raise SystemExit(f"Error: failed to read harness summary JSON: {head_path}")
        comp = compare_summaries(
            base_data,
            head_data,
            strict_denominator=not args.allow_denominator_mismatch,
        )
        md = render_ablation_markdown(
            comp,
            baseline_label=args.baseline_label,
            harness_label=args.harness_label,
        )
        if args.out_json:
            args.out_json.write_text(json.dumps(comp, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.out_md:
            args.out_md.write_text(md, encoding="utf-8")
        print(md)
        return

    if args.job_dir is None or args.tasks_dir is None:
        ap.error("--job-dir and --tasks-dir are required unless --compare-json is specified.")

    summary = summarize(args.job_dir, args.tasks_dir)
    if args.model:
        summary["model"] = args.model
    md = render_markdown(summary, provider_label=args.provider_label)
    if args.out_json:
        args.out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.out_md:
        args.out_md.write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
