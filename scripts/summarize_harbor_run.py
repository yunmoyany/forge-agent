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
import statistics
import tomllib
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any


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
    fallback_model: str | None = None
    trial_dirs = sorted(p for p in job_dir.iterdir() if p.is_dir()) if job_dir.is_dir() else []
    for trial_dir in trial_dirs:
        f_summary = _load_json(trial_dir / "agent" / "forge_summary.json")
        if detected_model is None and f_summary and f_summary.get("model"):
            detected_model = str(f_summary["model"])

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
                "failed_tests": failed_tests[:12],
                "error": (f_summary or {}).get("error"),
                "final_answer": ((f_summary or {}).get("final_answer") or "")[:500],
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
        "model": model_name,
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


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--job-dir", type=Path, required=True)
    ap.add_argument("--tasks-dir", type=Path, required=True)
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
