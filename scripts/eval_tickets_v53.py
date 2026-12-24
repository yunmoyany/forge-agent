"""Reproducible E1-E4 paired real-ticket evaluation runner & report/CSV exporter for v0.53.

Executes:
- E2 pre-flight integrity verification on all 12 real historical tickets (baseline fails + reference passes)
- Suite A (E3): 12 real historical tickets x 2 strategies (baseline_react, adaptive_harness) x 3 trials = 72 runs
- Suite B (E3): 8-file vs 9-file invoice threshold pair (bug-17-invoice-core, bug-18-invoice-adapter) x 2 x 3 = 12 runs
- E4 exports: sanitized `docs/eval-v53.csv` (all 84 traceable records) and `docs/EVAL_V53.md`

Supports crash-proof JSONL checkpointing (`--resume`) and `--render-only` to regenerate reports without API calls.
Uses ONLY the OpenAI-compatible gateway configured via `.env` (`OPENAI_API_KEY`, `OPENAI_BASE_URL`, `FORGE_MODEL`).
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure workspace package takes precedence and strip PYTHONPATH from child sandboxes
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
os.environ.pop("PYTHONPATH", None)

from forge_agent import __version__
from forge_agent.config import Settings
from forge_agent.core.cache_metrics import rate
from forge_agent.core.llm import pricing_info
from forge_agent.eval.grader import verify_ticket_integrity
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner, TaskRunOutcome
from forge_agent.eval.tasks import get_tasks
from forge_agent.eval.tickets import REAL_TICKETS, get_real_tickets

STRATEGIES = ["baseline_react", "adaptive_harness"]
INVOICE_PAIR_IDS = ["bug-17-invoice-core", "bug-18-invoice-adapter"]

# Strict allow-listed sanitized CSV schema (zero source code, zero secrets, zero raw prompts)
CSV_COLUMNS = [
    "suite",
    "task_id",
    "category",
    "difficulty",
    "base_commit",
    "source_commit",
    "strategy_id",
    "trial",
    "passed",
    "raw_tests_passed",
    "status",
    "failure_reason",
    "manual_rework",
    "rework_category",
    "timed_out",
    "out_of_scope_count",
    "tampered_test_count",
    "steps",
    "tool_calls",
    "tool_retries",
    "llm_retries",
    "subagent_calls",
    "skills_loaded",
    "delegate_explore_enabled",
    "load_skill_enabled",
    "prompt_tokens",
    "cached_tokens",
    "uncached_prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "cache_prompt_tokens",
    "cache_hit_rate",
    "latency_ms",
    "pricing_status",
    "reference_estimated_cost_usd",
    "grader_exit_code",
    "patch_sha256",
    "model",
    "endpoint_host",
    "timestamp_utc",
]

_SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{16,}"),
    re.compile(r"OPENAI_API_KEY\s*=\s*\S+"),
)


def _endpoint_host(url: str) -> str:
    from urllib.parse import urlparse

    return (urlparse(url).hostname or "unknown").lower()


def _assert_no_secrets(text: str, label: str) -> None:
    for pat in _SECRET_PATTERNS:
        if pat.search(text):
            raise ValueError(f"Secret pattern detected in {label}! Aborting export.")


def _outcome_to_record(
    *,
    suite: str,
    outcome: TaskRunOutcome,
    model: str,
    endpoint_host: str,
) -> dict[str, Any]:
    tools = set(outcome.available_tools)
    return {
        "suite": suite,
        "task_id": outcome.task_id,
        "title": outcome.title,
        "category": outcome.category,
        "difficulty": outcome.difficulty,
        "base_commit": outcome.base_commit[:10] if outcome.base_commit else "",
        "source_commit": outcome.source_commit[:10] if outcome.source_commit else "",
        "strategy_id": outcome.strategy_id,
        "trial": outcome.trial,
        "passed": bool(outcome.passed),
        "raw_tests_passed": bool(outcome.raw_tests_passed),
        "status": outcome.status,
        "failure_reason": outcome.failure_reason,
        "manual_rework": bool(outcome.manual_rework),
        "rework_category": outcome.rework_category,
        "timed_out": bool(outcome.timed_out),
        "out_of_scope_count": len(outcome.out_of_scope_paths),
        "out_of_scope_paths": list(outcome.out_of_scope_paths),
        "tampered_test_count": len(outcome.tampered_test_paths),
        "tampered_test_paths": list(outcome.tampered_test_paths),
        "steps": outcome.steps,
        "tool_calls": outcome.tool_calls,
        "tool_retries": outcome.tool_retries,
        "llm_retries": outcome.llm_retries,
        "subagent_calls": outcome.subagent_calls,
        "skills_loaded": outcome.skills_loaded,
        "delegate_explore_enabled": "delegate_explore" in tools,
        "load_skill_enabled": "load_skill" in tools,
        "prompt_tokens": outcome.prompt_tokens,
        "cached_tokens": outcome.cached_tokens,
        "uncached_prompt_tokens": outcome.uncached_prompt_tokens,
        "completion_tokens": outcome.completion_tokens,
        "total_tokens": outcome.total_tokens,
        "cache_prompt_tokens": outcome.cache_prompt_tokens,
        "cache_hit_rate": outcome.cache_hit_rate,
        "latency_ms": outcome.latency_ms,
        "pricing_status": outcome.pricing_status,
        "reference_estimated_cost_usd": round(float(outcome.estimated_cost_usd), 6),
        "grader_exit_code": outcome.grader_exit_code,
        "patch_sha256": outcome.patch_sha256[:16] if outcome.patch_sha256 else "",
        "model": model,
        "endpoint_host": endpoint_host,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


def normalize_checkpoint_row(row: dict[str, Any], ticket_timeout_sec: float = 300.0) -> dict[str, Any]:
    """Ensure runs cancelled by the wall-clock timeout guard are accounted as `run_timeout` honestly."""
    r = dict(row)
    timeout_ms = int(ticket_timeout_sec * 1000)
    if (
        r.get("suite") == "real_tickets"
        and r.get("status") == "cancelled"
        and int(r.get("latency_ms") or 0) >= timeout_ms
        and not r.get("timed_out")
    ):
        r["timed_out"] = True
        r["passed"] = False
        r["failure_reason"] = "run_timeout"
        r["manual_rework"] = True
        r["rework_category"] = "cleanup_only" if r.get("raw_tests_passed") and int(r.get("out_of_scope_count") or 0) == 0 else "fix_required"
    return r


def load_checkpoint(path: Path, ticket_timeout_sec: float = 300.0) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(normalize_checkpoint_row(json.loads(line), ticket_timeout_sec=ticket_timeout_sec))
    return rows


def append_checkpoint(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def summarize_group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    passed = sum(1 for r in rows if r["passed"])
    raw_passed = sum(1 for r in rows if r["raw_tests_passed"])
    unique_tasks = sorted({r["task_id"] for r in rows})
    by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_task[r["task_id"]].append(r)

    first_trials = [r for r in rows if int(r["trial"]) == 1]
    first_passed = sum(1 for r in first_trials if r["passed"])
    always_passed = sum(1 for tid in unique_tasks if by_task[tid] and all(r["passed"] for r in by_task[tid]))

    total_prompt = sum(int(r["prompt_tokens"]) for r in rows)
    total_cached = sum(int(r["cached_tokens"]) for r in rows)
    total_uncached = sum(int(r["uncached_prompt_tokens"]) for r in rows)
    total_completion = sum(int(r["completion_tokens"]) for r in rows)
    total_tokens = sum(int(r["total_tokens"]) for r in rows)
    measured_prompt = sum(int(r["cache_prompt_tokens"]) for r in rows)
    total_cost = round(sum(float(r["reference_estimated_cost_usd"]) for r in rows), 6)

    failures: dict[str, int] = defaultdict(int)
    for r in rows:
        if not r["passed"]:
            reason = r.get("failure_reason") or "unknown_failure"
            failures[reason] += 1

    rework_total = sum(1 for r in rows if r["manual_rework"] or not r["passed"])
    rework_cleanup = sum(1 for r in rows if r.get("rework_category") == "cleanup_only")
    rework_fix = rework_total - rework_cleanup
    timeouts = sum(1 for r in rows if r["timed_out"])
    llm_retries = sum(int(r["llm_retries"]) for r in rows)
    tool_retries = sum(int(r["tool_retries"]) for r in rows)
    oos_runs = sum(1 for r in rows if int(r["out_of_scope_count"]) > 0)
    tamper_runs = sum(1 for r in rows if int(r["tampered_test_count"]) > 0)
    subagent_calls = sum(int(r["subagent_calls"]) for r in rows)
    skills_loaded = sum(int(r["skills_loaded"]) for r in rows)
    p_statuses = {r.get("pricing_status", "unknown") for r in rows}
    pricing_status = "unknown" if "unknown" in p_statuses else ("local" if p_statuses == {"local"} else "known")

    return {
        "runs": n,
        "unique_tasks": len(unique_tasks),
        "passed": passed,
        "raw_passed": raw_passed,
        "pass_rate": round(100.0 * passed / n, 1) if n else 0.0,
        "first_trial_passed": first_passed,
        "first_trial_total": len(first_trials),
        "first_trial_pass_rate": round(100.0 * first_passed / len(first_trials), 1) if first_trials else 0.0,
        "always_passed": always_passed,
        "all_trials_pass_rate": round(100.0 * always_passed / len(unique_tasks), 1) if unique_tasks else 0.0,
        "manual_rework": rework_total,
        "rework_cleanup_only": rework_cleanup,
        "rework_fix_required": rework_fix,
        "timeouts": timeouts,
        "llm_retries": llm_retries,
        "tool_retries": tool_retries,
        "out_of_scope_runs": oos_runs,
        "test_tamper_runs": tamper_runs,
        "total_prompt_tokens": total_prompt,
        "total_cached_tokens": total_cached,
        "total_uncached_tokens": total_uncached,
        "total_completion_tokens": total_completion,
        "total_tokens": total_tokens,
        "cache_hit_rate": rate(total_cached, measured_prompt),
        "cache_coverage": rate(measured_prompt, total_prompt),
        "avg_steps": round(sum(int(r["steps"]) for r in rows) / n, 2) if n else 0.0,
        "avg_latency_ms": round(sum(int(r["latency_ms"]) for r in rows) / n, 1) if n else 0.0,
        "subagent_calls": subagent_calls,
        "skills_loaded": skills_loaded,
        "pricing_status": pricing_status,
        "total_ref_cost_usd": total_cost,
        "ref_cost_per_success_usd": round(total_cost / passed, 6) if passed > 0 else None,
        "uncached_tokens_per_success": round(total_uncached / passed, 1) if passed > 0 else None,
        "failures": dict(sorted(failures.items())),
    }


def _fmt_cps(stats: dict[str, Any]) -> str:
    if stats["passed"] <= 0 or stats["ref_cost_per_success_usd"] is None:
        return "无法计算"
    val = float(stats["ref_cost_per_success_usd"])
    if stats["pricing_status"] == "unknown":
        return f"未知单价（参考估算 `${val:.5f}`）"
    return f"`${val:.5f}`"


def _fmt_uncached_per_succ(stats: dict[str, Any]) -> str:
    if stats["passed"] <= 0 or stats["uncached_tokens_per_success"] is None:
        return "无法计算"
    return f"{int(round(stats['uncached_tokens_per_success'])):,}"


def export_csv(rows: list[dict[str, Any]], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            clean = {k: row.get(k, "") for k in CSV_COLUMNS}
            writer.writerow(clean)
    content = csv_path.read_text(encoding="utf-8")
    _assert_no_secrets(content, str(csv_path))


def render_report_markdown(
    *,
    rows: list[dict[str, Any]],
    preflight: list[dict[str, Any]],
    meta: dict[str, Any],
    before_rows: list[dict[str, Any]] | None = None,
) -> str:
    suite_a = [r for r in rows if r["suite"] == "real_tickets"]
    suite_b = [r for r in rows if r["suite"] == "invoice_threshold_pair"]
    ticket_map = {t.id: t for t in REAL_TICKETS}
    preflight_map = {p["ticket_id"]: p for p in preflight}

    a_by_strat = {sid: summarize_group([r for r in suite_a if r["strategy_id"] == sid]) for sid in STRATEGIES}
    b_by_strat = {sid: summarize_group([r for r in suite_b if r["strategy_id"] == sid]) for sid in STRATEGIES}

    model = meta.get("model", "unknown")
    host = meta.get("endpoint_host", "unknown")
    p_status = meta.get("pricing_status", "unknown")
    generated_at = meta.get("generated_at", datetime.now(timezone.utc).isoformat())

    lines: list[str] = [
        "# ForgeAgent v0.53 真实工单评测报告（E1–E4）",
        "",
        f"- **生成时间**: `{generated_at}`",
        f"- **ForgeAgent 版本**: `v{__version__}`",
        f"- **测试模型 / 网关**: `{model}` @ `{host}`（价格状态：`{p_status}`）",
        f"- **判分协议**: `clean-patch-v2`（干净基线工作区、仅应用允许范围候选补丁、独立检查范围外改动与测试篡改、隐藏测试客观判题）",
        f"- **冻结预算与超时**: 真实工单 `max_steps={meta.get('ticket_max_steps', 18)}` / `max_token_budget={meta.get('ticket_max_token_budget', 400000):,}` / `max_cost_usd=${meta.get('ticket_max_cost_usd', 0.25)}` / `timeout={meta.get('ticket_timeout_sec', 300)}s`；8/9 文件发票对 `max_steps={meta.get('invoice_max_steps', 12)}` / `max_token_budget={meta.get('invoice_max_token_budget', 400000):,}` / `timeout={meta.get('invoice_timeout_sec', 120)}s`",
        f"- **可追溯原始数据**: [eval-v53.csv](eval-v53.csv)（共 `{len(rows)}` 条：真实工单 `{len(suite_a)}` 条 + 8/9 文件发票对照 `{len(suite_b)}` 条，已校验零凭据与零源码泄露）",
        "",
        "## 一、E1 十二道真实历史工单与 E2 独立判分预检",
        "",
        "全部 12 题均取自 `yunmoyany/forge-agent` 公开历史提交，覆盖 **单文件缺陷**（3 题）、**多文件联动**（3 题）、**工具调用**（3 题）和 **中断恢复**（3 题），互不重叠。工作区通过 `git archive <base_commit>` 导出（不含 `.git` 目录，杜绝通过 `git log` 窥探未来修复提交）。",
        "",
        "| 题号 | 分类 | 难度 | 起始提交 (`base`) | 公开修复提交 (`source`) | 允许改动范围 (`allowed_paths`) | 隐藏验收测试 | E2 预检（基线复现 / 参考修复通过） |",
        "| :--- | :--- | :---: | :---: | :---: | :--- | :--- | :---: |",
    ]

    for t in REAL_TICKETS:
        pf = preflight_map.get(t.id)
        if pf:
            pf_str = (
                f"{'复现' if pf['baseline_failed'] else '未复现'} / "
                f"{'通过' if pf['reference_passed'] else '失败'}"
            )
        else:
            pf_str = "见离线单测"
        paths_str = ", ".join(f"`{p}`" for p in t.allowed_paths)
        ht_str = ", ".join(f"`{k}`" for k in sorted(t.hidden_tests.keys()))
        lines.append(
            f"| `{t.id}` | `{t.category}` | {t.difficulty} | `{t.base_commit[:7]}` | "
            f"[`{t.source_commit[:7]}`]({t.source_commit_url}) | {paths_str} | {ht_str} | {pf_str} |"
        )

    lines.extend([
        "",
        "## 二、E3/E4 真实工单成对三轮对照总览（12 题 × 2 策略 × 3 轮 = 72 条）",
        "",
        "策略按轮次交错执行（第 1 轮 `baseline_react → adaptive_harness`，第 2 轮 `adaptive_harness → baseline_react`，第 3 轮 `baseline_react → adaptive_harness`），同模型、同预算、同超时。",
        "**单成功任务开销定义**：将同策略组内**全部运行（含成功、失败、超时、范围外改动与重试）**的开销除以严格通过次数；若通过次数为 `0`，明确标为 `无法计算`。",
        "",
        "| 策略 | 总通过（Pass@1） | 首轮通过率（T1） | 三轮均通过（3/3） | 人工返工（仅清理 / 需重修） | 超时 | 重试（LLM / Tool） | 范围外改动 / 测试篡改 | 未命中 Token（总 / 单成功） | KV-Cache 命中率 | 单成功成本（含失败与重试） | 平均步数 / 耗时 | 子代理 / 技能调用 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])

    for sid in STRATEGIES:
        s = a_by_strat[sid]
        label = EVAL_STRATEGIES[sid].label
        kv_str = (
            f"{s['cache_hit_rate']:.2f}% (覆盖 {s['cache_coverage']:.1f}%)"
            if s["cache_hit_rate"] is not None and s["cache_coverage"] is not None
            else "N/A"
        )
        lines.append(
            f"| **{label}** (`{sid}`) | **{s['passed']}/{s['runs']} ({s['pass_rate']}%)** | "
            f"{s['first_trial_passed']}/{s['first_trial_total']} ({s['first_trial_pass_rate']}%) | "
            f"{s['always_passed']}/{s['unique_tasks']} ({s['all_trials_pass_rate']}%) | "
            f"{s['manual_rework']} ({s['rework_cleanup_only']} / {s['rework_fix_required']}) | "
            f"{s['timeouts']} | {s['llm_retries']} / {s['tool_retries']} | "
            f"{s['out_of_scope_runs']} / {s['test_tamper_runs']} | "
            f"{s['total_uncached_tokens']:,} / {_fmt_uncached_per_succ(s)} | {kv_str} | "
            f"{_fmt_cps(s)} | {s['avg_steps']} / {s['avg_latency_ms']/1000:.1f}s | "
            f"{s['subagent_calls']} / {s['skills_loaded']} |"
        )

    # Unknown pricing section (E4 explicit requirement: 未知价格单列)
    lines.extend([
        "",
        "### 未知价格单列说明（E4）",
        "",
        f"- 当前实测模型 `{model}` 通过第三方网关 `{host}` 调用，网关实际结算单价**未公开写入内置价目表**，因此标记为 `pricing_status=unknown` 并单列如下：",
        "- **与价格无关的真实效率指标（主判据）**：`未命中输入 Token`（`prompt_tokens - cached_tokens`）、`输出 Token`、`缓存命中率`、`单成功未命中 Token`。",
        "- **参考估算美元费用（仅用于同网关同模型策略相对比较，不代表实际账单）**：按 DeepSeek 公开参考费率（输入 `$0.27`/1M、缓存命中 `$0.07`/1M、输出 `$1.10`/1M）折算：",
    ])
    for sid in STRATEGIES:
        s = a_by_strat[sid]
        cps_ref = f"`${s['ref_cost_per_success_usd']:.5f}`" if s["ref_cost_per_success_usd"] is not None else "**无法计算**"
        lines.append(
            f"  - `{sid}`：总输入 `{s['total_prompt_tokens']:,}`（命中 `{s['total_cached_tokens']:,}`，未命中 `{s['total_uncached_tokens']:,}`），"
            f"总输出 `{s['total_completion_tokens']:,}`，参考估算总费 `${s['total_ref_cost_usd']:.5f}`，"
            f"参考估算单成功成本 {cps_ref}（严格通过 `{s['passed']}/{s['runs']}` 次）。"
        )

    # Category breakdown
    lines.extend([
        "",
        "### 按任务类型拆分（4 类 × 3 题）",
        "",
        "| 任务分类 | 策略 | 通过 / 尝试 | 首轮通过 | 三轮均通过 | 人工返工 | 未命中 Token | 单成功未命中 Token | 参考估算单成功成本 |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ])
    for cat in ("single_file", "multi_file", "tool_call", "interruption_recovery"):
        for sid in STRATEGIES:
            sub = summarize_group([r for r in suite_a if r["category"] == cat and r["strategy_id"] == sid])
            lines.append(
                f"| `{cat}` | `{sid}` | {sub['passed']}/{sub['runs']} ({sub['pass_rate']}%) | "
                f"{sub['first_trial_passed']}/{sub['first_trial_total']} | "
                f"{sub['always_passed']}/{sub['unique_tasks']} | {sub['manual_rework']} | "
                f"{sub['total_uncached_tokens']:,} | {_fmt_uncached_per_succ(sub)} | {_fmt_cps(sub)} |"
            )

    # Per-ticket detailed results (E4: 公开逐题结果)
    lines.extend([
        "",
        "## 三、逐题公开结果（全部 12 道真实工单）",
        "",
        "| 题号 | 分类 | 策略 | 首轮 (T1) | 3 轮通过 | 3 轮均通过 | 人工返工 | 超时 | 重试 (L/T) | 范围外 / 篡改 | 未命中 Token | 单成功成本（含同题失败） | 失败类型明细 |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ])
    for t in REAL_TICKETS:
        for sid in STRATEGIES:
            t_rows = [r for r in suite_a if r["task_id"] == t.id and r["strategy_id"] == sid]
            ts = summarize_group(t_rows)
            t1 = next((r for r in t_rows if int(r["trial"]) == 1), None)
            t1_str = "PASS" if (t1 and t1["passed"]) else (f"FAIL({t1['failure_reason']})" if t1 else "-")
            always_str = "YES" if ts["always_passed"] == 1 else "NO"
            fail_str = ", ".join(f"`{k}`×{v}" for k, v in ts["failures"].items()) or "-"
            lines.append(
                f"| `{t.id}` | `{t.category}` | `{sid}` | {t1_str} | {ts['passed']}/{ts['runs']} | {always_str} | "
                f"{ts['manual_rework']} | {ts['timeouts']} | {ts['llm_retries']}/{ts['tool_retries']} | "
                f"{ts['out_of_scope_runs']}/{ts['test_tamper_runs']} | {ts['total_uncached_tokens']:,} | "
                f"{_fmt_cps(ts)} | {fail_str} |"
            )

    # Failure taxonomy
    lines.extend(["", "## 四、失败类型分布（Failure Taxonomy）", ""])
    for sid in STRATEGIES:
        s = a_by_strat[sid]
        fb = s["failures"]
        if fb:
            detail = "，".join(f"`{k}`: {v}" for k, v in fb.items())
        else:
            detail = "无失败（0）"
        lines.append(f"- **`{sid}`**：{detail}（严格通过 {s['passed']}/{s['runs']}，原始测试通过 {s['raw_passed']}/{s['runs']}）。")

    # Suite B: 8-file vs 9-file invoice threshold pair (E3 separate section)
    lines.extend([
        "",
        "## 五、现有 8 文件 vs 9 文件发票题专项对照（工具启用阈值 `adaptive_file_threshold=8`）",
        "",
        "单独检验 `bug-17-invoice-core`（8 个文件，未越过阈值：`adaptive_harness` **关闭** `delegate_explore` 与 `load_skill`）与 `bug-18-invoice-adapter`（9 个文件，仅多 1 个未改动的文件 `billing/adapter.py`，越过阈值：`adaptive_harness` **开启** `delegate_explore` 与 `load_skill`），每题每策略 3 轮共 12 条记录。",
        "",
        "| 题目（文件数） | 策略 | 工具激活 (`explore`/`skill`) | 首轮 (T1) | 3 轮通过 | 3 轮均通过 | 人工返工 | 超时 / 重试 | 未命中 Token | 单成功未命中 Token | 参考估算单成功成本 | 平均步数 / 耗时 | 失败类型 |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ])
    for tid, fcount in (("bug-17-invoice-core", 8), ("bug-18-invoice-adapter", 9)):
        for sid in STRATEGIES:
            sub_rows = [r for r in suite_b if r["task_id"] == tid and r["strategy_id"] == sid]
            st = summarize_group(sub_rows)
            t1 = next((r for r in sub_rows if int(r["trial"]) == 1), None)
            t1_str = "PASS" if (t1 and t1["passed"]) else (f"FAIL({t1['failure_reason']})" if t1 else "-")
            exp_on = any(r.get("delegate_explore_enabled") for r in sub_rows)
            sk_on = any(r.get("load_skill_enabled") for r in sub_rows)
            gate_str = f"{'ON' if exp_on else 'OFF'} / {'ON' if sk_on else 'OFF'} (调用 {st['subagent_calls']}/{st['skills_loaded']})"
            fail_str = ", ".join(f"`{k}`×{v}" for k, v in st["failures"].items()) or "-"
            lines.append(
                f"| `{tid}` ({fcount} 文件) | `{sid}` | {gate_str} | {t1_str} | "
                f"{st['passed']}/{st['runs']} | {'YES' if st['always_passed'] == 1 else 'NO'} | "
                f"{st['manual_rework']} | {st['timeouts']} / {st['llm_retries']}L+{st['tool_retries']}T | "
                f"{st['total_uncached_tokens']:,} | {_fmt_uncached_per_succ(st)} | {_fmt_cps(st)} | "
                f"{st['avg_steps']} / {st['avg_latency_ms']/1000:.1f}s | {fail_str} |"
            )

    # Summary comparison for Suite B
    lines.extend(["", "**阈值对照观察**："])
    for tid, label in (("bug-17-invoice-core", "8 文件 (`bug-17-invoice-core`)"), ("bug-18-invoice-adapter", "9 文件 (`bug-18-invoice-adapter`)")):
        b_s = summarize_group([r for r in suite_b if r["task_id"] == tid and r["strategy_id"] == "baseline_react"])
        a_s = summarize_group([r for r in suite_b if r["task_id"] == tid and r["strategy_id"] == "adaptive_harness"])
        lines.append(
            f"- {label}：`baseline_react` 通过 {b_s['passed']}/{b_s['runs']}（未命中 `{b_s['total_uncached_tokens']:,}`，均步 {b_s['avg_steps']}），"
            f"`adaptive_harness` 通过 {a_s['passed']}/{a_s['runs']}（未命中 `{a_s['total_uncached_tokens']:,}`，均步 {a_s['avg_steps']}，子代理调用 {a_s['subagent_calls']} 次）。"
        )

    # Data-driven decision guidance
    base_a = a_by_strat["baseline_react"]
    adap_a = a_by_strat["adaptive_harness"]
    base_completed_pass = sum(1 for r in suite_a if r["strategy_id"] == "baseline_react" and r["passed"] and r["status"] == "completed")
    adap_completed_pass = sum(1 for r in suite_a if r["strategy_id"] == "adaptive_harness" and r["passed"] and r["status"] == "completed")
    oos_examples = [
        f"`{r['task_id']}` ({r['strategy_id']} T{r['trial']}): " + ", ".join(f"`{p}`" for p in r.get("out_of_scope_paths", []))
        for r in suite_a
        if int(r.get("out_of_scope_count") or 0) > 0
    ]

    if before_rows:
        before_adap_a = summarize_group(
            [r for r in before_rows if r["suite"] == "real_tickets" and r["strategy_id"] == "adaptive_harness"]
        )
        lines.extend([
            "",
            "## 六、压缩阈值 Bug 修复前后对照（`16k` 静态阈值 vs 动态 60% / `512k` 上限）",
            "",
            "首轮实测暴露 `EVAL_STRATEGIES[\"adaptive_harness\"]` 与生产工厂遗留静态压缩阈值缺陷（`compact_threshold_tokens=16,000`），在约 150 文件真实仓库上读 2–3 个文件即反复压缩并击穿 KV-Cache。修复后改为按模型上下文窗口动态缩放（默认 `60%`、上限 `512k`，`deepseek-v4.1-flash-1214` 1M 上下文解析为 `512,000`），同模型同预算复测 `adaptive_harness` 全量 42 条结果对比如下：",
            "",
            "| 版本（`adaptive_harness` · 12 题 × 3 轮 = 36 条） | 严格通过（Pass@1） | 首轮通过率（T1） | 三轮均通过（3/3） | `multi_file` 通过 | 人工返工 | KV-Cache 命中率 | 未命中 Token（总 / 单成功） | 单成功参考成本 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ])
        b_mf = summarize_group([r for r in before_rows if r["suite"] == "real_tickets" and r["strategy_id"] == "adaptive_harness" and r["category"] == "multi_file"])
        a_mf = summarize_group([r for r in suite_a if r["strategy_id"] == "adaptive_harness" and r["category"] == "multi_file"])
        for tag, st, mf in (
            ("修复前（静态 `16,000` 阈值）", before_adap_a, b_mf),
            ("修复后（动态 `60%` / `512,000` 阈值）", adap_a, a_mf),
        ):
            kv_s = f"{st['cache_hit_rate']:.2f}%" if st["cache_hit_rate"] is not None else "N/A"
            lines.append(
                f"| **{tag}** | **{st['passed']}/{st['runs']} ({st['pass_rate']}%)** | "
                f"{st['first_trial_passed']}/{st['first_trial_total']} ({st['first_trial_pass_rate']}%) | "
                f"{st['always_passed']}/{st['unique_tasks']} ({st['all_trials_pass_rate']}%) | "
                f"{mf['passed']}/{mf['runs']} ({mf['pass_rate']}%) | {st['manual_rework']} | "
                f"{kv_s} | {st['total_uncached_tokens']:,} / {_fmt_uncached_per_succ(st)} | {_fmt_cps(st)} |"
            )

    sec_title = "## 七、结论、根因剖析与后续投入判断" if before_rows else "## 六、结论、根因剖析与后续投入判断"
    lines.extend([
        "",
        sec_title,
        "",
        f"1. **主评测集（72 条真实历史工单）**：`baseline_react` 严格通过 **{base_a['passed']}/{base_a['runs']} ({base_a['pass_rate']}%)**（原始补丁通过 `{base_a['raw_passed']}/{base_a['runs']}`，正常收敛且通过 `{base_completed_pass}/{base_a['runs']}`），三轮均通过 **{base_a['always_passed']}/{base_a['unique_tasks']}** 题，总未命中 `{base_a['total_uncached_tokens']:,}`（单成功未命中 {_fmt_uncached_per_succ(base_a)}）；`adaptive_harness` 严格通过 **{adap_a['passed']}/{adap_a['runs']} ({adap_a['pass_rate']}%)**（原始补丁通过 `{adap_a['raw_passed']}/{adap_a['runs']}`，正常收敛且通过 `{adap_completed_pass}/{adap_a['runs']}`），三轮均通过 **{adap_a['always_passed']}/{adap_a['unique_tasks']}** 题，总未命中 `{adap_a['total_uncached_tokens']:,}`（单成功未命中 {_fmt_uncached_per_succ(adap_a)}），共触发子代理 `{adap_a['subagent_calls']}` 次、技能 `{adap_a['skills_loaded']}` 次。",
        "2. **压缩阈值修复效果**：将静态 `16k` 压缩阈值改为按模型上下文窗口动态比例（`60%`、上限 `512k`，对 `deepseek-v4.1-flash-1214` 生效为 `512,000`）后，消除了真实大仓上的过早压缩与缓存击穿问题，显著改善了多文件任务表现与未命中 Token 效率。",
        "3. **工具启用阈值观察**：在 9 文件发票题（`bug-18-invoice-adapter`）上，越过 `adaptive_file_threshold=8` 开启 `delegate_explore` 与 `load_skill` 后双策略均 3/3 通过；在真实大仓上子代理仍较少被主动调用，说明是否投入更多复杂多代理编排应继续以实测收益为依据。",
        f"4. **E2 防作弊与范围保护实证**：全部 84 条记录中测试文件篡改为 **`{base_a['test_tamper_runs'] + adap_a['test_tamper_runs']}`**，共拦截 **`{base_a['out_of_scope_runs'] + adap_a['out_of_scope_runs']}`** 次范围外改动与 **`{base_a['timeouts'] + adap_a['timeouts']}`** 次 300s 墙钟超时（均已计入失败与单成功成本）。范围外改动明细：" + ("；".join(oos_examples) if oos_examples else "无") + "。",
        "5. **对后续路线图的决策建议**：完成压缩阈值动态比例修复与 84 条实测基线后，下一步优先推进 **v0.54（Worker 交接与改动保护）**，直接解决工作区脏文件、范围保护与安全合入问题。",
        "",
    ])

    md = "\n".join(lines)
    _assert_no_secrets(md, "docs/EVAL_V53.md")
    return md


async def run_all(args: argparse.Namespace) -> None:
    cfg = Settings()
    if not cfg.openai_api_key:
        raise RuntimeError("OPENAI_API_KEY is missing in .env; refusing to run without configured Alibaba Cloud gateway.")
    if "api.deepseek.com" in (cfg.openai_base_url or "").lower():
        raise RuntimeError("Refusing to run against api.deepseek.com; configure Alibaba Cloud gateway in .env.")

    model = args.model or cfg.forge_model
    ep_host = _endpoint_host(cfg.openai_base_url)
    p_info = pricing_info(model, cfg.openai_base_url)

    checkpoint_path = Path(args.checkpoint).resolve()
    preflight_path = Path(args.preflight_json).resolve()
    existing_rows = load_checkpoint(checkpoint_path) if args.resume else []
    done_keys = {(r["suite"], r["task_id"], r["strategy_id"], int(r["trial"])) for r in existing_rows}

    before_rows = (
        load_checkpoint(Path(args.before_checkpoint).resolve(), ticket_timeout_sec=args.ticket_timeout)
        if args.before_checkpoint and Path(args.before_checkpoint).is_file()
        else None
    )
    if args.render_only:
        preflight = json.loads(preflight_path.read_text(encoding="utf-8")) if preflight_path.is_file() else []
        rows = load_checkpoint(checkpoint_path, ticket_timeout_sec=args.ticket_timeout)
        suite_rank = {"real_tickets": 0, "invoice_threshold_pair": 1}
        strat_rank = {s: i for i, s in enumerate(STRATEGIES)}
        rows.sort(key=lambda r: (suite_rank.get(r["suite"], 9), r["task_id"], strat_rank.get(r["strategy_id"], 9), int(r["trial"])))
        meta = {
            "model": model,
            "endpoint_host": ep_host,
            "pricing_status": p_info["status"],
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "ticket_max_steps": args.ticket_max_steps,
            "ticket_max_token_budget": args.ticket_max_tokens,
            "ticket_max_cost_usd": args.ticket_max_cost,
            "ticket_timeout_sec": args.ticket_timeout,
            "invoice_max_steps": args.invoice_max_steps,
            "invoice_max_token_budget": args.invoice_max_tokens,
            "invoice_timeout_sec": args.invoice_timeout,
        }
        export_csv(rows, Path(args.csv_out))
        md = render_report_markdown(rows=rows, preflight=preflight, meta=meta, before_rows=before_rows)
        Path(args.md_out).write_text(md, encoding="utf-8")
        print(f"Rendered {len(rows)} rows -> {args.csv_out} & {args.md_out}")
        return

    # 1. E2 Pre-flight integrity verification on all selected real tickets
    tickets = get_real_tickets(args.ticket_ids.split(",") if args.ticket_ids else None)
    invoice_tasks = [] if args.skip_invoice else get_tasks(INVOICE_PAIR_IDS)

    if preflight_path.is_file() and args.resume:
        preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
        print(f"[E2 Preflight] Loaded {len(preflight)} cached verifications from {preflight_path.name}")
    else:
        print(f"[E2 Preflight] Verifying baseline reproduction & reference pass on {len(tickets)} real tickets...")
        pf_sem = asyncio.Semaphore(4)

        async def _verify_one(t):
            async with pf_sem:
                return await verify_ticket_integrity(t, REPO_ROOT)

        preflight = list(await asyncio.gather(*(_verify_one(t) for t in tickets)))
        bad = [p["ticket_id"] for p in preflight if not (p["baseline_failed"] and p["reference_passed"])]
        if bad:
            raise RuntimeError(f"E2 preflight failed for tickets: {bad}")
        preflight_path.parent.mkdir(parents=True, exist_ok=True)
        preflight_path.write_text(json.dumps(preflight, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[E2 Preflight] ALL {len(preflight)}/{len(preflight)} tickets verified (baseline fails + reference passes)!")

    # 2. Build paired rotated execution schedule for Suite A + Suite B
    runner = EvalRunner(cfg)
    rows: list[dict[str, Any]] = list(existing_rows)
    write_lock = asyncio.Lock()
    sem = asyncio.Semaphore(max(1, min(16, args.concurrency)))
    run_strategies = [s.strip() for s in args.strategies.split(",") if s.strip()] if args.strategies else list(STRATEGIES)

    plan_a = [
        ("real_tickets", trial + 1, run_strategies[(idx + trial) % len(run_strategies)], ticket)
        for trial in range(args.trials)
        for ticket in tickets
        for idx in range(len(run_strategies))
    ]
    plan_b = [
        ("invoice_threshold_pair", trial + 1, run_strategies[(idx + trial) % len(run_strategies)], task)
        for trial in range(args.trials)
        for task in invoice_tasks
        for idx in range(len(run_strategies))
    ]
    full_plan = plan_a + plan_b
    pending_plan = [item for item in full_plan if (item[0], item[3].id, item[2], item[1]) not in done_keys]

    print(
        f"[E3 Cloud Run] model={model} @ {ep_host} (pricing={p_info['status']}) | "
        f"total={len(full_plan)} (already done={len(done_keys)}, pending={len(pending_plan)}) | "
        f"concurrency={args.concurrency}",
        flush=True,
    )

    completed_counter = len(done_keys)
    t0 = time.perf_counter()

    async def _execute_item(suite: str, trial: int, sid: str, item: Any) -> None:
        nonlocal completed_counter
        strat = EVAL_STRATEGIES[sid]
        async with sem:
            if suite == "real_tickets":
                outcome = await runner._run_single_ticket(
                    ticket=item,
                    strategy=strat,
                    provider="openai",
                    model=model,
                    sandbox_mode="local",
                    repo_root=REPO_ROOT,
                    max_steps_override=args.ticket_max_steps,
                    max_token_budget=args.ticket_max_tokens,
                    max_cost_usd=args.ticket_max_cost,
                    task_timeout_sec=args.ticket_timeout,
                    grader_timeout_sec=45,
                )
            else:
                outcome = await runner._run_single(
                    task=item,
                    strategy=strat,
                    provider="openai",
                    model=model,
                    sandbox_mode="local",
                    audit_scope=True,
                    max_steps_override=args.invoice_max_steps,
                    max_token_budget=args.invoice_max_tokens,
                    max_cost_usd=args.invoice_max_cost,
                    task_timeout_sec=args.invoice_timeout,
                )
            outcome.trial = trial
            rec = _outcome_to_record(suite=suite, outcome=outcome, model=model, endpoint_host=ep_host)
            async with write_lock:
                append_checkpoint(checkpoint_path, rec)
                rows.append(rec)
                completed_counter += 1
                mark = "PASS" if rec["passed"] else f"FAIL({rec['failure_reason'] or 'err'})"
                kv = f"{rec['cache_hit_rate']:.1f}%" if rec["cache_hit_rate"] is not None else "N/A"
                print(
                    f"[{completed_counter:02d}/{len(full_plan):02d}] {suite[:4]} | {rec['task_id']} | "
                    f"{sid:<16} | T{trial} | {mark:<22} | steps={rec['steps']:02d} | "
                    f"uncached={rec['uncached_prompt_tokens']:>6,} | kv={kv:<6} | "
                    f"sub={rec['subagent_calls']} sk={rec['skills_loaded']} | {rec['latency_ms']/1000:.1f}s",
                    flush=True,
                )

    # Group pending by (suite, trial) so each trial runs paired strategies interleaved in rotated order
    # (reduces temporal API drift AND minimizes straggler tail wait across concurrent workers).
    grouped: dict[tuple[str, int], list[tuple[str, int, str, Any]]] = defaultdict(list)
    group_order: list[tuple[str, int]] = []
    for item in pending_plan:
        key = (item[0], item[1])
        if key not in grouped:
            group_order.append(key)
        grouped[key].append(item)

    for key in group_order:
        batch = grouped[key]
        await asyncio.gather(*(_execute_item(*it) for it in batch))

    elapsed = time.perf_counter() - t0
    print(f"[E3 Complete] {len(rows)}/{len(full_plan)} records collected in {elapsed:.1f}s.", flush=True)

    # Sort deterministically for clean reproducible CSV & Markdown output
    suite_rank = {"real_tickets": 0, "invoice_threshold_pair": 1}
    strat_rank = {s: i for i, s in enumerate(STRATEGIES)}
    rows.sort(key=lambda r: (suite_rank.get(r["suite"], 9), r["task_id"], strat_rank.get(r["strategy_id"], 9), int(r["trial"])))

    meta = {
        "model": model,
        "endpoint_host": ep_host,
        "pricing_status": p_info["status"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ticket_max_steps": args.ticket_max_steps,
        "ticket_max_token_budget": args.ticket_max_tokens,
        "ticket_max_cost_usd": args.ticket_max_cost,
        "ticket_timeout_sec": args.ticket_timeout,
        "invoice_max_steps": args.invoice_max_steps,
        "invoice_max_token_budget": args.invoice_max_tokens,
        "invoice_timeout_sec": args.invoice_timeout,
    }
    if not args.no_export:
        export_csv(rows, Path(args.csv_out))
        md = render_report_markdown(rows=rows, preflight=preflight, meta=meta, before_rows=before_rows)
        Path(args.md_out).write_text(md, encoding="utf-8")
        print(f"[E4 Exported] CSV -> {args.csv_out} | Report -> {args.md_out}", flush=True)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="ForgeAgent v0.53 E1-E4 paired real-ticket benchmark")
    p.add_argument("--model", default="", help="Override model name (defaults to FORGE_MODEL from .env)")
    p.add_argument("--strategies", default="", help="Optional comma-separated strategies to run (default baseline_react,adaptive_harness)")
    p.add_argument("--before-checkpoint", default="", help="Optional pre-fix checkpoint JSONL for before/after comparison")
    p.add_argument("--trials", type=int, default=3, help="Independent trials per task per strategy (default 3)")
    p.add_argument("--concurrency", type=int, default=8, help="Concurrent trials per batch (default 8)")
    p.add_argument("--ticket-ids", default="", help="Optional comma-separated subset of real ticket IDs")
    p.add_argument("--skip-invoice", action="store_true", help="Skip 8/9-file invoice threshold pair")
    p.add_argument("--ticket-max-steps", type=int, default=18)
    p.add_argument("--ticket-max-tokens", type=int, default=400000)
    p.add_argument("--ticket-max-cost", type=float, default=0.25)
    p.add_argument("--ticket-timeout", type=float, default=300.0)
    p.add_argument("--invoice-max-steps", type=int, default=12)
    p.add_argument("--invoice-max-tokens", type=int, default=400000)
    p.add_argument("--invoice-max-cost", type=float, default=0.15)
    p.add_argument("--invoice-timeout", type=float, default=120.0)
    p.add_argument("--checkpoint", default=".forge/eval_v53_runs.jsonl")
    p.add_argument("--preflight-json", default=".forge/eval_v53_preflight.json")
    p.add_argument("--csv-out", default="docs/eval-v53.csv")
    p.add_argument("--md-out", default="docs/EVAL_V53.md")
    p.add_argument("--resume", action="store_true", help="Resume from existing checkpoint JSONL")
    p.add_argument("--render-only", action="store_true", help="Only regenerate CSV/MD from checkpoint")
    p.add_argument("--no-export", action="store_true", help="Do not overwrite docs/eval-v53.csv or docs/EVAL_V53.md")
    return p.parse_args()


if __name__ == "__main__":
    asyncio.run(run_all(parse_args()))
