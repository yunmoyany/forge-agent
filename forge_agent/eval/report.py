"""Portfolio-ready Markdown benchmark report formatter for Mini-SWE-Bench & E1-E4 real-ticket runs."""

from __future__ import annotations

from typing import Any


def _format_cost_per_success(agg: dict[str, Any]) -> str:
    passed = int(agg.get("passed_tasks", 0) or 0)
    if passed <= 0:
        return "无法计算"
    val = agg.get("cost_per_success_usd")
    if val is None:
        total_cost = float(agg.get("total_cost_usd", 0.0) or 0.0)
        val = total_cost / passed
    p_status = str(agg.get("pricing_status", "known") or "known")
    if p_status == "unknown":
        return f"未知单价（参考估算 ${float(val):.5f}）"
    return f"${float(val):.5f}"


def format_markdown_report(summary: dict[str, Any]) -> str:
    """Render a structured Markdown A/B strategy benchmark report suitable for README or interviews."""
    aggs: list[dict[str, Any]] = summary.get("aggregates", [])
    outcomes: list[dict[str, Any]] = summary.get("outcomes", [])
    strategies: list[str] = summary.get("strategies", [])
    task_ids: list[str] = summary.get("task_ids", [])

    experiment = summary.get("experiment") or {}
    trials = int(experiment.get("trials", 1))
    baseline = next((a for a in aggs if a["strategy_id"] == "baseline_react"), aggs[0] if aggs else None)
    base_tokens = float(baseline["avg_tokens"]) if baseline and baseline.get("avg_tokens") else 0.0
    has_unknown_pricing = any(a.get("pricing_status") == "unknown" for a in aggs)

    lines = [
        f"# ForgeAgent Mini-SWE-Bench 评测报告 (`{summary['eval_id']}`)",
        "",
        f"- **评测时间**: `{summary['created_at']}`",
        f"- **模型配置**: `{summary['provider']} / {summary['model']}`",
        f"- **沙箱模式**: `{summary['sandbox_mode']}`",
        f"- **判分协议**: `{summary.get('grading_protocol', 'legacy-workspace')}`",
        f"- **题库规模**: `{len(task_ids)}` 道隔离用例（隐藏边界测试客观判题）",
        "",
        f"每道题独立运行 {trials} 次。通过率按全部独立尝试计算，判题通过和正常结束分别统计。单个成功任务成本包含同组全部失败与重试开销；若成功数为 0，明确标为 `无法计算`。",
        "",
        "## 一、策略量化对比总览",
        "",
        "| 策略 (Strategy) | Pass@1 | 首轮通过率 | 三轮均通过 | 通过次数 | 人工返工 | 超时 / 重试 | 未命中 Token | 总预估成本 | 单成功成本（含失败/重试） | KV-Cache 命中率 | 平均步数 / 耗时 (ms) | 子代理 / 技能激活 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for a in aggs:
        cache_rate = a.get("avg_cache_hit_rate")
        cache_display = f"{cache_rate:.2f}%" if cache_rate is not None else "N/A"
        if a.get("cache_coverage") is not None:
            cache_display += f" (覆盖 {a['cache_coverage']:.1f}%)"
        first_rate = a.get("first_trial_pass_rate")
        first_str = f"{first_rate:.1f}%" if first_rate is not None else "-"
        unique_t = int(a.get("unique_tasks") or len(task_ids) or 1)
        always_t = int(a.get("always_passed_tasks", 0) or 0)
        all_rate = a.get("all_trials_pass_rate")
        all_str = f"{always_t}/{unique_t} ({all_rate:.1f}%)" if all_rate is not None else f"{always_t}/{unique_t}"
        rework = int(a.get("manual_rework_runs", int(a["total_tasks"]) - int(a["passed_tasks"])) or 0)
        cleanup_only = int(a.get("cleanup_only_runs", 0) or 0)
        rework_str = f"{rework}" + (f" (仅清理 {cleanup_only})" if cleanup_only else "")
        timeouts = int(a.get("timeout_runs", 0) or 0)
        llm_r = int(a.get("total_llm_retries", 0) or 0)
        tool_r = int(a.get("total_tool_retries", 0) or 0)
        uncached = int(a.get("total_uncached_prompt_tokens", 0) or 0)
        total_cost = float(a.get("total_cost_usd", 0.0) or 0.0)
        cost_str = f"${total_cost:.4f}" if total_cost > 0 else "$0.0000"
        cps_str = _format_cost_per_success(a)
        lines.append(
            f"| **{a['label']}** (`{a['strategy_id']}`) | **{a['pass_at_1']}%** | {first_str} | {all_str} | "
            f"{a['passed_tasks']}/{a['total_tasks']} | {rework_str} | {timeouts} / {llm_r}L+{tool_r}T | "
            f"{uncached:,} | {cost_str} | {cps_str} | {cache_display} | {a['avg_steps']} / {a['avg_latency_ms']} | "
            f"{a['total_subagent_calls']} sub / {a['total_skills_loaded']} skill |"
        )

    if has_unknown_pricing:
        lines.extend([
            "",
            "> **未知价格单列说明**：当前模型/网关未内置官方精确结算单价（`pricing_status=unknown`）。上表“参考估算”仅按 DeepSeek 公开费率（`$0.27` 输入 / `$0.07` 缓存命中 / `$1.10` 输出 per 1M tokens）作相对比较，不代表实际网关账单；请结合与价格无关的“未命中 Token”指标交叉评估。",
        ])

    lines.extend(
        [
            "",
            "## 二、逐题通过矩阵（Per-Task Matrix）",
            "",
            "| 题目 ID | 难度 | 分类 | " + " | ".join(strategies) + " |",
            "| :--- | :---: | :---: | " + " | ".join(":---:" for _ in strategies) + " |",
        ]
    )

    lookup = {(o["task_id"], o["strategy_id"], o.get("trial", 1)): o for o in outcomes}
    meta_by_task = {o["task_id"]: o for o in outcomes}
    for tid in task_ids:
        meta = meta_by_task.get(tid, {})
        cells = []
        for sid in strategies:
            marks = []
            for trial in range(1, trials + 1):
                row = lookup.get((tid, sid, trial))
                if not row:
                    marks.append("-")
                    continue
                mark = "PASS" if row["passed"] else f"FAIL({row.get('failure_reason') or 'err'})"
                if row.get("status", "completed") != "completed":
                    mark += f" [{row['status']}]"
                kv = row.get("cache_hit_rate")
                kv_text = f"{kv:.0f}%kv" if kv is not None else "N/A"
                marks.append(f"{mark} ({row['steps']} steps / {row['total_tokens']}t / {kv_text})")
            cells.append("<br>".join(marks))
        lines.append(
            f"| `{tid}` | {meta.get('difficulty', '-')} | {meta.get('category', '-')} | "
            + " | ".join(cells) + " |"
        )

    if experiment:
        lines.extend([
            "",
            "### 重复运行与配置",
            "",
            f"ForgeAgent {experiment['forge_version']}，并发 {experiment['concurrency']}。",
            "每题结果按试验轮次排列。完整配置和题目摘要保存在同名 JSON。",
            "",
        ])
        for agg in aggs:
            lines.append(
                f"- {agg['label']} · 每轮均通过 {agg.get('always_passed_tasks', 0)}/{len(task_ids)} 题，"
                f"正常结束 {agg.get('successful_runs', 0)}/{agg['total_tasks']} 次，"
                f"范围外改动 {agg.get('out_of_scope_runs', 0)} 次，测试篡改 {agg.get('test_tamper_runs', 0)} 次"
            )

    # Failure taxonomy section if any failure occurred
    has_failures = any(bool(a.get("failure_breakdown")) for a in aggs)
    if has_failures:
        lines.extend(["", "## 三、失败归因分布（Failure Taxonomy）", ""])
        for a in aggs:
            fb = a.get("failure_breakdown") or {}
            if fb:
                parts = ", ".join(f"`{k}`: {v}" for k, v in sorted(fb.items()))
                lines.append(f"- **{a['label']}** (`{a['strategy_id']}`): {parts}")

    return "\n".join(lines) + "\n"
