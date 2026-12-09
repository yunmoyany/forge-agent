"""Portfolio-ready Markdown benchmark report formatter for Mini-SWE-Bench runs."""

from __future__ import annotations

from typing import Any


def format_markdown_report(summary: dict[str, Any]) -> str:
    """Render a structured Markdown A/B strategy benchmark report suitable for README or interviews."""
    aggs: list[dict[str, Any]] = summary.get("aggregates", [])
    outcomes: list[dict[str, Any]] = summary.get("outcomes", [])
    strategies: list[str] = summary.get("strategies", [])
    task_ids: list[str] = summary.get("task_ids", [])

    baseline = next((a for a in aggs if a["strategy_id"] == "baseline_react"), aggs[0] if aggs else None)
    base_tokens = float(baseline["avg_tokens"]) if baseline and baseline.get("avg_tokens") else 0.0

    lines = [
        f"# ForgeAgent Mini-SWE-Bench 评测报告 (`{summary['eval_id']}`)",
        "",
        f"- **评测时间**: `{summary['created_at']}`",
        f"- **模型配置**: `{summary['provider']} / {summary['model']}`",
        f"- **沙箱模式**: `{summary['sandbox_mode']}`",
        f"- **判分协议**: `{summary.get('grading_protocol', 'legacy-workspace')}`",
        f"- **题库规模**: `{len(task_ids)}` 道跨语言隔离 BugFix 用例（`pytest` / `node --test` + 100% 隐藏边界测试客观判题）",
        "",
        "## 一、策略量化对比总览",
        "",
        "| 策略 (Strategy) | Pass@1 | 通过题数 | 平均步数 | 平均 Token | 相对基线 Token 变化 | KV-Cache 命中率 | 平均耗时 (ms) | 总预估成本 | 子代理 / 技能激活 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for a in aggs:
        if base_tokens > 0 and baseline and a["strategy_id"] != baseline["strategy_id"]:
            delta_pct = ((float(a["avg_tokens"]) - base_tokens) / base_tokens) * 100.0
            delta_str = f"{delta_pct:+.1f}%"
        else:
            delta_str = "baseline"
        cache_rate = float(a.get("avg_cache_hit_rate", 0.0))
        total_cost = float(a.get("total_cost_usd", 0.0))
        cost_str = f"${total_cost:.4f}" if total_cost > 0 else "$0.0000"
        lines.append(
            f"| **{a['label']}** (`{a['strategy_id']}`) | **{a['pass_at_1']}%** | "
            f"{a['passed_tasks']}/{a['total_tasks']} | {a['avg_steps']} | "
            f"{a['avg_tokens']} | {delta_str} | {cache_rate:.1f}% | {a['avg_latency_ms']} | "
            f"{cost_str} | {a['total_subagent_calls']} sub / {a['total_skills_loaded']} skill |"
        )

    lines.extend(
        [
            "",
            "## 二、逐题通过矩阵（Per-Task Matrix）",
            "",
            "| 题目 ID | 难度 | 分类 | " + " | ".join(strategies) + " |",
            "| :--- | :---: | :---: | " + " | ".join(":---:" for _ in strategies) + " |",
        ]
    )

    lookup: dict[tuple[str, str], dict[str, Any]] = {
        (o["task_id"], o["strategy_id"]): o for o in outcomes
    }
    meta_by_task: dict[str, dict[str, Any]] = {o["task_id"]: o for o in outcomes}

    for tid in task_ids:
        meta = meta_by_task.get(tid, {})
        cells: list[str] = []
        for sid in strategies:
            o = lookup.get((tid, sid))
            if not o:
                cells.append("-")
            else:
                mark = "PASS" if o["passed"] else f"FAIL({o.get('failure_reason') or 'err'})"
                cache_pct = float(o.get("cache_hit_rate", 0.0))
                cache_tag = f" / {cache_pct:.0f}%kv" if cache_pct > 0 else ""
                cells.append(f"{mark} ({o['steps']}s / {o['total_tokens']}t{cache_tag})")
        lines.append(
            f"| `{tid}` | {meta.get('difficulty', '-')} | {meta.get('category', '-')} | "
            + " | ".join(cells)
            + " |"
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
