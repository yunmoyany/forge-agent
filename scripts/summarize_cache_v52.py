"""Aggregate, sanitize, and compare v0.51.0 vs v0.52.0 real-dev cache benchmark runs.

Merges full or partial trial JSON artifacts produced by `scripts/benchmark_cache_real.py`,
verifies that exported CSV/JSON/Markdown contain zero source code or credentials, computes
exact unrounded integer acceptance (`warm_cached * 100 >= 95 * warm_prompt` with 100%
coverage), separates continuous development from short Q&A and compaction scenarios, and
ranks uncached token losses by structural cause before vs. after optimization.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path
from typing import Any

ALL_SCENARIOS = ("short_qa", "continuous_dev", "cross_session_resume", "compaction_trigger")
CATEGORIES = ("first_main", "warm_main", "subagent", "compaction")

_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9._-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"Bearer\s+[A-Za-z0-9._~+/=-]{16,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)",
    re.IGNORECASE,
)

CSV_FIELDS = [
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


def load_trials(paths: list[Path]) -> list[dict[str, Any]]:
    """Load trials from report JSON files, single-trial JSON files, or directories."""
    raw_files: list[Path] = []
    for p in paths:
        if p.is_dir():
            raw_files.extend(sorted(p.glob("*.json")))
        elif p.is_file():
            raw_files.append(p)
        else:
            raise FileNotFoundError(f"Benchmark artifact not found: {p}")

    dedup: dict[tuple[str, str, str, str, int], dict[str, Any]] = {}
    for fp in raw_files:
        data = json.loads(fp.read_text(encoding="utf-8"))
        items = data["trials"] if isinstance(data, dict) and "trials" in data else [data]
        for trial in items:
            key = (
                str(trial.get("forge_version") or ""),
                str(trial.get("provider_id") or ""),
                str(trial.get("requested_model") or ""),
                str(trial.get("scenario") or ""),
                int(trial.get("trial") or 0),
            )
            dedup[key] = trial

    scenario_order = {s: idx for idx, s in enumerate(ALL_SCENARIOS)}
    return sorted(
        dedup.values(),
        key=lambda t: (
            str(t.get("forge_version") or ""),
            str(t.get("provider_id") or ""),
            str(t.get("requested_model") or ""),
            scenario_order.get(str(t.get("scenario") or ""), 99),
            int(t.get("trial") or 0),
        ),
    )


def summarize_calls(calls: list[dict[str, Any]]) -> dict[str, Any]:
    total_prompt = sum(int(c["prompt_tokens"]) for c in calls)
    reported_prompt = sum(int(c["prompt_tokens"]) for c in calls if c.get("cache_reported"))
    cached = sum(int(c["cached_tokens"]) for c in calls if c.get("cache_reported"))
    uncached = sum(int(c["uncached_tokens"]) for c in calls)
    completion = sum(int(c["completion_tokens"]) for c in calls)
    cost = round(sum(float(c.get("cost_usd") or 0.0) for c in calls), 6)
    latency_ms = sum(int(c.get("latency_ms") or 0) for c in calls)
    coverage_pct = round(100.0 * reported_prompt / total_prompt, 3) if total_prompt else None
    hit_rate_pct = round(100.0 * cached / reported_prompt, 3) if reported_prompt else None
    reached_95 = bool(
        total_prompt > 0
        and reported_prompt == total_prompt
        and cached * 100 >= 95 * reported_prompt
    )
    insufficient_data = bool(calls and reported_prompt < total_prompt)
    return {
        "calls": len(calls),
        "prompt_tokens": total_prompt,
        "reported_prompt_tokens": reported_prompt,
        "cached_tokens": cached,
        "uncached_tokens": uncached,
        "completion_tokens": completion,
        "coverage_pct": coverage_pct,
        "hit_rate_pct": hit_rate_pct,
        "reached_95": reached_95,
        "insufficient_data": insufficient_data,
        "cost_usd": cost,
        "latency_ms": latency_ms,
    }


def summarize_group(trials: list[dict[str, Any]]) -> dict[str, Any]:
    calls = [c for t in trials for c in t.get("calls", [])]
    overall = summarize_calls(calls)
    cats = {
        cat: summarize_calls([c for c in calls if c.get("category") == cat])
        for cat in CATEGORIES
    }
    successes = sum(1 for t in trials if t.get("success"))
    compactions = sum(int(t.get("compaction_count") or 0) for t in trials)
    cost_per_success = round(overall["cost_usd"] / successes, 6) if successes > 0 else None
    warm = cats["warm_main"]
    return {
        "trials": len(trials),
        "successes": successes,
        "success_rate_pct": round(100.0 * successes / len(trials), 1) if trials else 0.0,
        "compactions": compactions,
        "cost_per_success_usd": cost_per_success,
        "cost_per_success_label": f"${cost_per_success:.5f}" if cost_per_success is not None else "无法计算",
        "overall": overall,
        "categories": cats,
        "acceptance_passed": bool(warm["reached_95"] and not warm["insufficient_data"]),
        "status_label": (
            "数据不足"
            if warm["insufficient_data"]
            else ("达标 (>=95%)" if warm["reached_95"] else "未达 95%")
        ),
    }


def rank_misses_by_cause(trials: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Any]] = {}
    for t in trials:
        for c in t.get("calls", []):
            cause = str(c.get("diff_cause") or "unknown")
            b = buckets.setdefault(
                cause,
                {
                    "cause": cause,
                    "calls": 0,
                    "prompt_tokens": 0,
                    "cached_tokens": 0,
                    "uncached_tokens": 0,
                },
            )
            b["calls"] += 1
            b["prompt_tokens"] += int(c["prompt_tokens"])
            b["cached_tokens"] += int(c["cached_tokens"]) if c.get("cache_reported") else 0
            b["uncached_tokens"] += int(c["uncached_tokens"])
    for b in buckets.values():
        b["hit_rate_pct"] = (
            round(100.0 * b["cached_tokens"] / b["prompt_tokens"], 3) if b["prompt_tokens"] else None
        )
    return sorted(buckets.values(), key=lambda x: x["uncached_tokens"], reverse=True)


def sanitize_trial_for_export(trial: dict[str, Any]) -> dict[str, Any]:
    """Strip any non-telemetry fields so exported JSON never holds source code or credentials."""
    safe_calls = []
    for c in trial.get("calls", []):
        safe_calls.append(
            {
                "call_seq": int(c["call_seq"]),
                "turn": int(c["turn"]),
                "category": str(c["category"]),
                "requested_model": str(c["requested_model"]),
                "response_model": str(c.get("response_model") or c["requested_model"]),
                "prompt_tokens": int(c["prompt_tokens"]),
                "cached_tokens": int(c["cached_tokens"]),
                "uncached_tokens": int(c["uncached_tokens"]),
                "completion_tokens": int(c["completion_tokens"]),
                "cache_reported": bool(c["cache_reported"]),
                "latency_ms": int(c["latency_ms"]),
                "cost_usd": float(c["cost_usd"]),
                "finish_reason": str(c.get("finish_reason") or ""),
                "tool_call_count": int(c.get("tool_call_count") or 0),
                "has_reasoning": bool(c.get("has_reasoning")),
                "tools_count": int(c.get("tools_count") or 0),
                "diff_cause": str(c.get("diff_cause") or ""),
                "first_diff_index": int(c.get("first_diff_index") or 0),
                "first_diff_role": str(c.get("first_diff_role") or ""),
                "prev_msg_count": int(c.get("prev_msg_count") or 0),
                "curr_msg_count": int(c.get("curr_msg_count") or 0),
                "retained_prefix_chars": int(c.get("retained_prefix_chars") or 0),
                "uncached_tail_chars": int(c.get("uncached_tail_chars") or 0),
                "forge_cache_reason": str(c.get("forge_cache_reason") or ""),
                "forge_cache_warm": bool(c.get("forge_cache_warm")),
            }
        )
    return {
        "forge_version": str(trial.get("forge_version") or ""),
        "forge_ref": str(trial.get("forge_ref") or ""),
        "provider_id": str(trial.get("provider_id") or ""),
        "endpoint": str(trial.get("endpoint") or ""),
        "requested_model": str(trial.get("requested_model") or ""),
        "scenario": str(trial.get("scenario") or ""),
        "scenario_group": str(trial.get("scenario_group") or ""),
        "trial": int(trial.get("trial") or 0),
        "success": bool(trial.get("success")),
        "verification_detail": str(trial.get("verification_detail") or ""),
        "compaction_count": int(trial.get("compaction_count") or 0),
        "elapsed_ms": int(trial.get("elapsed_ms") or 0),
        "compact_threshold_tokens": int(trial.get("compact_threshold_tokens") or 0),
        "tool_output_max_chars": int(trial.get("tool_output_max_chars") or 0),
        "max_steps": int(trial.get("max_steps") or 0),
        "per_trial_cost_cap_usd": float(trial.get("per_trial_cost_cap_usd") or 0.0),
        "frozen_tools": trial.get("frozen_tools") or {},
        "calls": safe_calls,
    }


def assert_no_secrets(text: str) -> None:
    if m := _SECRET_RE.search(text):
        raise ValueError(f"Potential secret detected in exported artifact near: {m.group(0)[:10]}...")


def write_sanitized_csv(trials: list[dict[str, Any]], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for raw in trials:
            t = sanitize_trial_for_export(raw)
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
                        "forge_cache_reason": c["forge_cache_reason"],
                        "tools_count": c["tools_count"],
                        "tool_call_count": c["tool_call_count"],
                        "trial_success": t["success"],
                    }
                )
    assert_no_secrets(csv_path.read_text(encoding="utf-8"))


def _fmt_pct(val: float | None) -> str:
    return f"{val:.3f}%" if val is not None else "n/a"


def build_comparison(before_trials: list[dict[str, Any]], after_trials: list[dict[str, Any]]) -> dict[str, Any]:
    combos = sorted(
        {(t["provider_id"], t["requested_model"]) for t in [*before_trials, *after_trials]}
    )
    per_combo: dict[str, Any] = {}
    for pid, model in combos:
        key = f"{pid}:{model}"
        b_all = [t for t in before_trials if t["provider_id"] == pid and t["requested_model"] == model]
        a_all = [t for t in after_trials if t["provider_id"] == pid and t["requested_model"] == model]

        def _pack(group_trials: list[dict[str, Any]]) -> dict[str, Any]:
            return {
                "continuous_dev_combined": summarize_group(
                    [t for t in group_trials if t.get("scenario_group") == "continuous_dev"]
                ),
                "by_scenario": {
                    sc: summarize_group([t for t in group_trials if t.get("scenario") == sc])
                    for sc in ALL_SCENARIOS
                    if any(t.get("scenario") == sc for t in group_trials)
                },
                "ranked_misses": rank_misses_by_cause(group_trials),
            }

        per_combo[key] = {
            "provider_id": pid,
            "model": model,
            "before": _pack(b_all) if b_all else None,
            "after": _pack(a_all) if a_all else None,
        }
    return {
        "combos": per_combo,
        "overall_misses_before": rank_misses_by_cause(before_trials),
        "overall_misses_after": rank_misses_by_cause(after_trials),
    }


def render_markdown(comp: dict[str, Any]) -> str:
    lines: list[str] = ["# v0.51.0 vs v0.52.0 Real-Dev Cache Summary", ""]
    lines.append("## 连续开发场景验收（`continuous_dev` + `cross_session_resume`）")
    lines.append("")
    lines.append(
        "| 供应商 / 模型 | 版本 | 后续主请求命中率 | 覆盖率 | 含首次整体命中率 | 总输入 | 未命中量 | 成功率 | 总费用 | 单成功任务成本 | 判定 |"
    )
    lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | :--- |")
    for _, entry in comp["combos"].items():
        label = f"{entry['provider_id']} (`{entry['model']}`)"
        for ver_key, ver_label in (("before", "v0.51.0"), ("after", "v0.52.0")):
            pack = entry.get(ver_key)
            if not pack:
                continue
            c = pack["continuous_dev_combined"]
            if c["trials"] == 0:
                continue
            wm = c["categories"]["warm_main"]
            ov = c["overall"]
            lines.append(
                f"| {label} | {ver_label} | {_fmt_pct(wm['hit_rate_pct'])} | {_fmt_pct(wm['coverage_pct'])} "
                f"| {_fmt_pct(ov['hit_rate_pct'])} | {ov['prompt_tokens']:,} | {ov['uncached_tokens']:,} "
                f"| {c['successes']}/{c['trials']} ({c['success_rate_pct']:.1f}%) | ${ov['cost_usd']:.5f} "
                f"| {c['cost_per_success_label']} | {c['status_label']} |"
            )

    lines.extend(["", "## 分场景明细（含单列的短问答与压缩场景）", ""])
    lines.append(
        "| 供应商 / 模型 | 场景 | 版本 | 首次命中 | 后续主请求命中 | 压缩调用 | 子代理调用 | 含首次整体 | 未命中量 | 成功率 | 单成功成本 |"
    )
    lines.append("| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: |")
    for _, entry in comp["combos"].items():
        label = f"{entry['provider_id']} (`{entry['model']}`)"
        for sc in ALL_SCENARIOS:
            for ver_key, ver_label in (("before", "v0.51.0"), ("after", "v0.52.0")):
                pack = entry.get(ver_key)
                if not pack or sc not in pack["by_scenario"]:
                    continue
                s = pack["by_scenario"][sc]
                fm = s["categories"]["first_main"]
                wm = s["categories"]["warm_main"]
                sub = s["categories"]["subagent"]
                cmp_cat = s["categories"]["compaction"]
                ov = s["overall"]
                lines.append(
                    f"| {label} | `{sc}` | {ver_label} | {_fmt_pct(fm['hit_rate_pct'])} | {_fmt_pct(wm['hit_rate_pct'])} "
                    f"| {cmp_cat['calls']} ({cmp_cat['uncached_tokens']:,} miss) | {sub['calls']} "
                    f"| {_fmt_pct(ov['hit_rate_pct'])} | {ov['uncached_tokens']:,} "
                    f"| {s['successes']}/{s['trials']} | {s['cost_per_success_label']} |"
                )

    lines.extend(["", "## 未命中 Token 原因排行（优化前 vs 优化后）", ""])
    for title, rows in (("优化前（v0.51.0）", comp["overall_misses_before"]), ("优化后（v0.52.0）", comp["overall_misses_after"])):
        if not rows:
            continue
        lines.append(f"### {title}")
        lines.append("")
        lines.append("| 原因 (`diff_cause`) | 请求数 | 输入 Token | 命中 Token | 未命中 Token | 命中率 |")
        lines.append("| :--- | ---: | ---: | ---: | ---: | ---: |")
        for r in rows:
            lines.append(
                f"| `{r['cause']}` | {r['calls']} | {r['prompt_tokens']:,} | {r['cached_tokens']:,} "
                f"| {r['uncached_tokens']:,} | {_fmt_pct(r['hit_rate_pct'])} |"
            )
        lines.append("")

    md = "\n".join(lines).rstrip() + "\n"
    assert_no_secrets(md)
    return md


def main() -> None:
    parser = argparse.ArgumentParser(description="Aggregate and compare v0.51.0 vs v0.52.0 cache benchmarks")
    parser.add_argument("--before", nargs="*", type=Path, default=[])
    parser.add_argument("--after", nargs="*", type=Path, default=[])
    parser.add_argument("--csv-output", type=Path, default=None)
    parser.add_argument("--json-output", type=Path, default=None)
    parser.add_argument("--md-output", type=Path, default=None)
    args = parser.parse_args()

    before_trials = load_trials(args.before) if args.before else []
    after_trials = load_trials(args.after) if args.after else []
    comp = build_comparison(before_trials, after_trials)
    md = render_markdown(comp)

    if args.csv_output is not None:
        write_sanitized_csv([*before_trials, *after_trials], args.csv_output)
    if args.json_output is not None:
        payload = json.dumps(comp, ensure_ascii=False, indent=2)
        assert_no_secrets(payload)
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(payload, encoding="utf-8")
    if args.md_output is not None:
        args.md_output.parent.mkdir(parents=True, exist_ok=True)
        args.md_output.write_text(md, encoding="utf-8")

    print(md)


if __name__ == "__main__":
    main()
