"""Unit tests for v0.52 benchmark aggregation, exact unrounded 95% checks, and secret redaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.summarize_cache_v52 import (
    assert_no_secrets,
    build_comparison,
    load_trials,
    render_markdown,
    summarize_calls,
    summarize_group,
    write_sanitized_csv,
)


def _trial(version: str, scenario: str, trial: int, calls: list[dict], *, success: bool = True) -> dict:
    return {
        "forge_version": version,
        "forge_ref": "ref",
        "provider_id": "aliyun_deepseek",
        "endpoint": "https://example.test/v1",
        "requested_model": "deepseek-v4.1-flash-1214",
        "scenario": scenario,
        "scenario_group": "continuous_dev" if scenario in {"continuous_dev", "cross_session_resume"} else scenario,
        "trial": trial,
        "success": success,
        "verification_detail": "ok",
        "compaction_count": 0,
        "elapsed_ms": 1000,
        "compact_threshold_tokens": 64000,
        "tool_output_max_chars": 4000,
        "max_steps": 16,
        "per_trial_cost_cap_usd": 0.25,
        "calls": calls,
    }


def _call(seq: int, category: str, prompt: int, cached: int, *, reported: bool = True, cause: str = "pure_append") -> dict:
    return {
        "call_seq": seq,
        "turn": 1,
        "category": category,
        "requested_model": "deepseek-v4.1-flash-1214",
        "response_model": "deepseek-v4.1-flash-1214",
        "prompt_tokens": prompt,
        "cached_tokens": cached if reported else 0,
        "uncached_tokens": (prompt - cached) if reported else prompt,
        "completion_tokens": 50,
        "cache_reported": reported,
        "latency_ms": 500,
        "cost_usd": 0.001,
        "diff_cause": cause,
        "first_diff_index": 3,
        "first_diff_role": "assistant",
        "forge_cache_reason": "stable",
        "tools_count": 20,
        "tool_call_count": 1,
    }


def test_unrounded_95_and_insufficient_data_boundaries() -> None:
    below = summarize_calls([_call(1, "warm_main", 10000, 9499)])
    assert below["hit_rate_pct"] == 94.99
    assert below["reached_95"] is False

    exact = summarize_calls([_call(1, "warm_main", 10000, 9500)])
    assert exact["hit_rate_pct"] == 95.0
    assert exact["reached_95"] is True

    partial_cov = summarize_calls([
        _call(1, "warm_main", 10000, 9900, reported=True),
        _call(2, "warm_main", 1000, 0, reported=False),
    ])
    assert partial_cov["insufficient_data"] is True
    assert partial_cov["reached_95"] is False


def test_zero_success_cost_and_merge_dedup_and_secret_guard(tmp_path: Path) -> None:
    t_before = _trial(
        "0.51.0",
        "continuous_dev",
        1,
        [_call(1, "first_main", 1000, 0, cause="cold_first_request"), _call(2, "warm_main", 10000, 9400, cause="tail_todo_shifted")],
        success=False,
    )
    t_after = _trial(
        "0.52.0",
        "continuous_dev",
        1,
        [_call(1, "first_main", 1000, 0, cause="cold_first_request"), _call(2, "warm_main", 10000, 9600, cause="pure_append")],
        success=True,
    )
    p_before = tmp_path / "before.json"
    p_after_dir = tmp_path / "after_parts"
    p_after_dir.mkdir()
    p_before.write_text(json.dumps({"trials": [t_before]}), encoding="utf-8")
    (p_after_dir / "t1.json").write_text(json.dumps(t_after), encoding="utf-8")

    b_loaded = load_trials([p_before])
    a_loaded = load_trials([p_after_dir])
    assert summarize_group(b_loaded)["cost_per_success_label"] == "无法计算"
    assert summarize_group(a_loaded)["acceptance_passed"] is True

    comp = build_comparison(b_loaded, a_loaded)
    md = render_markdown(comp)
    assert "无法计算" in md
    assert "达标 (>=95%)" in md
    assert "tail_todo_shifted" in md

    csv_path = tmp_path / "out.csv"
    write_sanitized_csv([*b_loaded, *a_loaded], csv_path)
    assert csv_path.is_file() and "pure_append" in csv_path.read_text(encoding="utf-8")

    with pytest.raises(ValueError, match="Potential secret"):
        assert_no_secrets("leaked key sk-1234567890abcdefghijklmnop")
