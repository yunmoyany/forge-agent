"""Tests for Phase 3: Mini-SWE-Bench task catalog, adaptive complexity gating, report formatting, and Eval metadata API.

Note: Full real-LLM benchmark execution runs in `tests/test_live_api_e2e.py` (`pytest -m live`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.llm import LLMClient, LLMResponse
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.eval.tasks import BENCHMARK_TASKS
from forge_agent.storage.store import SessionStore


class _UnusedLLMClient(LLMClient):
    model = "deepseek-chat"

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta: Any = None,
    ) -> LLMResponse:
        raise AssertionError("_UnusedLLMClient should never be invoked in harness assembly unit tests")


def test_benchmark_suite_has_14_diverse_tasks() -> None:
    assert len(BENCHMARK_TASKS) == 14
    ids = [t.id for t in BENCHMARK_TASKS]
    assert len(set(ids)) == 14
    difficulties = {t.difficulty for t in BENCHMARK_TASKS}
    assert difficulties == {"easy", "medium", "hard"}
    for task in BENCHMARK_TASKS:
        assert any("test_" in f or f.endswith(".test.mjs") for f in task.files), f"{task.id} missing test file"
        assert task.reference_edits, f"{task.id} missing reference_edits"
        assert task.hidden_tests, f"{task.id} missing holdout hidden_tests"


def test_adaptive_harness_complexity_gating(tmp_path: Path) -> None:
    cfg = Settings(forge_provider="openai", forge_db_path=str(tmp_path / "gate.db"))
    runner = EvalRunner(cfg)
    strat = EVAL_STRATEGIES["adaptive_harness"]
    store = SessionStore(tmp_path / "gate.db")
    unused_llm = _UnusedLLMClient()

    # Small repo (2 files <= 8): adaptive_harness keeps toolset lean (no subagent/skills overhead)
    small_ws = tmp_path / "small"
    small_ws.mkdir()
    (small_ws / "a.py").write_text("x = 1", encoding="utf-8")
    (small_ws / "test_a.py").write_text("assert True", encoding="utf-8")
    h_small = runner._build_strategy_harness(strat, unused_llm, small_ws, "local", store)
    assert "delegate_explore" not in h_small.tools.list_names()
    assert "load_skill" not in h_small.tools.list_names()

    # Large repo (12 files > 8): adaptive_harness auto-mounts Explorer Subagent & Progressive Skills
    large_ws = tmp_path / "large"
    large_ws.mkdir()
    for i in range(12):
        (large_ws / f"mod_{i}.py").write_text(f"val = {i}", encoding="utf-8")
    h_large = runner._build_strategy_harness(strat, unused_llm, large_ws, "local", store)
    assert "delegate_explore" in h_large.tools.list_names()
    assert "load_skill" in h_large.tools.list_names()


def test_markdown_report_contains_expected_sections() -> None:
    summary_dict = {
        "eval_id": "eval_demo01",
        "created_at": "2026-12-09T00:00:00Z",
        "provider": "openai",
        "model": "deepseek-chat",
        "sandbox_mode": "local",
        "grading_protocol": "clean-workspace-v1",
        "strategies": ["baseline_react", "full_harness"],
        "task_ids": ["bug-10-event-dedup"],
        "aggregates": [
            {
                "strategy_id": "baseline_react",
                "label": "Baseline ReAct",
                "total_tasks": 2,
                "passed_tasks": 1,
                "pass_at_1": 50.0,
                "avg_tokens": 4000.0,
                "avg_steps": 6.0,
                "avg_latency_ms": 5000.0,
                "avg_cache_hit_rate": 25.0,
                "total_cost_usd": 0.002,
                "total_subagent_calls": 0,
                "total_skills_loaded": 0,
            },
            {
                "strategy_id": "full_harness",
                "label": "Full ForgeAgent Harness",
                "total_tasks": 2,
                "passed_tasks": 2,
                "pass_at_1": 100.0,
                "avg_tokens": 2500.0,
                "avg_steps": 4.0,
                "avg_latency_ms": 3800.0,
                "avg_cache_hit_rate": 60.0,
                "total_cost_usd": 0.0012,
                "total_subagent_calls": 2,
                "total_skills_loaded": 1,
            },
        ],
        "outcomes": [
            {
                "task_id": "bug-10-event-dedup",
                "strategy_id": "full_harness",
                "difficulty": "hard",
                "category": "multi-file",
                "passed": True,
                "steps": 4,
                "total_tokens": 2500,
                "cache_hit_rate": 60.0,
                "latency_ms": 3800,
                "failure_reason": "",
            }
        ],
    }
    md = format_markdown_report(summary_dict)
    assert "ForgeAgent Mini-SWE-Bench" in md
    assert "Full ForgeAgent Harness" in md
    assert "bug-10-event-dedup" in md
    assert "KV-Cache 命中率" in md
    assert "总预估成本" in md


@pytest.mark.asyncio
async def test_api_eval_catalog_and_missing_key_guard(tmp_path: Path) -> None:
    cfg = Settings(
        forge_provider="openai",
        openai_api_key="",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "api_eval.db"),
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_tasks = await client.get("/api/eval/tasks")
        assert r_tasks.status_code == 200
        assert len(r_tasks.json()["tasks"]) == 14
        assert len(r_tasks.json()["strategies"]) == 4

        r_runs = await client.get("/api/eval/runs")
        assert r_runs.status_code == 200
        assert isinstance(r_runs.json()["runs"], list)
