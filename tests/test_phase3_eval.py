"""Tests for Phase 3: Mini-SWE-Bench tasks, multi-strategy A/B EvalRunner, Markdown report, and FastAPI SSE."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EvalRunner
from forge_agent.eval.tasks import BENCHMARK_TASKS


def test_benchmark_suite_has_12_diverse_tasks() -> None:
    assert len(BENCHMARK_TASKS) == 14
    ids = [t.id for t in BENCHMARK_TASKS]
    assert len(set(ids)) == 14
    difficulties = {t.difficulty for t in BENCHMARK_TASKS}
    assert difficulties == {"easy", "medium", "hard"}
    for task in BENCHMARK_TASKS:
        assert any("test_" in f for f in task.files), f"{task.id} missing pytest file"
        assert task.reference_edits, f"{task.id} missing reference_edits"


def test_adaptive_harness_complexity_gating(tmp_path: Path) -> None:
    from forge_agent.core.llm import MockLLMClient
    from forge_agent.eval.runner import EVAL_STRATEGIES
    from forge_agent.storage.store import SessionStore

    cfg = Settings(forge_provider="mock", forge_db_path=str(tmp_path / "gate.db"))
    runner = EvalRunner(cfg)
    strat = EVAL_STRATEGIES["adaptive_harness"]
    store = SessionStore(tmp_path / "gate.db")

    # Small repo (2 files <= 8): adaptive_harness keeps toolset lean (no subagent/skills overhead)
    small_ws = tmp_path / "small"
    small_ws.mkdir()
    (small_ws / "a.py").write_text("x = 1", encoding="utf-8")
    (small_ws / "test_a.py").write_text("assert True", encoding="utf-8")
    h_small = runner._build_strategy_harness(strat, MockLLMClient(), small_ws, "local", store)
    assert "delegate_explore" not in h_small.tools.list_names()
    assert "load_skill" not in h_small.tools.list_names()

    # Large repo (12 files > 8): adaptive_harness auto-mounts Explorer Subagent & Progressive Skills
    large_ws = tmp_path / "large"
    large_ws.mkdir()
    for i in range(12):
        (large_ws / f"mod_{i}.py").write_text(f"val = {i}", encoding="utf-8")
    h_large = runner._build_strategy_harness(strat, MockLLMClient(), large_ws, "local", store)
    assert "delegate_explore" in h_large.tools.list_names()
    assert "load_skill" in h_large.tools.list_names()


@pytest.mark.asyncio
async def test_eval_runner_ab_comparison_and_markdown_report(tmp_path: Path) -> None:
    cfg = Settings(
        forge_provider="mock",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "eval_test.db"),
    )
    runner = EvalRunner(cfg)

    events_seen: list[str] = []

    async def capture(ev: str, _payload: dict) -> None:
        events_seen.append(ev)

    summary = await runner.run_benchmark(
        strategy_ids=["baseline_react", "full_harness"],
        task_ids=["bug-01-calculator", "bug-09-multifile-ledger", "bug-10-event-dedup"],
        provider="mock",
        on_progress=capture,
    )

    assert "eval_started" in events_seen
    assert "eval_completed" in events_seen
    assert len(summary.aggregates) == 2
    assert len(summary.outcomes) == 6

    by_strat = {a.strategy_id: a for a in summary.aggregates}
    base = by_strat["baseline_react"]
    full = by_strat["full_harness"]

    # Full Harness resolves all 3 tasks (including hard multi-file dedup) with fewer average tokens than baseline
    assert full.pass_at_1 == 100.0
    assert full.pass_at_1 > base.pass_at_1
    assert full.avg_tokens < base.avg_tokens
    assert full.total_subagent_calls >= 2

    # Persisted JSON & Markdown report formatting
    reloaded = runner.get_run(summary.eval_id)
    assert reloaded is not None
    md = format_markdown_report(reloaded)
    assert "ForgeAgent Mini-SWE-Bench" in md
    assert "Full ForgeAgent Harness" in md
    assert "bug-10-event-dedup" in md


@pytest.mark.asyncio
async def test_api_eval_endpoints_and_sse_streaming(tmp_path: Path) -> None:
    cfg = Settings(
        forge_provider="mock",
        forge_sandbox_mode="local",
        forge_db_path=str(tmp_path / "api_eval.db"),
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. List tasks & strategies
        r_tasks = await client.get("/api/eval/tasks")
        assert r_tasks.status_code == 200
        assert len(r_tasks.json()["tasks"]) == 14
        assert len(r_tasks.json()["strategies"]) == 4

        # 2. Launch async benchmark run on 2 tasks
        r_start = await client.post(
            "/api/eval/runs",
            json={
                "strategies": ["baseline_react", "full_harness"],
                "task_ids": ["bug-01-calculator", "bug-02-pagination"],
                "provider": "mock",
            },
        )
        assert r_start.status_code == 200
        eval_id = r_start.json()["eval_id"]

        # 3. Consume SSE progress stream to completion
        seen_events: list[str] = []
        async with client.stream("GET", f"/api/eval/runs/{eval_id}/events") as resp:
            assert resp.status_code == 200
            async for line in resp.aiter_lines():
                if line.startswith("event: "):
                    seen_events.append(line.removeprefix("event: ").strip())

        assert "eval_started" in seen_events
        assert seen_events.count("task_completed") == 4
        assert "eval_completed" in seen_events

        # 4. Fetch persisted run detail & Markdown report
        r_detail = await client.get(f"/api/eval/runs/{eval_id}")
        assert r_detail.status_code == 200
        detail = r_detail.json()
        assert detail["run"]["eval_id"] == eval_id
        assert "Pass@1" in detail["markdown"]

        r_list = await client.get("/api/eval/runs")
        assert any(r["eval_id"] == eval_id for r in r_list.json()["runs"])
