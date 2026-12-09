"""v0.6.0 Deep Systems & Performance Optimization Tests."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import pytest

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.context import ContextManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import DeltaCallback, LLMResponse, ToolCall, estimate_llm_cost_usd
from forge_agent.core.loop import AgentHarness
from forge_agent.core.telemetry import OTelSpanExporter
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EvalRunner
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import Tool, ToolContext, ToolExecutionResult, ToolRegistry


def test_kv_cache_prefix_stability_across_file_writes(tmp_path: Path) -> None:
    """Creating files mid-run must NOT mutate message[1] ([Workspace Context]) and bust KV Cache."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    cm = ContextManager()
    stored = [{"role": "user", "content": "fix app.py", "is_compacted": False}]

    msgs_before = cm.to_openai_messages(stored, tmp_path, "local")
    # Simulate agent creating a brand-new file during the run
    (tmp_path / "helper_generated.py").write_text("y = 2\n", encoding="utf-8")
    msgs_after = cm.to_openai_messages(stored, tmp_path, "local")

    assert msgs_before[0]["content"] == msgs_after[0]["content"]
    assert msgs_before[1]["content"] == msgs_after[1]["content"]
    assert "helper_generated.py" not in msgs_after[1]["content"]


def test_two_tier_context_compression_preserves_signals_and_short_run_prefix(tmp_path: Path) -> None:
    """Short runs keep immutable prefixes; pressured runs prune stale tool outputs and extract structured state."""
    store = SessionStore(tmp_path / "ctx.db")
    sess = store.create_session(workspace=str(tmp_path))
    cm = ContextManager(
        compact_threshold_tokens=600,
        keep_recent_messages=3,
        prune_tool_age_messages=4,
        prune_tool_min_chars=300,
    )

    # Short run (well below 60% pressure): tool message must NOT be pruned
    store.append_message(sess["id"], "user", "investigate bug")
    store.append_message(
        sess["id"],
        "assistant",
        "checking",
        tool_calls=[{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"a.py"}'}}],
    )
    store.append_message(sess["id"], "tool", "x = 1\n" * 60, tool_call_id="c1", name="read_file")
    for i in range(4):
        store.append_message(sess["id"], "user", f"step {i}")

    short_msgs = cm.to_openai_messages(store.get_messages(sess["id"]), tmp_path, "local")
    tool_contents = [m["content"] for m in short_msgs if m["role"] == "tool"]
    assert not tool_contents[0].startswith("[Pruned stale ")

    # Now push past pressure threshold and test Tier-1 pruning + Tier-2 structured compaction
    noisy_fail = "Running suite...\n" + ("ok line\n" * 180) + "AssertionError: expected 42 got 0\n"
    store.append_message(
        sess["id"],
        "assistant",
        "running tests",
        tool_calls=[{"id": "c2", "type": "function", "function": {"name": "edit_file", "arguments": '{"path":"a.py"}'}}],
    )
    store.append_message(sess["id"], "tool", noisy_fail, tool_call_id="c2", name="run_bash")
    for i in range(6):
        store.append_message(sess["id"], "user", f"follow-up {i} " + ("detail " * 25))

    pressured_msgs = cm.to_openai_messages(store.get_messages(sess["id"]), tmp_path, "local")
    pruned = [m["content"] for m in pressured_msgs if m["role"] == "tool" and m["content"].startswith("[Pruned stale ")]
    assert len(pruned) >= 1
    assert any("AssertionError" in p for p in pruned)

    info = cm.maybe_compact(store, sess["id"], tmp_path, "local", observed_prompt_tokens=900)
    assert info is not None
    assert info["files_read"] >= 1
    assert info["files_edited"] >= 1
    active = store.get_messages(sess["id"], include_compacted=False)
    compaction_msg = next(m for m in active if m.get("name") == "context_compaction")
    assert "Files inspected: a.py" in compaction_msg["content"]
    assert "Files modified: a.py" in compaction_msg["content"]
    assert "AssertionError" in compaction_msg["content"]


class _MixedTurnLLM:
    model = "deepseek-chat"

    def __init__(self) -> None:
        self.turn = 0

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: DeltaCallback | None = None,
    ) -> LLMResponse:
        self.turn += 1
        if self.turn == 1:
            # Mixed turn: 2 read-only calls followed by 1 mutating call + 1 denied call
            return LLMResponse(
                content="Parallel read then write",
                tool_calls=[
                    ToolCall(id="r1", name="slow_read", arguments={"k": "a"}),
                    ToolCall(id="r2", name="slow_read", arguments={"k": "b"}),
                    ToolCall(id="w1", name="write_file", arguments={"path": "out.txt", "content": "ok"}),
                    ToolCall(id="d1", name="read_file", arguments={"path": ".env"}),
                ],
                prompt_tokens=1000,
                completion_tokens=80,
                cached_tokens=0,
                latency_ms=10,
                model=self.model,
                finish_reason="tool_calls",
            )
        return LLMResponse(
            content="All done",
            prompt_tokens=1500,
            completion_tokens=40,
            cached_tokens=1100,
            latency_ms=10,
            model=self.model,
        )


@pytest.mark.asyncio
async def test_mixed_turn_wave_parallel_execution_and_otel_parity(tmp_path: Path) -> None:
    """Mixed turn runs contiguous read-only calls concurrently, respects order, and exports approval/denied spans to OTel."""
    order: list[str] = []
    wave_times: list[float] = []

    async def _slow_read(args: dict[str, Any], _ctx: ToolContext) -> ToolExecutionResult:
        order.append(f"start:{args['k']}")
        wave_times.append(time.perf_counter())
        await asyncio.sleep(0.15)
        wave_times.append(time.perf_counter())
        order.append(f"end:{args['k']}")
        return ToolExecutionResult(output=f"val={args['k']}")

    registry = build_default_registry()
    registry.register(
        Tool(
            name="slow_read",
            description="Slow read-only test tool",
            parameters={"type": "object", "properties": {"k": {"type": "string"}}},
            handler=_slow_read,
            read_only=True,
        )
    )
    otel_path = tmp_path / "otel.jsonl"
    otel = OTelSpanExporter(jsonl_path=otel_path)
    store = SessionStore(tmp_path / "wave.db")
    sess = store.create_session(workspace=str(tmp_path))

    harness = AgentHarness(
        llm=_MixedTurnLLM(),
        tools=registry,
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=True, read_only_tools=registry.read_only_names())]),
        telemetry_exporter=otel,
    )

    async def _approve(_req: dict[str, Any]) -> ApprovalResult:
        return ApprovalResult(approved=True, comment="approved in test")

    res = await harness.run(sess["id"], "run mixed turn", inline_approval_resolver=_approve)
    wave_elapsed = max(wave_times) - min(wave_times)

    assert res.status == "completed"
    assert wave_elapsed < 0.25, f"Expected parallel wave (<0.25s for two 0.15s calls), took {wave_elapsed:.3f}s"
    assert order[:2] == ["start:a", "start:b"]
    traces = store.get_traces(sess["id"])
    slow_traces = [t for t in traces if t["name"] == "slow_read"]
    assert len(slow_traces) == 2
    assert all(t["metadata"].get("parallel_batch") == 2 for t in slow_traces)
    assert res.cached_tokens == 1100
    assert res.prompt_tokens == 2500
    assert res.estimated_cost_usd > 0

    # Verify deterministic tool message ordering matches [r1, r2, w1, d1]
    tool_msgs = [m for m in store.get_messages(sess["id"]) if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["r1", "r2", "w1", "d1"]
    assert "Denied by security policy" in tool_msgs[3]["content"]

    # Verify OTel exported approval AND denied spans alongside llm/tool spans!
    spans = otel.read_recent_spans(limit=50)
    span_kinds = {s["attributes"]["forge.span.kind"] for s in spans}
    span_statuses = {s["attributes"]["forge.status"] for s in spans}
    assert "approval" in span_kinds
    assert "denied" in span_statuses


@pytest.mark.asyncio
async def test_edit_file_fuzzy_recovery_and_ast_syntax_guard(tmp_path: Path) -> None:
    """edit_file recovers from CRLF/trailing-whitespace mismatch and runs instant Python AST syntax check."""
    py_file = tmp_path / "sample.py"
    py_file.write_bytes(b"def greet(name):  \r\n    return 'hi ' + name\r\n")

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")

    # 1. LF + no trailing spaces -> should succeed via normalized match & pass syntax guard
    res_ok = await reg.execute(
        "edit_file",
        {
            "path": "sample.py",
            "old_text": "def greet(name):\n    return 'hi ' + name",
            "new_text": "def greet(name: str) -> str:\n    return f'hello {name}'",
        },
        ctx,
    )
    assert not res_ok.is_error
    assert res_ok.metadata["match_mode"] in {"line_ending_normalized", "whitespace_normalized"}
    assert res_ok.metadata["syntax_ok"] is True
    assert "[syntax: OK]" in res_ok.output

    # 2. Intentional syntax error -> should warn immediately without waiting for pytest
    res_bad = await reg.execute(
        "edit_file",
        {
            "path": "sample.py",
            "old_text": "def greet(name: str) -> str:",
            "new_text": "def greet(name: str -> str:",
        },
        ctx,
    )
    assert res_bad.metadata["syntax_ok"] is False
    assert "[syntax warning: SyntaxError" in res_bad.output


def test_production_adaptive_gating_in_factory(tmp_path: Path) -> None:
    """assemble_harness respects adaptive_file_threshold to skip extension bloat on small workspaces."""
    small_ws = tmp_path / "small"
    small_ws.mkdir()
    (small_ws / "a.py").write_text("x = 1\n", encoding="utf-8")
    (small_ws / "test_a.py").write_text("assert True\n", encoding="utf-8")

    large_ws = tmp_path / "large"
    large_ws.mkdir()
    for i in range(6):
        (large_ws / f"mod_{i}.py").write_text(f"VAL = {i}\n", encoding="utf-8")

    cfg = Settings(forge_provider="openai", forge_db_path=str(tmp_path / "db.sqlite"))
    store = SessionStore(tmp_path / "db.sqlite")

    small_harness, _ = assemble_harness(
        cfg=cfg,
        llm=_MixedTurnLLM(),
        sandbox=LocalSandbox(small_ws),
        store=store,
        approvals=ApprovalManager(),
        adaptive_file_threshold=4,
    )
    assert "delegate_explore" not in small_harness.tools.list_names()
    assert "load_skill" not in small_harness.tools.list_names()

    large_harness, _ = assemble_harness(
        cfg=cfg,
        llm=_MixedTurnLLM(),
        sandbox=LocalSandbox(large_ws),
        store=store,
        approvals=ApprovalManager(),
        adaptive_file_threshold=4,
    )
    assert "delegate_explore" in large_harness.tools.list_names()
    assert "load_skill" in large_harness.tools.list_names()


def test_cost_and_cache_analytics_pricing() -> None:
    """KV-Cache discount pricing and Markdown report analytics sections work deterministically."""
    cached_cost = estimate_llm_cost_usd("deepseek-chat", 10000, 1000, cached_tokens=8000)
    uncached_cost = estimate_llm_cost_usd("deepseek-chat", 10000, 1000, cached_tokens=0)
    assert cached_cost < uncached_cost

    sample = {
        "eval_id": "eval_cost01",
        "created_at": "2026-12-09T00:00:00Z",
        "provider": "openai",
        "model": "deepseek-chat",
        "sandbox_mode": "local",
        "grading_protocol": "clean-workspace-v1",
        "strategies": ["adaptive_harness"],
        "task_ids": [],
        "aggregates": [
            {
                "strategy_id": "adaptive_harness",
                "label": "Adaptive Harness",
                "total_tasks": 1,
                "passed_tasks": 1,
                "pass_at_1": 100.0,
                "avg_tokens": 11000.0,
                "avg_steps": 4.0,
                "avg_latency_ms": 2500.0,
                "avg_cache_hit_rate": 80.0,
                "total_cost_usd": cached_cost,
                "total_subagent_calls": 0,
                "total_skills_loaded": 0,
            }
        ],
        "outcomes": [],
    }
    md = format_markdown_report(sample)
    assert "KV-Cache 命中率" in md
    assert "总预估成本" in md
