"""ForgeAgent v0.28.0 tests:
- Smart LLM error classification (immediate 401/402/403/404 failover, overflow passthrough, Retry-After)
- Strict tool-call history sanitization after mid-turn forks / crashes / orphan tool rows
- Production SSE hardening (monotonic event IDs, Last-Event-ID resume, keep-alive heartbeat, bounded channels)
- Binary & oversized file guardrails in read_file and edit_file
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from forge_agent.api.server import _RunChannel, _prune_completed_channels
from forge_agent.core.context import ContextManager, sanitize_tool_call_history
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.llm import LLMResponse
from forge_agent.core.router import ModelRouterClient, classify_llm_error
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


class _FailingClient:
    def __init__(self, model: str, exc: Exception) -> None:
        self.model = model
        self.exc = exc
        self.calls = 0

    async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta: Any = None) -> LLMResponse:
        self.calls += 1
        raise self.exc


class _SuccessClient:
    def __init__(self, model: str, text: str = "ok") -> None:
        self.model = model
        self.text = text
        self.calls = 0

    async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta: Any = None) -> LLMResponse:
        self.calls += 1
        return LLMResponse(content=self.text, prompt_tokens=10, completion_tokens=5, model=self.model)


def test_classify_llm_error_categories_and_retry_after() -> None:
    cat, _ = classify_llm_error(RuntimeError("Error code: 400 - context_length_exceeded"))
    assert cat == "overflow"

    cat, _ = classify_llm_error(RuntimeError("Error code: 402 - Insufficient Balance"))
    assert cat == "non_retryable"

    cat, _ = classify_llm_error(RuntimeError("Error code: 401 - Incorrect API key provided"))
    assert cat == "non_retryable"

    cat, ra = classify_llm_error(RuntimeError("429 Too Many Requests; Retry-After: 2.5"))
    assert cat == "retryable"
    assert ra == 2.5


@pytest.mark.asyncio
async def test_router_fast_failover_on_402_without_retrying() -> None:
    primary = _FailingClient("primary-m", RuntimeError("Error code: 402 - Insufficient Balance"))
    backup = _SuccessClient("backup-m", text="from-backup")
    router = ModelRouterClient(
        primary=primary,
        fallbacks=[backup],
        max_retries_per_provider=3,
        base_backoff_sec=5.0,  # Would be very slow if it mistakenly retried 402!
        circuit_failure_threshold=5,
    )

    resp = await router.complete(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert resp.content == "from-backup"
    assert primary.calls == 1  # Zero wasted retries on 402!
    assert backup.calls == 1
    assert router.stats.retries == 0
    assert router.stats.fast_failovers == 1
    assert router.stats.failovers == 1
    assert router.stats.circuit_trips == 1  # Primary circuit opened immediately

    # Second call skips open primary circuit immediately
    resp2 = await router.complete(messages=[{"role": "user", "content": "hi2"}], tools=[])
    assert resp2.content == "from-backup"
    assert primary.calls == 1
    assert router.stats.circuit_skipped == 1


@pytest.mark.asyncio
async def test_router_propagates_overflow_without_retrying_or_tripping_circuit() -> None:
    primary = _FailingClient("primary-m", RuntimeError("This model's maximum context length is 64000 tokens"))
    backup = _SuccessClient("backup-m", text="should-not-be-called")
    router = ModelRouterClient(
        primary=primary,
        fallbacks=[backup],
        max_retries_per_provider=2,
        circuit_failure_threshold=1,
    )

    with pytest.raises(RuntimeError, match="maximum context length"):
        await router.complete(messages=[{"role": "user", "content": "huge"}], tools=[])

    assert primary.calls == 1
    assert backup.calls == 0
    assert router.stats.retries == 0
    assert router.stats.circuit_trips == 0


def test_sanitize_tool_call_history_repairs_mid_turn_fork_and_drops_orphans(tmp_path: Path) -> None:
    # Simulate a broken history with:
    # 1. An orphan tool message at the beginning
    # 2. An assistant turn calling 2 tools (tc_1, tc_2) where only tc_1 returned before a crash/fork
    # 3. A subsequent user turn + stray duplicate/orphan tool result
    raw_turns: list[dict[str, Any]] = [
        {"role": "tool", "tool_call_id": "tc_orphan_0", "name": "read_file", "content": "orphan"},
        {"role": "user", "content": "Inspect files"},
        {
            "role": "assistant",
            "content": "Reading both files",
            "tool_calls": [
                {"id": "tc_1", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"a.py"}'}},
                {"id": "tc_2", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"b.py"}'}},
            ],
        },
        {"role": "tool", "tool_call_id": "tc_1", "name": "read_file", "content": "a.py contents"},
        {"role": "user", "content": "Now summarize"},
        {"role": "tool", "tool_call_id": "tc_2", "name": "read_file", "content": "late orphan"},
    ]

    cleaned = sanitize_tool_call_history(raw_turns)
    roles_and_ids = [(m["role"], m.get("tool_call_id")) for m in cleaned]
    assert roles_and_ids == [
        ("user", None),
        ("assistant", None),
        ("tool", "tc_1"),
        ("tool", "tc_2"),  # Synthetic interrupted placeholder injected BEFORE next user message!
        ("user", None),
    ]
    assert "interrupted" in cleaned[3]["content"]

    # Also verify ContextManager.to_openai_messages invokes sanitizer transparently
    cm = ContextManager()
    wire = cm.to_openai_messages(raw_turns, tmp_path, "local")
    tool_msgs = [m for m in wire if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["tc_1", "tc_2"]


@pytest.mark.asyncio
async def test_run_channel_ids_last_event_id_resume_and_keepalive() -> None:
    ch = _RunChannel("run_sse_1")
    e1 = AgentEvent(type=EventType.RUN_STARTED, session_id="s1", run_id="run_sse_1", step=0)
    e2 = AgentEvent(type=EventType.STEP_STARTED, session_id="s1", run_id="run_sse_1", step=1)
    e3 = AgentEvent(type=EventType.RUN_COMPLETED, session_id="s1", run_id="run_sse_1", step=1)

    await ch.publish(e1)
    await ch.publish(e2)

    # Verify keep-alive heartbeat fires while channel is open & quiet, then delivers e3
    collected: list[Any] = []

    async def _consumer() -> None:
        async for item in ch.subscribe(after_id=1, heartbeat_sec=0.06):
            collected.append(item)

    consumer_task = asyncio.create_task(_consumer())
    await asyncio.sleep(0.15)
    await ch.publish(e3)
    await consumer_task

    # after_id=1 skipped e1, delivered e2 (id=2), emitted at least one None heartbeat, then delivered e3 (id=3)
    ids = [item[0] for item in collected if item is not None]
    assert ids == [2, 3]
    assert any(item is None for item in collected)
    # SSE frame serialization includes `id: 2`
    sse_text = e2.to_sse(event_id=2)
    assert sse_text.startswith("id: 2\nevent: step_started\n")


def test_prune_completed_channels_bounds_memory() -> None:
    ch_map: dict[str, _RunChannel] = {}
    for i in range(10):
        ch = _RunChannel(f"r_{i}")
        ch.done = i < 8  # First 8 done, last 2 still active
        ch_map[f"r_{i}"] = ch

    _prune_completed_channels(ch_map, max_entries=5)
    assert len(ch_map) == 5
    # Active runs must NEVER be evicted
    assert "r_8" in ch_map and "r_9" in ch_map
    # Oldest completed channels evicted first
    assert "r_0" not in ch_map and "r_4" not in ch_map


@pytest.mark.asyncio
async def test_read_file_and_edit_file_reject_binary_files(tmp_path: Path) -> None:
    bin_path = tmp_path / "image.bin"
    bin_path.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbinarydata")

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s", run_id="r", step=1)

    read_res = await reg.execute("read_file", {"path": "image.bin"}, ctx)
    assert read_res.is_error is True
    assert "binary file" in read_res.output.lower()

    edit_res = await reg.execute("edit_file", {"path": "image.bin", "old_text": "PNG", "new_text": "JPG"}, ctx)
    assert edit_res.is_error is True
    assert "binary file" in edit_res.output.lower()
