"""Offline regressions for completion, verification, streaming and accounting."""

from unittest.mock import AsyncMock

import pytest

from forge_agent.core.context import ContextManager
from forge_agent.core.events import EventType
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.post_hooks import PostHookResult, PostToolHookRunner
from forge_agent.core.router import ModelRouterClient
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import ToolRegistry


class Script:
    model = "gpt-4o"

    def __init__(self, *responses):
        self.responses = iter(responses)

    async def complete(self, messages, tools, on_delta=None):
        response = next(self.responses)
        if isinstance(response, Exception):
            await on_delta("discard")
            raise response
        if on_delta:
            await on_delta(response.content)
        return response


def harness(root, client, **kwargs):
    store = SessionStore(root / "test.db")
    sid = store.create_session(title="test", workspace=str(root), model=client.model)["id"]
    return AgentHarness(client, ToolRegistry(), LocalSandbox(root), store, **kwargs), sid


@pytest.mark.parametrize("passes", [True, False])
async def test_third_stop_is_verified(tmp_path, passes):
    hooks = PostToolHookRunner()
    hooks.run_stop_hooks = AsyncMock(side_effect=[
        [PostHookResult(name="verify", passed=ok, message="check", latency_ms=1)]
        for ok in (False, False, passes)
    ])
    h, sid = harness(tmp_path, Script(*[LLMResponse("done")] * 3), post_hooks=hooks)
    result = await h.run(sid, "test")
    assert result.acceptance == ("verified" if passes else "failed")
    assert hooks.run_stop_hooks.await_count == 3
    assert result.status == ("completed" if passes else "verification_failed")


@pytest.mark.parametrize("reason, status", [("length", "incomplete"), ("stop", "completed")])
async def test_bounded_continuation(tmp_path, reason, status):
    if reason == "length":
        h, sid = harness(
            tmp_path,
            Script(
                LLMResponse("a", finish_reason="length"),
                LLMResponse("b", finish_reason="length"),
                LLMResponse("c", finish_reason="length"),
                LLMResponse("d", finish_reason="length"),
            ),
        )
        result = await h.run(sid, "test")
        assert (result.status, result.final_answer, result.steps) == ("incomplete", "abcd", 4)
    else:
        h, sid = harness(
            tmp_path,
            Script(
                LLMResponse("a", finish_reason="length"),
                LLMResponse("b", finish_reason="stop"),
            ),
        )
        result = await h.run(sid, "test")
        assert (result.status, result.final_answer, result.steps) == ("completed", "ab", 2)


async def test_partial_tool_is_never_called(tmp_path):
    call = ToolCall("t1", "read_file", {"path": "a"})
    h, sid = harness(
        tmp_path,
        Script(
            LLMResponse("", tool_calls=[call], finish_reason="length"),
            LLMResponse("", tool_calls=[call], finish_reason="length"),
            LLMResponse("", tool_calls=[call], finish_reason="length"),
        ),
    )
    h.tools.execute = AsyncMock()
    assert (await h.run(sid, "test")).status == "incomplete"
    h.tools.execute.assert_not_called()


@pytest.mark.parametrize("limit,expected", [(30, "budget_exceeded"), (60, "budget_exceeded"), (61, "completed")])
async def test_final_answer_budget(tmp_path, limit, expected):
    h, sid = harness(tmp_path, Script(LLMResponse("a", prompt_tokens=60)), max_token_budget=limit)
    assert (await h.run(sid, "test")).status == expected


@pytest.mark.parametrize("limit,expected", [(100, 110), (500, 170)])
async def test_compaction_billed_once(tmp_path, limit, expected):
    h, sid = harness(tmp_path, Script(LLMResponse("summary", prompt_tokens=100, completion_tokens=10),
                                     LLMResponse("answer", prompt_tokens=60, model="gpt-4o")),
                     context_manager=ContextManager(compact_threshold_tokens=10), max_token_budget=limit)
    for _ in range(12):
        h.store.append_message(sid, "user", "context")
    result = await h.run(sid, "test")
    totals = h.store.get_global_usage_summary()
    assert result.total_tokens == totals["total_tokens"] == expected
    assert result.estimated_cost_usd == pytest.approx(totals["estimated_cost_usd"])
    assert result.status == ("completed" if limit == 500 else "budget_exceeded")


async def test_retry_resets_stream(tmp_path):
    router = ModelRouterClient(Script(TimeoutError(), LLMResponse("ok")), base_backoff_sec=0)
    h, sid = harness(tmp_path, router)
    events = []

    async def emit(event):
        if event.type in (EventType.LLM_DELTA, EventType.LLM_STREAM_RESET):
            events.append(event.payload.get("delta", "reset"))

    result = await h.run(sid, "test", on_event=emit)
    assert events == ["discard", "reset", "ok"]
    assert result.final_answer == "ok"


async def test_explicit_acceptance_does_not_block_unrelated_questions(tmp_path):
    h, sid = harness(tmp_path, Script(LLMResponse("reply"), LLMResponse("done")))
    h.store.set_todos(sid, [{"id": "a", "content": "fix", "status": "pending"}])
    reply = await h.run(sid, "What is this file?")
    assert reply.status == "completed" and reply.acceptance == "not_verified"
    delivery = await h.run(sid, "Finish a", required_task_ids=["a"])
    assert delivery.status == "incomplete" and delivery.acceptance == "pending"
