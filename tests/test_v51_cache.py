"""Cache accounting and stable request boundaries across real store reopens."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from forge_agent.core.cache_metrics import diagnose
from forge_agent.core.context import ContextManager
from forge_agent.core.llm import LLMResponse, OpenAICompatibleClient, parse_cache_usage
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import ToolRegistry


@pytest.mark.parametrize("usage,expected", [
    ({"prompt_tokens": 80}, (80, 0, 0, False)),
    ({"prompt_tokens": 80, "prompt_tokens_details": {"cached_tokens": 0}}, (80, 0, 0, True)),
    ({"prompt_tokens": 80, "prompt_cache_hit_tokens": 81}, (80, 0, 0, False)),
    ({"prompt_cache_hit_tokens": 95, "prompt_cache_miss_tokens": 5}, (100, 0, 95, True)),
    ({"input_tokens": 4, "cache_read_input_tokens": 95, "cache_creation_input_tokens": 1,
      "output_tokens": 5}, (100, 5, 95, True)),
    (SimpleNamespace(prompt_tokens=80, prompt_tokens_details=SimpleNamespace(cached_tokens=60)),
     (80, 0, 60, True)),
])
def test_provider_counters(usage, expected):
    assert parse_cache_usage(usage) == expected


async def test_stream_does_not_invent_hits_or_misses():
    client = OpenAICompatibleClient("", "http://localhost:8080/v1", "local")

    async def stream(usage):
        yield SimpleNamespace(usage=usage, choices=[])
        yield SimpleNamespace(usage={"completion_tokens": 9}, choices=[])

    try:
        for value in (None, 0, 950):
            client._client.chat.completions.create = AsyncMock(return_value=stream(
                {"prompt_tokens": 1000, "prompt_cache_hit_tokens": value}))
            response = await client.complete([{"role": "user", "content": "test"}], [])
            assert response.has_cache_usage == (value is not None)
            assert (response.prompt_tokens, response.completion_tokens, response.cached_tokens) == (1000, 9, value or 0)
    finally:
        await client.aclose()


class Capture:
    model = "local"

    def __init__(self):
        self.sent = []
        self.replies = iter([(100, 0, True), (900, 855, True), (1000, 0, False), (100, 0, True)])

    async def complete(self, messages, tools, **kwargs):
        self.sent.append(messages)
        tokens, hits, known = next(self.replies)
        return LLMResponse("ok", prompt_tokens=tokens, cached_tokens=hits, cache_reported=known)


async def test_reopen_change_and_diagnose(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.py").write_text("def original(): pass")
    path = tmp_path / "store.db"
    store = SessionStore(path)
    sid = store.create_session(workspace=str(root), model="local")["id"]
    client = Capture()
    for i in range(4):
        store = SessionStore(path)
        if i == 1:
            (root / "new.py").write_text("def newer(): pass")
        if i == 3:
            (root / "FORGE.md").write_text("use new policy")
        store.set_todos(sid, [{"id": "a", "content": f"task {i}", "status": "pending"}])
        agent = AgentHarness(client, ToolRegistry(), LocalSandbox(root), store)
        result = await agent.run(sid, f"request {i}")
        assert result.status == "completed", result.final_answer
        if i == 2:
            assert result.cache_prompt_tokens == 0
            for summary in (store.get_session_stats(sid), store.get_global_usage_summary()):
                assert summary["warm_cache_hit_rate"] == 95
                assert summary["cache_hit_rate"] == 85.5 and summary["cache_coverage"] == 50
                assert summary["by_model"][0]["warm_cache_hit_rate"] == 95
                assert summary["prompt_tokens"] == 2000
    first, second, third, fourth = client.sent
    assert first[:2] == second[:2] == third[:2]
    assert "newer" in second[-1]["content"] and "task 1" in second[-1]["content"]
    assert "task 0" not in second[-1]["content"]
    assert first[2] == second[2]
    assert "newer" in str(third) and "use new policy" in fourth[1]["content"]
    assert store.get_messages(sid)[0]["content"] == "request 0"
    traces = [t["metadata"] for t in store.get_traces(sid) if t["kind"] == "llm"]
    assert [t["cache_reason"] for t in traces] == ["cold", "stable", "stable", "workspace"]
    assert [t["cache_hit_rate"] for t in traces] == [0, 95, None, 0]
    assert "request 0" not in str(store.prefix_state(sid))
    store.rewind_session(sid, 0)
    assert store.prefix_state(sid) == ({}, {})
    assert store.get_session_stats(sid)["cache_hit_rate"] is None
    assert store.get_global_usage_summary()["warm_cache_hit_rate"] == 85.5


def test_index_invalidation_and_isolation(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "private.py").write_text("def original(): pass")
    store = SessionStore(tmp_path / "store.db")
    ctx = ContextManager()
    first = store.create_session(workspace=str(root))["id"]
    second = store.create_session(workspace=str(root))["id"]

    def request(sid):
        store.append_message(sid, "user", "list")
        ctx.bind_session(store, sid, root, "local")
        return str(ctx.to_openai_messages(store.get_messages(sid), root, "local"))

    assert "original" in request(first)
    (root / "private.py").write_text("def updated(): pass")
    assert "updated" in request(first)
    assert "original" not in request(second)
    (root / ".forgeignore").write_text("private.py\n")
    assert "private.py" not in request(first)
    store.delete_session(second)
    assert store.prefix_state(second) == ({}, {})


def test_diagnose_stable_prefix_and_changed_history():
    messages = [{"content": text} for text in ("policy", "workspace", "user", "answer")]

    def check(prev, data=messages, tools=None, model="model"):
        return diagnose(prev, data, len(data), tools or [], model, "endpoint")

    initial, why = check({})
    assert why == "cold"
    assert check(initial, messages + [{"content": "next"}])[1] == "stable"
    assert check(initial, tools=["new"])[1] == "tools"
    assert check(initial, model="other")[1] == "route"
    assert check(initial, messages[:3])[1] == "history"
    assert check(initial, [{"content": "changed"}] + messages[1:])[1] == "system"


def test_upgrade_preserves_historical_ledger(tmp_path):
    db = tmp_path / "old.db"
    store = SessionStore(db)
    sid = store.create_session(workspace=str(tmp_path))["id"]
    store.add_trace(sid, "legacy", 1, "llm", "local", "ok", prompt_tokens=100, metadata={"cached_tokens": 80})
    with store._connect() as conn:
        conn.execute("ALTER TABLE usage_ledger DROP COLUMN cache_warm")
        conn.execute("ALTER TABLE usage_ledger DROP COLUMN cache_reported")
        conn.execute("DROP TABLE session_prefix")
    store = SessionStore(db)
    store.add_trace(sid, "new", 1, "llm", "local", "ok", prompt_tokens=100,
                    metadata={"cache_reported": False, "cached_tokens": 0})
    for stats in (store.get_global_usage_summary(), store.get_session_stats(sid)):
        assert stats["cache_hit_rate"] == 80
        assert stats["cache_coverage"] == 50
        assert stats["warm_cache_hit_rate"] is None
    store.clear_usage()
    assert SessionStore(db).get_global_usage_summary()["cache_hit_rate"] is None


def test_todo_does_not_rewrite_history_or_tool_payload(tmp_path):
    ctx = ContextManager()
    history = [{"role": "user", "content": "go"},
               {"role": "assistant", "content": "", "tool_calls": [
                   {"id": "a", "type": "function", "function": {"name": "test", "arguments": "{}"}}]},
               {"role": "tool", "content": '{"ok":true}', "tool_call_id": "a"}]
    def with_list(text):
        return ctx.to_openai_messages(history, tmp_path, "local", active_todos=[
            {"id": "review", "status": "pending", "content": text}])
    before, after = with_list("first"), with_list("second")
    assert before[:-1] == after[:-1]
    assert before[-2]["content"] == history[-1]["content"]
    assert before[-1]["role"] == "user" and "second" in after[-1]["content"]
