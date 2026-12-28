"""v0.52 cache hardening tests covering todo dedup, batch pruning, compaction stability,
wire reasoning fallback, route-switch diagnostics, @file anchoring, and tool-gating pinning.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from openai import BadRequestError

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.context import ContextManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import (
    LLMResponse,
    OpenAICompatibleClient,
    ToolCall,
    supports_wire_reasoning_content,
)
from forge_agent.core.loop import AgentHarness
from forge_agent.core.router import ModelRouterClient
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry, build_todo_write_tool
from forge_agent.tools.registry import ToolRegistry


def test_storage_import_before_core_has_no_circular_import() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", "from forge_agent.storage.store import SessionStore; print(SessionStore.__name__)"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "SessionStore" in proc.stdout


@pytest.mark.asyncio
async def test_todo_write_in_history_suppresses_redundant_ephemeral_checklist(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "todo.db")
    sid = store.create_session(workspace=str(tmp_path), model="stub")["id"]
    reg = ToolRegistry()
    reg.register(build_todo_write_tool(store))

    sent: list[list[dict]] = []

    class ScriptLLM:
        model = "stub"

        def __init__(self) -> None:
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            sent.append(messages)
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(
                    "",
                    [ToolCall("tc1", "todo_write", {"todos": [{"id": "t1", "content": "Inspect", "status": "completed"}]})],
                    prompt_tokens=200,
                    cached_tokens=0,
                    cache_reported=True,
                )
            return LLMResponse("Done.", prompt_tokens=300, cached_tokens=200, cache_reported=True)

    harness = AgentHarness(ScriptLLM(), reg, LocalSandbox(tmp_path), store)
    r1 = await harness.run(sid, "Turn 1")
    assert r1.status == "completed"
    # Step 2 must NOT append a redundant trailing [Active Task Checklist] user message.
    assert not any("[Active Task Checklist]" in str(m.get("content", "")) for m in sent[1])
    assert sent[1][-1]["role"] == "tool" and sent[1][-1]["name"] == "todo_write"

    # Turn 2 must NOT mutate the user message with a duplicate checklist when todos are unchanged.
    r2 = await harness.run(sid, "Turn 2")
    assert r2.status == "completed"
    assert sent[2][-1] == {"role": "user", "content": "Turn 2"}
    # Exact prefix match up to the previous turn's messages.
    assert sent[2][: len(sent[1])] == sent[1]

    # External UI update (not via todo_write) MUST inject the updated checklist.
    store.set_todos(sid, [{"id": "t1", "content": "Inspect", "status": "completed"}, {"id": "t2", "content": "UI task", "status": "pending"}])
    r3 = await harness.run(sid, "Turn 3")
    assert r3.status == "completed"
    assert "t2?UI task" in sent[3][-1]["content"]

    # After compaction hides the old todo_write tool message, checklist reappears automatically.
    harness.context.maybe_compact(store, sid, tmp_path, "local", force=True)
    msgs_after = harness.context.to_openai_messages(
        store.get_messages(sid, include_compacted=False),
        tmp_path,
        "local",
        active_todos=store.get_todos(sid),
    )
    assert any("UI task" in str(m.get("content", "")) for m in msgs_after[2:])


def test_watermark_batch_tier1_pruning_stays_stable_across_steps_and_reopen(tmp_path: Path) -> None:
    db = tmp_path / "prune.db"
    store = SessionStore(db)
    sid = store.create_session(workspace=str(tmp_path), model="stub")["id"]

    # Create enough messages to cross 75% of compact_threshold_tokens=800 (600 tokens = 2400 chars).
    store.append_message(sid, "user", "start")
    for i in range(4):
        store.append_message(
            sid,
            "assistant",
            f"step {i}",
            tool_calls=[{"id": f"c{i}", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}],
        )
        store.append_message(sid, "tool", f"line {i}\n" * 120, tool_call_id=f"c{i}", name="read_file")
    for i in range(4):
        store.append_message(sid, "user", f"recent {i}")

    cm = ContextManager(compact_threshold_tokens=800, prune_tool_age_messages=4, prune_tool_min_chars=300)
    cm.bind_session(store, sid, tmp_path, "local")
    m1 = cm.to_openai_messages(store.get_messages(sid), tmp_path, "local")
    pruned1 = [m["content"] for m in m1 if m["role"] == "tool" and m["content"].startswith("[Pruned stale ")]
    assert len(pruned1) >= 1

    # Add a new short assistant/user turn: effective chars stay below 75%, so watermark MUST NOT advance
    # and the entire previous prefix must stay byte-identical (no sliding-window cache bust!).
    store.append_message(sid, "assistant", "noted")
    store.append_message(sid, "user", "next small question")
    m2 = cm.to_openai_messages(store.get_messages(sid), tmp_path, "local")
    assert m2[: len(m1)] == m1

    # Reopening Store + ContextManager reloads the persisted pruning watermark identically.
    store2 = SessionStore(db)
    cm2 = ContextManager(compact_threshold_tokens=800, prune_tool_age_messages=4, prune_tool_min_chars=300)
    cm2.bind_session(store2, sid, tmp_path, "local")
    m3 = cm2.to_openai_messages(store2.get_messages(sid), tmp_path, "local")
    assert m3 == m2


def test_compaction_anti_thrash_and_preserves_workspace_base_prefix(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.py").write_text("def alpha():\n    return 1\n", encoding="utf-8")
    store = SessionStore(tmp_path / "cmp.db")
    sid = store.create_session(workspace=str(root), model="stub")["id"]

    cm = ContextManager(compact_threshold_tokens=4000, keep_recent_messages=6)
    store.append_message(sid, "user", "inspect a.py")
    cm.bind_session(store, sid, root, "local")
    initial_ws = cm.to_openai_messages(store.get_messages(sid), root, "local")[1]["content"]

    # Simulate realistic multi-turn tool outputs and a new file added before compaction.
    for i in range(6):
        store.append_message(
            sid,
            "assistant",
            f"call {i}",
            tool_calls=[{"id": f"k{i}", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}],
        )
        store.append_message(sid, "tool", f"payload {i} " + ("x" * 1200), tool_call_id=f"k{i}", name="read_file")
    (root / "b.py").write_text("def beta():\n    return 2\n", encoding="utf-8")
    store.append_message(sid, "user", "continue after creating b.py")

    # Observed prompt includes ~2000 tokens of tool schema overhead (total 4500 > 4000).
    info1 = cm.maybe_compact(store, sid, root, "local", observed_prompt_tokens=4500)
    assert info1 is not None
    active_after = store.get_messages(sid, include_compacted=False)
    # Adaptive split should have reduced kept recent messages below 6 to create real headroom.
    non_summary = [m for m in active_after if m.get("name") != "context_compaction"]
    assert len(non_summary) < 6

    # messages[1] workspace base MUST stay byte-identical across compaction (delta anchored to user turn).
    msgs_after = cm.to_openai_messages(active_after, root, "local")
    assert msgs_after[1]["content"] == initial_ws
    assert any("b.py" in str(m.get("content", "")) for m in msgs_after[2:])

    # Immediately calling maybe_compact again with only 1 tiny new message must NOT thrash.
    store.append_message(sid, "assistant", "ok")
    info2 = cm.maybe_compact(store, sid, root, "local", observed_prompt_tokens=4100)
    assert info2 is None


@pytest.mark.asyncio
async def test_wire_reasoning_default_policy_and_bad_request_auto_fallback() -> None:
    assert supports_wire_reasoning_content("deepseek-v4.1-flash-1017", "https://maas.qianwenaiapi.com/compatible-mode/v1") is False
    assert supports_wire_reasoning_content("deepseek-chat", "https://api.deepseek.com/v1") is False
    assert supports_wire_reasoning_content("deepseek-reasoner", "https://api.deepseek.com/v1") is True
    assert supports_wire_reasoning_content("deepseek-r1-250120", "https://example.test/v1") is True

    client = OpenAICompatibleClient("k", "http://localhost:8080/v1", "deepseek-v4.1-flash-1017")
    captured_payloads: list[list[dict]] = []

    async def ok_stream():
        yield SimpleNamespace(
            model="deepseek-v4.1-flash-1017",
            usage={"prompt_tokens": 100, "completion_tokens": 5, "prompt_tokens_details": {"cached_tokens": 80}},
            choices=[SimpleNamespace(finish_reason="stop", delta=SimpleNamespace(content="ok", tool_calls=None))],
        )

    async def fake_create(**kwargs):
        captured_payloads.append(kwargs["messages"])
        if len(captured_payloads) == 1:
            req = httpx.Request("POST", "http://localhost:8080/v1/chat/completions")
            resp = httpx.Response(400, request=req, json={"error": {"message": "missing reasoning_content"}})
            raise BadRequestError("missing reasoning_content", response=resp, body=None)
        return ok_stream()

    client._client.chat.completions.create = AsyncMock(side_effect=fake_create)
    msgs = [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "reasoning_content": "thought", "tool_calls": [{"id": "1", "type": "function", "function": {"name": "x", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "1", "name": "x", "content": "ok"},
    ]
    try:
        res = await client.complete(msgs, [])
        assert res.response_model == "deepseek-v4.1-flash-1017"
        assert res.endpoint == "http://localhost:8080/v1"
        assert "reasoning_content" not in captured_payloads[0][1]
        assert captured_payloads[1][1]["reasoning_content"] == "thought"
        assert client._wire_reasoning_override is True
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_router_failover_endpoint_reported_as_route_change(tmp_path: Path) -> None:
    class StubClient:
        def __init__(self, base_url: str, fail_once: bool = False) -> None:
            self.model = "shared-model"
            self.base_url = base_url
            self.fail_once = fail_once
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            self.calls += 1
            if self.fail_once and self.calls >= 2:
                raise RuntimeError("503 service unavailable")
            return LLMResponse("ok", model=self.model, prompt_tokens=100, cached_tokens=0, cache_reported=True)

    primary = StubClient("https://primary.example/v1", fail_once=True)
    fallback = StubClient("https://fallback.example/v1", fail_once=False)
    router = ModelRouterClient(primary, [fallback], max_retries_per_provider=0, base_backoff_sec=0)

    store = SessionStore(tmp_path / "route.db")
    sid = store.create_session(workspace=str(tmp_path), model="shared-model")["id"]
    harness = AgentHarness(router, ToolRegistry(), LocalSandbox(tmp_path), store)

    r1 = await harness.run(sid, "turn 1")
    r2 = await harness.run(sid, "turn 2")
    assert r1.status == "completed" and r2.status == "completed"
    llm_traces = [t["metadata"] for t in store.get_traces(sid) if t["kind"] == "llm"]
    assert llm_traces[0]["cache_reason"] == "cold"
    assert llm_traces[1]["cache_reason"] == "route"


@pytest.mark.asyncio
async def test_at_mention_anchored_on_user_turn_across_steps(tmp_path: Path) -> None:
    (tmp_path / "helper.py").write_text("def double(n):\n    return n * 2\n", encoding="utf-8")
    sent: list[list[dict]] = []

    class MultiStepLLM:
        model = "stub"

        def __init__(self) -> None:
            self.step = 0

        async def complete(self, messages, tools, **kwargs):
            sent.append(messages)
            self.step += 1
            if self.step == 1:
                return LLMResponse(
                    "",
                    [ToolCall("c1", "read_file", {"path": "helper.py"})],
                    prompt_tokens=100,
                    cached_tokens=0,
                    cache_reported=True,
                )
            return LLMResponse("Explained.", prompt_tokens=150, cached_tokens=100, cache_reported=True)

    store = SessionStore(tmp_path / "mention.db")
    sid = store.create_session(workspace=str(tmp_path), model="stub")["id"]
    harness = AgentHarness(MultiStepLLM(), build_default_registry(), LocalSandbox(tmp_path), store)
    res = await harness.run(sid, "Explain @helper.py")
    assert res.status == "completed"
    # Step 1 and Step 2 share byte-identical prefix including the anchored @file user turn (no trailing system shift!).
    assert sent[1][: len(sent[0])] == sent[0]
    assert sent[0][2]["role"] == "user" and "def double(n):" in sent[0][2]["content"]
    assert all(m["role"] != "system" for m in sent[1][2:])


def test_assemble_harness_pins_adaptive_toolset_for_existing_session(tmp_path: Path) -> None:
    ws = tmp_path / "small_repo"
    ws.mkdir()
    for i in range(2):
        (ws / f"f{i}.py").write_text(f"x = {i}\n", encoding="utf-8")

    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "pin.db"), forge_adaptive_gating_threshold=2)
    store = SessionStore(cfg.resolved_db_path())
    sid = store.create_session(workspace=str(ws), model="stub")["id"]
    store.append_message(sid, "user", "hello")

    h1, _ = assemble_harness(
        cfg=cfg,
        llm=SimpleNamespace(model="stub"),
        sandbox=LocalSandbox(ws),
        store=store,
        approvals=ApprovalManager(),
        use_personal_context=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        session_id=sid,
    )
    h1.context.bind_session(store, sid, ws, "local")
    assert "delegate_explore" not in h1.tools.list_names()

    # Adding a 3rd file crosses threshold=2, but the existing session must keep its pinned toolset.
    (ws / "f2.py").write_text("x = 2\n", encoding="utf-8")
    h2, _ = assemble_harness(
        cfg=cfg,
        llm=SimpleNamespace(model="stub"),
        sandbox=LocalSandbox(ws),
        store=store,
        approvals=ApprovalManager(),
        use_personal_context=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        session_id=sid,
    )
    assert h2.tools.list_names() == h1.tools.list_names()


@pytest.mark.asyncio
async def test_second_llm_compaction_does_not_duplicate_earlier_summary_notes_or_thrash(tmp_path: Path) -> None:
    ws = tmp_path / "multi_cmp"
    ws.mkdir()
    (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
    store = SessionStore(tmp_path / "multi_cmp.db")
    sid = store.create_session(workspace=str(ws), model="stub")["id"]

    class _StubCondenser:
        model = "stub"
        base_url = ""

        def __init__(self) -> None:
            self.calls = 0

        async def complete(self, messages, tools=None, **kwargs):
            self.calls += 1
            return SimpleNamespace(
                model="stub",
                endpoint="",
                content=f"## Goal\nCondensed round {self.calls}\n## Verified Facts & Findings\n- fact-{self.calls}\n",
                finish_reason="stop",
                prompt_tokens=100,
                completion_tokens=40,
                cached_tokens=0,
                has_cache_usage=False,
                latency_ms=10,
            )

    cm = ContextManager(compact_threshold_tokens=1000, keep_recent_messages=2)
    condenser = _StubCondenser()

    # Round 1
    store.append_message(sid, "user", "inspect a.py")
    for i in range(4):
        store.append_message(
            sid,
            "assistant",
            f"step {i}",
            tool_calls=[{"id": f"c{i}", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"a.py"}'}}],
        )
        store.append_message(sid, "tool", "content " + ("x" * 600), tool_call_id=f"c{i}", name="read_file")
    info1 = await cm.maybe_compact_async(store, sid, ws, "local", force=True, llm=condenser, focus="keep-facts")
    assert info1 is not None and info1["compaction_mode"] == "llm_semantic"

    # Immediately trying non-forced compaction with only 1 tiny new message must NOT thrash even if observed >> 1.3x threshold.
    store.append_message(sid, "user", "tiny ping")
    store.append_message(sid, "assistant", "tiny pong")
    info_skip = await cm.maybe_compact_async(store, sid, ws, "local", observed_prompt_tokens=9999, llm=condenser)
    assert info_skip is None

    # Round 2 with substantial new turns
    for i in range(4, 8):
        store.append_message(
            sid,
            "assistant",
            f"step {i}",
            tool_calls=[{"id": f"c{i}", "type": "function", "function": {"name": "edit_file", "arguments": '{"path":"a.py"}'}}],
        )
        store.append_message(sid, "tool", "edited " + ("y" * 600), tool_call_id=f"c{i}", name="edit_file")
    info2 = await cm.maybe_compact_async(store, sid, ws, "local", force=True, llm=condenser, focus="keep-facts")
    assert info2 is not None and info2["compaction_mode"] == "llm_semantic"

    active = store.get_messages(sid, include_compacted=False)
    summary_msgs = [m for m in active if m["role"] == "system" and m.get("name") == "context_compaction"]
    assert len(summary_msgs) == 1
    body = summary_msgs[0]["content"]
    assert "Condensed round 2" in body
    assert "Files inspected: a.py" in body
    assert "Files modified: a.py" in body
    assert "Earlier summary notes:" not in body
    assert "Preservation focus:" not in body

