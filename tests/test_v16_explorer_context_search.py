"""Offline unit & API tests for ForgeAgent v0.16.0:
- Upgraded parallel read-only ExplorerSubagent (read_file, grep_search, glob_files, repo_map)
- White-box /context Token Breakdown (ContextManager + API) + multi_edit compaction tracking
- Full-text SQLite Session Search (title + message body with match_snippet)
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.context import ContextManager
from forge_agent.core.llm import LLMClient, LLMResponse, ToolCall
from forge_agent.core.subagent import ExplorerSubagent, build_readonly_explorer_registry
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore


class _ParallelExplorerStubLLM(LLMClient):
    """Issues 3 read-only tool calls in a single turn (glob_files + repo_map + .env block test)."""

    model = "stub-parallel-explorer"

    def __init__(self) -> None:
        self.turn = 0
        self.seen_tool_messages: list[dict[str, Any]] = []

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta=None,
    ) -> LLMResponse:
        self.turn += 1
        if self.turn == 1:
            return LLMResponse(
                content="Inspecting repo structure and files in parallel.",
                tool_calls=[
                    ToolCall(id="tc_1", name="glob_files", arguments={"pattern": "*.py"}),
                    ToolCall(id="tc_2", name="repo_map", arguments={"max_tokens": 500}),
                    ToolCall(id="tc_3", name="read_file", arguments={"path": ".env"}),
                ],
                prompt_tokens=120,
                completion_tokens=40,
            )
        self.seen_tool_messages = [m for m in messages if m.get("role") == "tool"]
        return LLMResponse(
            content="Parallel exploration complete: found calc.py and blocked .env.",
            tool_calls=[],
            prompt_tokens=220,
            completion_tokens=30,
        )


@pytest.mark.asyncio
async def test_explorer_subagent_parallel_tools_and_readonly_security(tmp_path: Path) -> None:
    (tmp_path / "calc.py").write_text("def add_nums(a, b):\n    return a + b\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET_TOKEN=super_secret_123\n", encoding="utf-8")

    reg = build_readonly_explorer_registry()
    assert set(reg.list_names()) == {"read_file", "grep_search", "glob_files", "repo_map", "codebase_search", "code_symbols"}

    llm = _ParallelExplorerStubLLM()
    sandbox = LocalSandbox(tmp_path)
    explorer = ExplorerSubagent(llm=llm, sandbox=sandbox, max_steps=4)
    res = await explorer.explore("Find python modules and symbols")

    assert res.steps == 2
    assert "Parallel exploration complete" in res.report
    # Verify exact order preservation across parallel asyncio.gather batch
    assert [m["tool_call_id"] for m in llm.seen_tool_messages] == ["tc_1", "tc_2", "tc_3"]
    assert "calc.py" in llm.seen_tool_messages[0]["content"]
    assert "add_nums" in llm.seen_tool_messages[1]["content"]
    # .env must be blocked by SecurityPolicyHook even inside ExplorerSubagent
    assert "Blocked" in llm.seen_tool_messages[2]["content"]
    assert "super_secret_123" not in llm.seen_tool_messages[2]["content"]


def test_context_breakdown_and_multi_edit_compaction(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")
    store = SessionStore(tmp_path / "forge.db")
    sess = store.create_session(title="Breakdown Test", workspace=str(tmp_path), model="deepseek-chat")
    sid = sess["id"]

    # Add enough messages including a stale large tool output and a multi_edit call
    store.append_message(sid, "user", "Please refactor app.py and verify tests.")
    store.append_message(
        sid,
        "assistant",
        "Reading app.py first.",
        tool_calls=[{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"app.py"}'}}],
    )
    store.append_message(sid, "tool", "X" * 900, name="read_file", tool_call_id="c1")
    store.append_message(
        sid,
        "assistant",
        "Applying multi_edit to app.py.",
        tool_calls=[
            {
                "id": "c2",
                "type": "function",
                "function": {"name": "multi_edit", "arguments": json.dumps({"path": "app.py", "edits": []})},
            }
        ],
    )
    store.append_message(sid, "tool", "Edited app.py cleanly.", name="multi_edit", tool_call_id="c2")
    store.append_message(sid, "user", "Now summarize.")
    store.append_message(sid, "assistant", "Done refactoring app.py.")
    store.append_message(sid, "user", "Anything else?")
    store.append_message(sid, "assistant", "All good.")

    cm = ContextManager(
        compact_threshold_tokens=4000,
        prune_tool_age_messages=3,
        prune_tool_min_chars=500,
    )
    all_msgs = store.get_messages(sid, include_compacted=True)
    bd = cm.inspect_context_breakdown(
        stored_messages=all_msgs,
        workspace_root=tmp_path,
        sandbox_mode="local",
        active_todos=[{"id": "1", "content": "Refactor app.py", "status": "completed"}],
    )

    assert bd["compact_threshold_tokens"] == 4000
    assert bd["total_tokens_est"] > 0
    assert bd["active_messages"] == 9
    assert bd["compacted_messages"] == 0
    assert bd["prunable_tool_outputs"] == 1
    seg_ids = [s["id"] for s in bd["segments"]]
    assert seg_ids == ["system", "workspace", "conversation", "tools", "memory"]
    assert sum(s["tokens"] for s in bd["segments"]) == bd["total_tokens_est"]

    # Force compaction and confirm `multi_edit` is captured in `Files edited`
    info = cm.maybe_compact(store, sid, tmp_path, "local", force=True)
    assert info is not None
    assert info["compacted_messages"] > 0
    compacted_msgs = store.get_messages(sid, include_compacted=False)
    summary_notes = [m["content"] for m in compacted_msgs if m.get("name") == "context_compaction"]
    assert summary_notes
    assert "app.py" in summary_notes[0]


def test_context_breakdown_and_full_text_session_search_api(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("x = 1\n", encoding="utf-8")
    cfg = Settings(
        forge_db_path=str(tmp_path / "api_test.db"),
        forge_llm_provider="openai",
        forge_model="deepseek-chat",
        forge_default_workspace=str(tmp_path),
    )
    app = create_app(cfg)
    client = TestClient(app)

    # Create two sessions with distinct titles and hidden body keywords
    r1 = client.post("/api/sessions", json={"title": "Auth Cleanup", "workspace": str(tmp_path)})
    assert r1.status_code == 200
    s1 = r1.json()["session"]["id"]

    r2 = client.post("/api/sessions", json={"title": "Billing Refactor", "workspace": str(tmp_path)})
    assert r2.status_code == 200
    s2 = r2.json()["session"]["id"]

    # Insert a message with a unique body token only in s1 directly via store
    store = SessionStore(cfg.resolved_db_path())
    store.append_message(s1, "user", "Investigate QuantumFluxError in oauth callback handler")
    store.append_message(s1, "assistant", "Located QuantumFluxError in token verification step.")
    store.append_message(s2, "user", "Update invoice rounding precision.")

    # 1. Context breakdown API
    bd_resp = client.get(f"/api/sessions/{s1}/context-breakdown")
    assert bd_resp.status_code == 200
    bd = bd_resp.json()
    assert bd["active_messages"] == 2
    assert len(bd["segments"]) == 5
    assert client.get("/api/sessions/does_not_exist/context-breakdown").status_code == 404

    # 2. Full-text search matches message body even when not in title
    sr_body = client.get("/api/sessions/search", params={"q": "QuantumFluxError"})
    assert sr_body.status_code == 200
    hits = sr_body.json()["sessions"]
    assert len(hits) == 1
    assert hits[0]["id"] == s1
    assert "QuantumFluxError" in (hits[0].get("match_snippet") or "")

    # 3. Search also matches by title cleanly
    sr_title = client.get("/api/sessions/search", params={"q": "Billing"})
    assert sr_title.status_code == 200
    title_hits = sr_title.json()["sessions"]
    assert len(title_hits) == 1
    assert title_hits[0]["id"] == s2
