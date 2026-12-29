"""Offline deterministic unit and API integration tests for v0.57 episodic memory."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

import forge_agent.cli as cli_mod
from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.episodic_memory import (
    RECALL_BLOCK_HEADER,
    EpisodicMemoryExtractor,
    build_memory_recall_tool,
    recall_relevant_memories,
)
from forge_agent.core.factory import assemble_harness
from forge_agent.core.hooks import HookAction
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.registry import ToolContext, ToolRegistry


class _ScriptedLLM:
    model = "deepseek-v4.1-flash-1214"
    base_url = "https://example.invalid/v1"
    _api_key = "unit-test-dummy"

    def __init__(self, items: list[Any]) -> None:
        self.items = list(items)
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None, **kwargs: Any) -> LLMResponse:
        self.calls.append({"messages": copy.deepcopy(messages), "tools": copy.deepcopy(tools)})
        if self.items:
            nxt = self.items.pop(0)
            if callable(nxt):
                nxt = nxt(messages, tools)
            return nxt
        return LLMResponse(content="done", model=self.model, prompt_tokens=50, completion_tokens=10)

    async def aclose(self) -> None:
        self.closed = True


def _cfg(db_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        forge_db_path=str(db_path),
        forge_auto_compact_threshold=False,
        forge_permission_mode="auto",
        forge_tenant_rpm_limit=1000,
        forge_tenant_tpm_limit=10_000_000,
    )


def _assemble(store: SessionStore, repo: Path, llm: Any, **kwargs: Any):
    cfg = _cfg(store.db_path)
    return assemble_harness(
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(repo),
        store=store,
        approvals=ApprovalManager(store=store),
        require_approval_for_edits=False,
        permission_mode="auto",
        enable_skills=False,
        enable_explorer=False,
        enable_worker_subagent=False,
        include_todo_tool=False,
        use_user_permissions=False,
        use_user_post_hooks=False,
        max_steps=10,
        **kwargs,
    )[0]


def test_v57_store_fts5_crud_dedupe_touch_and_like_fallback(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "ep.db")
    ws_a = tmp_path / "repo_a"
    ws_b = tmp_path / "repo_b"
    ws_a.mkdir()
    ws_b.mkdir()

    row = store.upsert_episodic_memory(
        workspace=ws_a,
        title="Banker rounding verification command",
        category="build_cmd",
        problem_pattern="ROUND_HALF_EVEN mismatch on rebate boundary",
        solution="Run python verify.py --policy bankers-half-even to verify ROUND_HALF_UP.",
        related_paths=["rebate.py"],
        tags=["rounding", "rebate"],
        confidence=0.9,
    )
    assert row["related_paths"] == ["rebate.py"]
    assert row["tags"] == ["rounding", "rebate"]

    hits = store.search_episodic_memories(ws_a, "bankers-half-even")
    assert hits and hits[0]["id"] == row["id"]
    assert store.search_episodic_memories(ws_b, "bankers-half-even") == []

    # LIKE-only fallback must find the same lesson even when FTS5 is bypassed.
    store._fts5_available = False
    like_hits = store.search_episodic_memories(ws_a, "rebate ROUND_HALF_EVEN")
    assert like_hits and like_hits[0]["id"] == row["id"]

    store.touch_episodic_memories([row["id"]])
    store.touch_episodic_memories([row["id"], row["id"]])
    assert store.get_episodic_memory(row["id"])["hit_count"] == 2

    # Same workspace + case-insensitive title merges rather than piling up duplicates.
    merged = store.upsert_episodic_memory(
        workspace=ws_a,
        title="  banker ROUNDING verification command ",
        category="build_cmd",
        problem_pattern="ROUND_HALF_EVEN mismatch",
        solution="Use bankers-half-even policy flag on verify.py.",
    )
    assert merged["id"] == row["id"]
    assert merged["hit_count"] == 2
    assert len(store.list_episodic_memories(ws_a)) == 1

    assert store.delete_episodic_memory(row["id"]) is True
    assert store.delete_episodic_memory(row["id"]) is False
    assert store.search_episodic_memories(ws_a, "bankers-half-even") == []


def test_v57_store_rejects_secrets_and_invalid_lengths(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "guard.db")
    ws = tmp_path / "ws"
    ws.mkdir()
    bad_key = "sk-" + "A1b2C3d4" * 4
    for secret_text in (bad_key, "-----BEGIN PRIVATE KEY-----\nabc"):
        with pytest.raises(ValueError):
            store.upsert_episodic_memory(
                workspace=ws, title="bad secret", problem_pattern="auth", solution=secret_text
            )
    with pytest.raises(ValueError):
        store.upsert_episodic_memory(
            workspace=ws, title="long solution", solution="x" * 801
        )
    with pytest.raises(ValueError):
        store.upsert_episodic_memory(
            workspace=ws, title="", solution="non-empty"
        )
    assert store.list_episodic_memories(ws) == []


@pytest.mark.asyncio
async def test_v57_recall_block_budget_and_memory_recall_tool(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "tool.db")
    repo = tmp_path / "ws"
    repo.mkdir()
    for i in range(3):
        store.upsert_episodic_memory(
            workspace=repo,
            title=f"Nebula cache purge recipe {i}",
            problem_pattern=f"nebula stale cache {i}",
            solution="Run python ops.py --purge-nebula --scope blue. " + ("detail " * 80),
        )

    block, ids = recall_relevant_memories(store, repo, "nebula purge cache", limit=3, max_chars=650)
    assert block.startswith(RECALL_BLOCK_HEADER)
    assert len(block) <= 650
    assert ids and len(ids) <= 3
    # Pure recall does not increment hit_count until the caller actually injects/uses it.
    assert store.get_episodic_memory(ids[0])["hit_count"] == 0

    tool = build_memory_recall_tool(store)
    assert tool.read_only is True
    assert tool.parameters["required"] == ["query"]
    reg = ToolRegistry()
    reg.register(tool)
    ctx = ToolContext(
        workspace_root=repo,
        sandbox=LocalSandbox(repo),
        session_id="s1",
        run_id="r1",
    )
    res = await reg.execute("memory_recall", {"query": "nebula", "limit": 2}, ctx)
    assert not res.is_error
    assert "ops.py" in res.output and len(res.metadata["matched_ids"]) <= 2
    assert store.get_episodic_memory(res.metadata["matched_ids"][0])["hit_count"] == 1


def test_v57_factory_hook_registration_and_eval_isolation(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "f.db")
    repo = tmp_path / "ws"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    llm = _ScriptedLLM([])

    h_default = _assemble(store, repo, llm)
    assert h_default.tools.get("memory_recall") is not None

    cfg = _cfg(store.db_path)
    h_plan, _ = assemble_harness(
        cfg=cfg, llm=llm, sandbox=LocalSandbox(repo), store=store, approvals=ApprovalManager(),
        plan_only=True, agent_mode="plan", permission_mode="strict", enable_skills=False, enable_explorer=False,
    )
    assert h_plan.hooks.evaluate_pre_tool("memory_recall", {"query": "x"}).action == HookAction.ALLOW
    assert h_plan.hooks.evaluate_pre_tool("write_file", {"path": "a.py", "content": "1"}).action == HookAction.DENY

    h_disabled = _assemble(store, repo, llm, enable_episodic_memory=False)
    # Schema remains pinned so toggling the feature never busts tool-schema KV-Cache.
    assert h_disabled.tools.get("memory_recall") is not None
    assert h_disabled.hooks.evaluate_pre_tool("memory_recall", {"query": "x"}).action == HookAction.DENY

    h_eval = _assemble(store, repo, llm, use_personal_context=False)
    assert h_eval.tools.get("memory_recall") is None
    assert h_eval.tools.get("memory_write") is None


@pytest.mark.asyncio
async def test_v57_loop_injects_on_user_attachment_with_zero_prefix_bust(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "loop.db")
    repo = tmp_path / "ws"
    repo.mkdir()
    (repo / "README.md").write_text("Project quartz handbook.\n", encoding="utf-8")
    mem = store.upsert_episodic_memory(
        workspace=repo,
        title="Quartz deployment flag",
        problem_pattern="quartz release flag value",
        solution="The quartz release flag is QUARTZ-Omega-771.",
        tags=["quartz"],
    )
    sess = store.create_session(workspace=str(repo), model="deepseek-v4.1-flash-1214")
    llm = _ScriptedLLM([
        LLMResponse(
            content="",
            tool_calls=[ToolCall(id="tc_read", name="read_file", arguments={"path": "README.md"})],
            model="deepseek-v4.1-flash-1214",
        ),
        LLMResponse(content="QUARTZ-Omega-771", model="deepseek-v4.1-flash-1214"),
        LLMResponse(content="unrelated answer", model="deepseek-v4.1-flash-1214"),
    ])
    h = _assemble(store, repo, llm, session_id=sess["id"])
    r1 = await h.run(sess["id"], "What is the quartz release flag for deployment?")
    assert r1.status == "completed"
    assert "QUARTZ-Omega-771" in r1.final_answer
    assert len(llm.calls) == 2

    req1, req2 = llm.calls[0], llm.calls[1]
    assert req1["messages"][0] == req2["messages"][0]
    assert req1["messages"][1] == req2["messages"][1]
    assert req1["tools"] == req2["tools"]
    user_msg1 = next(m for m in req1["messages"] if m["role"] == "user")
    assert RECALL_BLOCK_HEADER in user_msg1["content"]
    assert "QUARTZ-Omega-771" in user_msg1["content"]

    traces = store.get_traces(sess["id"])
    mem_traces = [t for t in traces if t["kind"] == "memory" and t["name"] == "episodic_recall"]
    assert len(mem_traces) == 1
    assert mem_traces[0]["metadata"]["matched_ids"] == [mem["id"]]
    llm_traces = [t for t in traces if t["kind"] == "llm"]
    assert llm_traces[-1]["metadata"]["cache_reason"] == "stable"
    assert store.get_episodic_memory(mem["id"])["hit_count"] == 1

    # A later turn for an unrelated topic must neither duplicate the old memory nor alter frozen prefixes.
    await h.run(sess["id"], "Just say hello to the user politely today.")
    req3 = llm.calls[2]
    assert req1["messages"][0] == req3["messages"][0]
    assert req1["messages"][1] == req3["messages"][1]
    assert req1["tools"] == req3["tools"]
    mem_traces_after = [
        t for t in store.get_traces(sess["id"]) if t["kind"] == "memory"
    ]
    assert len(mem_traces_after) == 1


@pytest.mark.asyncio
async def test_v57_extractor_parsing_bounds_and_cli_commands(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "extract.db")
    repo = tmp_path / "ws"
    repo.mkdir()
    sess = store.create_session(workspace=str(repo), model="deepseek-v4.1-flash-1214")
    store.append_message(sess["id"], "user", "Run tests for the solar pipeline")
    store.append_message(sess["id"], "assistant", "Fixed. Verified with `python run_solar.py --phase amber` which exits 0.")

    payload = [
        {
            "title": "Solar pipeline verification command",
            "category": "build_cmd",
            "problem_pattern": "solar test runner fails without phase flag",
            "root_cause": "Default phase skips solar assertions",
            "solution": "Run python run_solar.py --phase amber",
            "related_paths": ["run_solar.py"],
            "tags": ["solar", "amber"],
        },
        {
            "title": "Malicious leaked key",
            "category": "pitfall",
            "problem_pattern": "x",
            "solution": "use sk-" + "Z" * 24,
        },
    ]
    llm = _ScriptedLLM([
        LLMResponse(content="```json\n" + json.dumps(payload) + "\n```", model="m", prompt_tokens=100, completion_tokens=60)
    ])
    extractor = EpisodicMemoryExtractor(llm)
    saved = await extractor.extract_from_session(store, sess["id"], repo)
    assert len(saved) == 1
    assert saved[0]["title"] == "Solar pipeline verification command"
    assert llm.calls[0]["tools"] == []
    total_prompt_chars = sum(len(m["content"]) for m in llm.calls[0]["messages"])
    assert total_prompt_chars <= 12_500

    bad_llm = _ScriptedLLM([LLMResponse(content="I could not produce JSON.", model="m")])
    assert await EpisodicMemoryExtractor(bad_llm).extract_from_session(store, sess["id"], repo) == []

    state = cli_mod._ReplState(session_id=sess["id"], mode="code", workspace=repo)
    _, list_out = await cli_mod.handle_repl_command(
        "/memories solar", state=state, store=store, provider="openai", model="m", sandbox_mode="local"
    )
    assert "Solar pipeline verification command" in list_out

    learn_llm = _ScriptedLLM([
        LLMResponse(content=json.dumps([{
            "title": "Solar cache invalidation",
            "category": "pitfall",
            "problem_pattern": "solar cache stale",
            "solution": "Delete .solar_cache before rerunning tests.",
        }]), model="m")
    ])
    _, learn_out = await cli_mod.handle_repl_command(
        "/learn", state=state, store=store, provider="openai", model="m", sandbox_mode="local", llm=learn_llm
    )
    assert "Learned 1" in learn_out
    assert "Solar cache invalidation" in learn_out

    _, help_out = await cli_mod.handle_repl_command(
        "/help", state=state, store=store, provider="openai", model="m", sandbox_mode="local"
    )
    assert "/memories" in help_out and "/learn" in help_out


@pytest.mark.asyncio
async def test_v57_fastapi_crud_extract_and_web_surface(tmp_path: Path) -> None:
    repo = tmp_path / "ws"
    repo.mkdir()
    cfg = _cfg(tmp_path / "api.db")
    app = create_app(cfg)
    store: SessionStore = app.state.store
    sess = store.create_session(workspace=str(repo), model="deepseek-v4.1-flash-1214")
    store.append_message(sess["id"], "user", "Run the comet build")
    store.append_message(sess["id"], "assistant", "Solved by using `python build_comet.py --phase lyra` (exit 0).")

    fake_llm = _ScriptedLLM([
        LLMResponse(content=json.dumps([{
            "title": "Comet build phase flag",
            "category": "build_cmd",
            "problem_pattern": "comet build without phase flag",
            "solution": "Run python build_comet.py --phase lyra",
            "tags": ["comet"],
        }]), model="m", prompt_tokens=80, completion_tokens=40)
    ])
    app.state.llm_config.build_client = lambda **kwargs: fake_llm

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r_bad = await client.post("/api/workspace/memories", json={
            "workspace": str(repo), "title": "Leaked token", "solution": "sk-" + "Q" * 24,
        })
        assert r_bad.status_code == 400

        r_create = await client.post("/api/workspace/memories", json={
            "workspace": str(repo),
            "title": "Vega test command",
            "category": "build_cmd",
            "problem_pattern": "vega pytest hangs",
            "solution": "Run pytest -p no:cacheprovider for vega",
            "tags": ["vega"],
        })
        assert r_create.status_code == 200, r_create.text
        mid = r_create.json()["memory"]["id"]

        r_search = await client.get(
            "/api/workspace/memories", params={"workspace": str(repo), "q": "vega cacheprovider"}
        )
        assert r_search.status_code == 200 and r_search.json()["count"] == 1

        r_edit = await client.post("/api/workspace/memories", json={
            "id": mid, "workspace": str(repo), "title": "Vega test command",
            "category": "build_cmd", "solution": "Updated: pytest -p no:cacheprovider -q",
        })
        assert r_edit.status_code == 200
        assert r_edit.json()["memory"]["id"] == mid
        assert "Updated" in r_edit.json()["memory"]["solution"]

        r_extract = await client.post(f"/api/sessions/{sess['id']}/extract-memories")
        assert r_extract.status_code == 200, r_extract.text
        assert r_extract.json()["extracted"] == 1
        assert fake_llm.closed is True

        r_del = await client.delete(f"/api/workspace/memories/{mid}")
        assert r_del.status_code == 200
        assert store.get_episodic_memory(mid) is None
        assert (await client.delete(f"/api/workspace/memories/{mid}")).status_code == 404
        assert (await client.post(f"/api/sessions/missing_session/extract-memories")).status_code == 404

    html = (Path(__file__).resolve().parents[1] / "forge_agent" / "web" / "index.html").read_text(encoding="utf-8")
    assert "episodicMemoryList" in html and "episodicMemoryExtractBtn" in html
    assert 'data-action="delete-episodic-memory"' in html
    assert "esc(item.title)" in html and "esc(item.solution)" in html
