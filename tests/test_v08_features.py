"""v0.8.0 Offline Feature Tests: FORGE.md Project Memory, Atomic multi_edit, Workspace Files/Memory & Export API."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.checkpoints import rollback_run_checkpoints
from forge_agent.core.context import ContextManager
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import DeltaCallback, LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


def test_forge_md_project_memory_auto_discovery_and_kv_stability(tmp_path: Path) -> None:
    """FORGE.md (and AGENTS.md fallback) auto-inject into frozen static prefix without busting KV-Cache."""
    (tmp_path / "FORGE.md").write_text("Always run `pytest -q` and prefer type hints.\n", encoding="utf-8")
    cm = ContextManager()
    stored = [{"role": "user", "content": "hi", "is_compacted": False}]

    msgs1 = cm.to_openai_messages(stored, tmp_path, "local")
    assert "[Project Instructions (FORGE.md)]" in msgs1[1]["content"]
    assert "prefer type hints" in msgs1[1]["content"]

    # Mutating FORGE.md mid-run must NOT mutate the frozen session prefix
    (tmp_path / "FORGE.md").write_text("Changed mid-run\n", encoding="utf-8")
    msgs2 = cm.to_openai_messages(stored, tmp_path, "local")
    assert msgs1[1]["content"] == msgs2[1]["content"]

    # Fallback to AGENTS.md in a fresh workspace
    ws2 = tmp_path / "ws2"
    ws2.mkdir()
    (ws2 / "AGENTS.md").write_text("Use strict typing.\n", encoding="utf-8")
    cm2 = ContextManager()
    msgs_agents = cm2.to_openai_messages(stored, ws2, "local")
    assert "[Project Instructions (AGENTS.md)]" in msgs_agents[1]["content"]


@pytest.mark.asyncio
async def test_multi_edit_atomic_success_rollback_on_failure_and_ast_guard(tmp_path: Path) -> None:
    """multi_edit applies multiple hunks atomically, aborts cleanly on any mismatch, and validates Python AST."""
    src = tmp_path / "math_ops.py"
    original = "def add(a, b):\n    return a - b\n\ndef mul(a, b):\n    return a + b\n"
    src.write_text(original, encoding="utf-8")

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id="s1", run_id="r1")

    # 1. Atomicity check: hunk 1 matches, hunk 2 does NOT match -> file must remain untouched!
    fail_res = await reg.execute(
        "multi_edit",
        {
            "path": "math_ops.py",
            "edits": [
                {"old_text": "return a - b", "new_text": "return a + b"},
                {"old_text": "NON_EXISTENT_SNIPPET", "new_text": "return a * b"},
            ],
        },
        ctx,
    )
    assert fail_res.is_error
    assert "Aborted atomically" in fail_res.output
    assert src.read_text(encoding="utf-8") == original

    # 2. Atomic success across both hunks in a single turn with [syntax: OK]
    ok_res = await reg.execute(
        "multi_edit",
        {
            "path": "math_ops.py",
            "edits": [
                {"old_text": "return a - b", "new_text": "return a + b"},
                {"old_text": "return a + b\n", "new_text": "return a * b\n"},  # Wait: avoid ambiguity below
            ],
        },
        ctx,
    )
    # Note: after hunk 1, both functions have `return a + b`, so test unique context cleanly:
    src.write_text(original, encoding="utf-8")
    ok_res = await reg.execute(
        "multi_edit",
        {
            "path": "math_ops.py",
            "edits": [
                {"old_text": "def add(a, b):\n    return a - b", "new_text": "def add(a, b):\n    return a + b"},
                {"old_text": "def mul(a, b):\n    return a + b", "new_text": "def mul(a, b):\n    return a * b"},
            ],
        },
        ctx,
    )
    assert not ok_res.is_error
    assert ok_res.metadata["edits_count"] == 2
    assert ok_res.metadata["syntax_ok"] is True
    assert "[syntax: OK]" in ok_res.output
    assert "return a + b" in src.read_text(encoding="utf-8")
    assert "return a * b" in src.read_text(encoding="utf-8")


class _MultiEditToolLLM:
    model = "mock-v08"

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
            return LLMResponse(
                content="Applying atomic multi_edit",
                tool_calls=[
                    ToolCall(
                        id="me1",
                        name="multi_edit",
                        arguments={
                            "path": "cfg.py",
                            "edits": [
                                {"old_text": "A = 1", "new_text": "A = 10"},
                                {"old_text": "B = 2", "new_text": "B = 20"},
                            ],
                        },
                    )
                ],
                prompt_tokens=200,
                completion_tokens=40,
                model=self.model,
                finish_reason="tool_calls",
            )
        return LLMResponse(content="Done", prompt_tokens=300, completion_tokens=20, model=self.model)


@pytest.mark.asyncio
async def test_multi_edit_security_policy_and_checkpoint_rollback(tmp_path: Path) -> None:
    """multi_edit obeys SecurityPolicyHook (blocks .env, requires HITL) and creates rollback checkpoints."""
    hook = SecurityPolicyHook(require_approval_for_edits=True)
    assert hook.evaluate("multi_edit", {"path": ".env", "edits": []}).action == HookAction.DENY
    assert hook.evaluate("multi_edit", {"path": "cfg.py", "edits": []}).action == HookAction.REQUIRE_APPROVAL

    cfg_py = tmp_path / "cfg.py"
    cfg_py.write_text("A = 1\nB = 2\n", encoding="utf-8")
    store = SessionStore(tmp_path / "me.db")
    sess = store.create_session(workspace=str(tmp_path))
    reg = build_default_registry()
    harness = AgentHarness(
        llm=_MultiEditToolLLM(),
        tools=reg,
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False, read_only_tools=reg.read_only_names())]),
    )
    res = await harness.run(sess["id"], "update cfg")
    assert res.status == "completed"
    assert cfg_py.read_text(encoding="utf-8") == "A = 10\nB = 20\n"

    rolled = rollback_run_checkpoints(store, tmp_path, sess["id"], res.run_id)
    assert len(rolled) == 1
    assert cfg_py.read_text(encoding="utf-8") == "A = 1\nB = 2\n"


@pytest.mark.asyncio
async def test_api_workspace_files_memory_and_markdown_export(tmp_path: Path) -> None:
    """REST endpoints serve workspace file listing/reading (blocking .env), FORGE.md CRUD, and Markdown export."""
    ws = tmp_path / "proj"
    ws.mkdir()
    (ws / "main.py").write_text("print('hello')\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=12345\n", encoding="utf-8")

    cfg = Settings(forge_provider="mock", forge_db_path=str(tmp_path / "v08.db"))
    app = create_app(cfg)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # 1. List files (must hide .env)
        r_files = await client.get("/api/workspace/files", params={"workspace": str(ws)})
        assert r_files.status_code == 200
        paths = [f["path"] for f in r_files.json()["files"]]
        assert "main.py" in paths
        assert ".env" not in paths

        # 2. Read allowed file & block .env
        r_read = await client.get("/api/workspace/file", params={"workspace": str(ws), "path": "main.py"})
        assert r_read.status_code == 200
        assert "hello" in r_read.json()["content"]

        r_secret = await client.get("/api/workspace/file", params={"workspace": str(ws), "path": ".env"})
        assert r_secret.status_code == 403

        # 3. FORGE.md project memory PUT & GET
        r_put = await client.put(
            "/api/workspace/memory",
            json={"workspace": str(ws), "content": "# Project Rules\nUse pytest -q\n"},
        )
        assert r_put.status_code == 200
        assert r_put.json()["exists"] is True

        r_get = await client.get("/api/workspace/memory", params={"workspace": str(ws)})
        assert r_get.status_code == 200
        assert "Use pytest -q" in r_get.json()["content"]

        # 4. Session Markdown export
        s_id = (
            await client.post(
                "/api/sessions",
                json={"workspace": str(ws), "provider": "mock", "model": "mock-forge-v1"},
            )
        ).json()["session"]["id"]
        r_run = await client.post(
            f"/api/sessions/{s_id}/runs",
            json={"prompt": "检查一下工作区", "require_approval_for_edits": False},
        )
        run_id = r_run.json()["run_id"]
        async with client.stream("GET", f"/api/runs/{run_id}/events") as stream:
            async for _ in stream.aiter_lines():
                pass

        r_exp = await client.get(f"/api/sessions/{s_id}/export")
        assert r_exp.status_code == 200
        md = r_exp.json()["markdown"]
        assert f"`{s_id}`" in md
        assert "## User (#1)" in md
        assert "## ForgeAgent" in md
