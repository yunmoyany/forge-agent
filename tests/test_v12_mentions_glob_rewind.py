"""Offline verification tests for v0.12.0:
1. `@file` & `@file:start-end` automatic prompt context resolution + secret/traversal safety + KV-cache prefix preservation.
2. `glob_files` cross-platform read-only built-in tool.
3. Time-Travel Session Rewind (`POST /api/sessions/{id}/rewind`) with optional file checkpoint rollback.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import LLMResponse
from forge_agent.core.loop import AgentHarness
from forge_agent.core.mentions import resolve_at_mentions
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


def test_at_mention_resolver_ranges_and_security(tmp_path: Path) -> None:
    (tmp_path / "calc.py").write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET_KEY=super_secret\n", encoding="utf-8")

    res = resolve_at_mentions(
        "Please check @calc.py:2-4 and also ignore @.env and @../outside.py",
        tmp_path,
    )
    assert len(res.mentions) == 1
    m = res.mentions[0]
    assert m.rel_path == "calc.py"
    assert m.start_line == 2 and m.end_line == 4
    assert "2 | line2" in m.content
    assert "4 | line4" in m.content
    assert "line1" not in m.content
    assert "super_secret" not in res.format_context_block()
    assert any(".env" in s for s in res.skipped)


@pytest.mark.asyncio
async def test_harness_injects_at_mentions_without_mutating_frozen_prefix(tmp_path: Path) -> None:
    (tmp_path / "helper.py").write_text("def double(n):\n    return n * 2\n", encoding="utf-8")

    seen_messages: list[list[dict[str, Any]]] = []

    class CaptureLLM:
        model = "capture-stub"

        async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta=None) -> LLMResponse:
            seen_messages.append(messages)
            return LLMResponse(content="Saw helper.py directly on step 1!", tool_calls=[], prompt_tokens=60, completion_tokens=15)

    store = SessionStore(tmp_path / "forge.db")
    session = store.create_session(workspace=str(tmp_path), provider="openai", model="capture-stub")
    harness = AgentHarness(
        llm=CaptureLLM(),  # type: ignore[arg-type]
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
    )
    events: list[AgentEvent] = []

    async def collect(ev: AgentEvent) -> None:
        events.append(ev)

    res = await harness.run(session_id=session["id"], user_input="Explain @helper.py", on_event=collect)
    assert res.status == "completed"
    # Verify frozen prefix (messages[0..1]) does NOT contain the per-turn mention block, while trailing context does!
    assert "[Referenced Workspace Files via @mention]" not in seen_messages[0][1]["content"]
    assert any("def double(n):" in m["content"] for m in seen_messages[0][2:])
    started = [e for e in events if e.type == EventType.RUN_STARTED][0]
    assert started.payload["referenced_files"][0]["path"] == "helper.py"


@pytest.mark.asyncio
async def test_glob_files_builtin_tool_and_readonly_hook(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "src" / "b.ts").write_text("export const y = 2;\n", encoding="utf-8")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "ignored.py").write_text("z = 3\n", encoding="utf-8")

    registry = build_default_registry()
    assert "glob_files" in registry.read_only_names()
    hook = SecurityPolicyHook(read_only_tools=registry.read_only_names(), plan_only=True)
    assert hook.evaluate("glob_files", {"pattern": "*.py"}).action == HookAction.ALLOW

    ctx = ToolContext(
        workspace_root=tmp_path,
        sandbox=LocalSandbox(tmp_path),
        session_id="s1",
        run_id="r1",
        step=1,
    )
    res = await registry.execute("glob_files", {"pattern": "*.py"}, ctx)
    assert not res.is_error
    assert "src/a.py" in res.output
    assert "ignored.py" not in res.output
    assert "b.ts" not in res.output


@pytest.mark.asyncio
async def test_api_session_rewind_with_checkpoint_rollback(tmp_path: Path) -> None:
    target = tmp_path / "calc.py"
    target.write_text("orig = 1\n", encoding="utf-8")

    cfg = Settings(forge_db_path=str(tmp_path / ".forge" / "test.db"), forge_llm_provider="openai")
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        sid = (await client.post("/api/sessions", json={"workspace": str(tmp_path), "provider": "openai"})).json()["session"]["id"]
        store = SessionStore(cfg.resolved_db_path())
        store.append_message(sid, role="user", content="turn 1")
        store.append_message(sid, role="assistant", content="reply 1")
        m3 = store.append_message(sid, role="user", content="turn 2")
        # Record a checkpoint created during turn 2 and mutate file on disk
        target.write_text("orig = 2\n", encoding="utf-8")
        from forge_agent.core.checkpoints import file_version
        store.record_file_checkpoint(
            session_id=sid,
            run_id="run_2",
            step=1,
            after_version=file_version(target.parent, target.name),
            tool_name="edit_file",
            rel_path="calc.py",
            existed=True,
            before_content="orig = 1\n",
            diff_text="-orig = 1\n+orig = 2\n",
        )
        store.append_message(sid, role="assistant", content="reply 2")

        # Rewind back to seq=2 (before turn 2) with rollback_files=True
        rw = await client.post(
            f"/api/sessions/{sid}/rewind",
            json={"up_to_seq": m3["seq"] - 1, "rollback_files": True},
        )
        assert rw.status_code == 200
        rw_data = rw.json()
        assert rw_data["deleted_messages"] == 2
        assert len(rw_data["rolled_back_files"]) == 1
        assert target.read_text(encoding="utf-8") == "orig = 1\n"

        detail = (await client.get(f"/api/sessions/{sid}")).json()
        assert len(detail["messages"]) == 2
        assert detail["messages"][-1]["content"] == "reply 1"


@pytest.mark.asyncio
async def test_api_skills_toggle_and_recommended_templates(tmp_path: Path) -> None:
    cfg = Settings(forge_db_path=str(tmp_path / ".forge" / "test.db"), forge_llm_provider="openai")
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r0 = (await client.get("/api/skills")).json()
        assert len(r0["skills"]) >= 3
        assert len(r0["recommended"]) >= 3
        first_name = r0["skills"][0]["name"]

        # Disable a skill via PATCH /api/skills/{name}/toggle
        t_off = await client.patch(f"/api/skills/{first_name}/toggle", json={"enabled": False})
        assert t_off.status_code == 200
        assert t_off.json()["enabled"] is False

        r1 = (await client.get("/api/skills")).json()
        target = [s for s in r1["skills"] if s["name"] == first_name][0]
        assert target["enabled"] is False

        # Re-enable it
        t_on = await client.patch(f"/api/skills/{first_name}/toggle", json={"enabled": True})
        assert t_on.status_code == 200
        assert t_on.json()["enabled"] is True


@pytest.mark.asyncio
async def test_local_sandbox_preserves_venv_bin_and_doctor_api(tmp_path: Path) -> None:
    import sys

    sb = LocalSandbox(tmp_path)
    # Must resolve `python -m pytest --version` using the active venv without dereferencing symlinks
    res = await sb.run_command("python -m pytest --version", timeout=15)
    assert res.exit_code == 0, f"stderr={res.stderr}"
    assert "pytest" in (res.stdout + res.stderr).lower()

    cfg = Settings(forge_db_path=str(tmp_path / ".forge" / "test.db"), forge_llm_provider="openai")
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        doc = (await client.get("/api/doctor", params={"workspace": str(tmp_path)})).json()
        assert doc["version"]
        assert doc["skills"]["total"] >= 3
        assert doc["post_hooks"]["builtin"] == 3
        assert str(sys.version_info.major) in doc["runtime"]


