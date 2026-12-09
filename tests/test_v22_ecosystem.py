"""ForgeAgent v0.22.0 tests: two-level global+project memory & memory_write tool,
extended @git/@diff/@problems/@map context providers, single-file HTML trajectory replay export,
and interactive terminal REPL (`forge chat` / `handle_repl_command`).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.cli import _ReplState, handle_repl_command
from forge_agent.config import Settings
from forge_agent.core.context import ContextManager
from forge_agent.core.memory import append_memory_entry, load_layered_memory
from forge_agent.core.mentions import resolve_at_mentions
from forge_agent.core.replay_html import render_session_replay_html
from forge_agent.sandbox import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


# ---------------------------------------------------------------------------
# 1. Two-Level Memory (`~/.forge/FORGE.md` + Project `FORGE.md`) + `memory_write`
# ---------------------------------------------------------------------------


async def test_two_level_memory_and_memory_write_tool(tmp_path: Path, monkeypatch) -> None:
    global_mem = tmp_path / "global_forge" / "FORGE.md"
    monkeypatch.setenv("FORGE_GLOBAL_MEMORY_PATH", str(global_mem))

    ws = tmp_path / "project"
    ws.mkdir()

    reg = build_default_registry()
    ctx = ToolContext(workspace_root=ws, sandbox=LocalSandbox(ws), session_id="s1", run_id="r1")

    # Write global preference & project convention via `memory_write`
    r_glob = await reg.execute(
        "memory_write",
        {"scope": "global", "section": "Preferences", "content": "Always run pytest with -q flag."},
        ctx,
    )
    assert not r_glob.is_error
    r_proj = await reg.execute(
        "memory_write",
        {"scope": "project", "section": "Conventions", "content": "Use Decimal for currency math."},
        ctx,
    )
    assert not r_proj.is_error

    # Duplicate write is deduplicated cleanly
    r_dup = await reg.execute(
        "memory_write",
        {"scope": "project", "section": "Conventions", "content": "Use Decimal for currency math."},
        ctx,
    )
    assert not r_dup.is_error
    assert "Already recorded" in r_dup.output

    # Secret-like material is blocked outright
    r_sec = await reg.execute(
        "memory_write",
        {"scope": "project", "content": "My key is sk-1234567890abcdefghijklmnop"},
        ctx,
    )
    assert r_sec.is_error
    assert "Blocked" in r_sec.output

    # Layered memory loads BOTH global and project levels into ContextManager frozen prefix
    layered = load_layered_memory(ws)
    assert "Global User Memory" in layered
    assert "Always run pytest with -q flag." in layered
    assert "Project Instructions (FORGE.md)" in layered
    assert "Use Decimal for currency math." in layered

    cm = ContextManager()
    msgs = cm.to_openai_messages([{"role": "user", "content": "hi"}], ws, "local")
    assert "Always run pytest with -q flag." in msgs[1]["content"]
    assert "Use Decimal for currency math." in msgs[1]["content"]


# ---------------------------------------------------------------------------
# 2. Extended `@git`, `@diff`, `@problems`, `@map` Context Providers
# ---------------------------------------------------------------------------


def test_extended_at_context_providers(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def calc(x):\n    return x + 1\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Forge"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial commit"], cwd=repo, check=True, capture_output=True)

    # Introduce an uncommitted edit with an undefined symbol so @diff and @problems both trigger
    (repo / "app.py").write_text("def calc(x):\n    return x + broken_symbol\n", encoding="utf-8")

    res = resolve_at_mentions("Check @git and @diff and @problems and @map please", repo)
    pnames = [name for name, _ in res.providers]
    assert pnames == ["git", "diff", "problems", "map"]
    block = res.format_context_block()
    assert "initial commit" in block
    assert "broken_symbol" in block
    assert "F821" in block
    assert "calc" in block


# ---------------------------------------------------------------------------
# 3. Single-File Interactive HTML Trajectory Replay Export (Unit + API)
# ---------------------------------------------------------------------------


async def test_html_trajectory_replay_export_api(tmp_path: Path) -> None:
    app = create_app(Settings(forge_provider="openai", forge_db_path=str(tmp_path / "replay.db")))
    store = app.state.store
    sess = store.create_session(workspace=str(tmp_path), title="Replay Demo", provider="openai", model="deepseek-chat")
    store.append_message(sess["id"], "user", "Fix bug in app.py")
    store.append_message(
        sess["id"],
        "assistant",
        "Applying patch.",
        tool_calls=[{"id": "tc1", "type": "function", "function": {"name": "edit_file", "arguments": '{"path":"app.py"}'}}],
    )
    store.append_message(sess["id"], "tool", "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-old\n+new\n", tool_call_id="tc1", name="edit_file")
    store.add_trace(
        session_id=sess["id"],
        run_id="r1",
        step=1,
        kind="llm",
        name="deepseek-chat",
        status="ok",
        latency_ms=42,
        prompt_tokens=100,
        completion_tokens=20,
    )

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Backward-compatible markdown export
        md_resp = await client.get(f"/api/sessions/{sess['id']}/export")
        assert md_resp.status_code == 200
        assert "Replay Demo" in md_resp.json()["markdown"]

        # New standalone HTML trajectory replay export
        html_resp = await client.get(f"/api/sessions/{sess['id']}/export", params={"format": "html"})
        assert html_resp.status_code == 200
        assert "text/html" in html_resp.headers["content-type"]
        body = html_resp.text
        assert "<!DOCTYPE html>" in body
        assert "Replay Demo" in body
        assert "d-add" in body
        assert "Trace 耗时瀑布图" in body


# ---------------------------------------------------------------------------
# 4. Interactive Multi-Turn Terminal REPL (`forge chat` slash commands)
# ---------------------------------------------------------------------------


async def test_cli_repl_commands(tmp_path: Path) -> None:
    (tmp_path / "demo.py").write_text("def alpha():\n    return 1\n", encoding="utf-8")
    store = SessionStore(tmp_path / "repl.db")
    sess = store.create_session(workspace=str(tmp_path), title="REPL", provider="openai", model="deepseek-chat")
    store.append_message(sess["id"], "user", "hello")
    state = _ReplState(session_id=sess["id"], mode="code", workspace=tmp_path)

    should_exit, help_out = await handle_repl_command(
        "/help", state=state, store=store, provider="openai", model="deepseek-chat", sandbox_mode="local"
    )
    assert not should_exit and "/export" in help_out

    _, mode_out = await handle_repl_command(
        "/mode debug", state=state, store=store, provider="openai", model="deepseek-chat", sandbox_mode="local"
    )
    assert state.mode == "debug" and "debug" in mode_out

    _, ctx_out = await handle_repl_command(
        "/context", state=state, store=store, provider="openai", model="deepseek-chat", sandbox_mode="local"
    )
    assert "Context Breakdown" in ctx_out

    _, map_out = await handle_repl_command(
        "/map", state=state, store=store, provider="openai", model="deepseek-chat", sandbox_mode="local"
    )
    assert "alpha" in map_out

    export_target = tmp_path / "out_replay.html"
    _, exp_out = await handle_repl_command(
        f"/export {export_target}", state=state, store=store, provider="openai", model="deepseek-chat", sandbox_mode="local"
    )
    assert export_target.is_file()
    assert "<!DOCTYPE html>" in export_target.read_text(encoding="utf-8")
    assert "Exported interactive HTML replay" in exp_out

    old_sid = state.session_id
    _, clr_out = await handle_repl_command(
        "/clear", state=state, store=store, provider="openai", model="deepseek-chat", sandbox_mode="local"
    )
    assert state.session_id != old_sid and "Started fresh session" in clr_out

    should_exit, bye_out = await handle_repl_command(
        "/exit", state=state, store=store, provider="openai", model="deepseek-chat", sandbox_mode="local"
    )
    assert should_exit is True and "Bye" in bye_out
