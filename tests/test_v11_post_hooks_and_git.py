"""Offline verification tests for v0.11.0:
1. Built-in PostToolUse instant syntax validators (Python AST, JSON, TOML).
2. Custom persisted PostToolUse shell hooks (.forge/hooks.json) wired into AgentHarness + OTel spans.
3. REST APIs for PostToolUse hooks CRUD and Git diff stats (+N/-M), discard, and commit hygiene.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner, validate_file_syntax
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry


def test_builtin_post_tool_syntax_validators(tmp_path: Path) -> None:
    (tmp_path / "good.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    (tmp_path / "bad.json").write_text('{"a": 1,}', encoding="utf-8")
    (tmp_path / "bad.toml").write_text("title = [unclosed\n", encoding="utf-8")
    (tmp_path / "good.toml").write_text('name = "forge"\n', encoding="utf-8")

    r_py_ok = validate_file_syntax(tmp_path, "good.py")
    assert r_py_ok is not None and r_py_ok.passed

    r_py_bad = validate_file_syntax(tmp_path, "bad.py")
    assert r_py_bad is not None and not r_py_bad.passed
    assert "SyntaxError" in r_py_bad.message

    r_json_bad = validate_file_syntax(tmp_path, "bad.json")
    assert r_json_bad is not None and not r_json_bad.passed
    assert "JSONDecodeError" in r_json_bad.message

    r_toml_bad = validate_file_syntax(tmp_path, "bad.toml")
    assert r_toml_bad is not None and not r_toml_bad.passed
    assert "TOMLDecodeError" in r_toml_bad.message

    r_toml_ok = validate_file_syntax(tmp_path, "good.toml")
    assert r_toml_ok is not None and r_toml_ok.passed


@pytest.mark.asyncio
async def test_custom_post_tool_hook_runs_in_harness_and_emits_event(tmp_path: Path) -> None:
    (tmp_path / "config.json").write_text('{"ok": true}', encoding="utf-8")

    hook_store = PostHookStore(tmp_path / ".forge" / "hooks.json")
    hook_store.add_hook(
        name="echo-check",
        matcher="write_file|edit_file",
        command=f'"{sys.executable}" -c "import sys; print(\'HOOK_VERIFIED:\' + sys.argv[1])" {{path}}',
    )

    class TwoStepLLM:
        model = "post-hook-stub"

        def __init__(self) -> None:
            self.calls = 0

        async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta=None) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(
                    content="Writing invalid JSON to test post-edit verification",
                    tool_calls=[
                        ToolCall(
                            id="tc_1",
                            name="write_file",
                            arguments={"path": "config.json", "content": '{"ok": true,}'},
                        )
                    ],
                    prompt_tokens=80,
                    completion_tokens=20,
                )
            # Second step sees the PostToolUse verify warning in the tool output!
            last_tool_msg = [m for m in messages if m.get("role") == "tool"][-1]["content"]
            assert "PostToolUse Verify: WARNING / FAILED" in last_tool_msg
            assert "JSONDecodeError" in last_tool_msg
            return LLMResponse(content="Detected JSON error from PostToolUse hook.", tool_calls=[], prompt_tokens=90, completion_tokens=15)

    store = SessionStore(tmp_path / "forge.db")
    session = store.create_session(workspace=str(tmp_path), provider="openai", model="post-hook-stub")
    harness = AgentHarness(
        llm=TwoStepLLM(),  # type: ignore[arg-type]
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
        post_hooks=PostToolHookRunner(hook_store=hook_store),
    )

    events: list[AgentEvent] = []

    async def collect(ev: AgentEvent) -> None:
        events.append(ev)

    res = await harness.run(session_id=session["id"], user_input="update config", on_event=collect)
    assert res.status == "completed"
    hook_events = [e for e in events if e.type == EventType.POST_HOOK_RESULT]
    assert len(hook_events) == 1
    assert hook_events[0].payload["passed"] is False
    names = [r["name"] for r in hook_events[0].payload["results"]]
    assert "syntax:json" in names
    assert "hook:echo-check" in names

    traces = store.get_traces(session["id"])
    assert any(t["kind"] == "hook" and t["name"] == "syntax:json" and t["status"] == "error" for t in traces)
    assert any(t["kind"] == "hook" and t["name"] == "hook:echo-check" and t["status"] == "ok" for t in traces)


@pytest.mark.asyncio
async def test_api_post_hooks_crud(tmp_path: Path) -> None:
    cfg = Settings(forge_db_path=str(tmp_path / ".forge" / "test.db"), forge_llm_provider="openai")
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r0 = await client.get("/api/hooks")
        assert r0.status_code == 200
        assert r0.json()["hooks"] == []

        r_add = await client.post(
            "/api/hooks",
            json={"name": "Pytest", "matcher": "edit_file", "command": "python -m pytest -q"},
        )
        assert r_add.status_code == 200
        hid = r_add.json()["hooks"][0]["id"]

        r_tog = await client.patch(f"/api/hooks/{hid}", json={"enabled": False})
        assert r_tog.status_code == 200
        assert r_tog.json()["hooks"][0]["enabled"] is False

        r_del = await client.delete(f"/api/hooks/{hid}")
        assert r_del.status_code == 200
        assert r_del.json()["hooks"] == []


@pytest.mark.asyncio
async def test_api_git_diff_stats_discard_and_commit(tmp_path: Path) -> None:
    # Initialize an isolated temp git repository
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "forge@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "ForgeAgent"], cwd=repo, check=True, capture_output=True)
    (repo / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo, check=True, capture_output=True)

    # Mutate tracked file
    (repo / "app.py").write_text("x = 10\ny = 2\nz = 3\n", encoding="utf-8")

    cfg = Settings(forge_db_path=str(tmp_path / ".forge" / "test.db"), forge_llm_provider="openai")
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        d1 = (await client.get("/api/workspace/diff", params={"workspace": str(repo)})).json()
        assert d1["is_git_repo"] is True
        assert len(d1["files"]) == 1
        assert d1["files"][0]["added"] == 2
        assert d1["files"][0]["removed"] == 1

        # Discard file changes via API
        disc = await client.post("/api/workspace/git/discard", json={"workspace": str(repo), "path": "app.py"})
        assert disc.status_code == 200
        assert (repo / "app.py").read_text(encoding="utf-8") == "x = 1\ny = 2\n"

        # Mutate again and commit via API
        (repo / "app.py").write_text("x = 99\ny = 2\n", encoding="utf-8")
        preview = (await client.get("/api/workspace/diff", params={"workspace": str(repo)})).json()
        cm = await client.post(
            "/api/workspace/git/commit",
            json={"workspace": str(repo), "message": "fix: update x to 99",
                  "paths": ["app.py"], "preview_id": preview["preview_id"]},
        )
        assert cm.status_code == 200
        d2 = (await client.get("/api/workspace/diff", params={"workspace": str(repo)})).json()
        assert d2["files"] == []
