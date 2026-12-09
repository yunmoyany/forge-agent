"""Offline verification tests for v0.10.0 GitHub-inspired Harness upgrades:
1. Aider-style AST Repo Map (Python AST + JS/TS + dependency ranking + KV-cache freeze + API)
2. OpenHands-style Multi-Pattern Stuck Detector (repeat_action, ping_pong, repeat_error, 2-stage halt)
3. Claude Code / Cline-style Granular Permission Rules (allow/deny wildcards + Always Allow approval)
4. Claude Code / Goose-style Persistent Task Checklist (todo_write + compaction survival + context gauge)
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import pytest

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, SecurityPolicyHook
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.permissions import PermissionRuleStore, derive_permission_rule
from forge_agent.core.repomap import build_repo_map
from forge_agent.core.stuck import StuckDetector
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry, build_todo_write_tool


def test_aider_ast_repo_map_and_kv_cache_freeze(tmp_path: Path) -> None:
    (tmp_path / "core.py").write_text(
        "class Engine:\n    def execute(self, cmd: str) -> int:\n        return 0\n\ndef helper(x):\n    return x + 1\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from core import Engine, helper\n\ndef main():\n    return Engine().execute('ok')\n",
        encoding="utf-8",
    )
    (tmp_path / "web.ts").write_text(
        "export interface Config { port: number }\nexport function startServer(cfg: Config) {}\n",
        encoding="utf-8",
    )

    res = build_repo_map(tmp_path)
    assert res.files_indexed == 3
    assert res.symbols_count >= 5
    # `core.py` is imported by `app.py` so dependency ranking puts it ahead of `app.py`
    assert res.entries[0]["path"] == "core.py"
    assert "class Engine" in res.text
    assert "def execute(self, cmd)" in res.text
    assert "function startServer" in res.text

    # Query zoom-in focuses on TypeScript server symbol
    q_res = build_repo_map(tmp_path, query="startServer")
    assert q_res.entries[0]["path"] == "web.ts"

    # ContextManager freezes Repo Map per workspace so mid-run file writes don't bust KV Cache
    ctx = ContextManager()
    msgs_1 = ctx.to_openai_messages([], workspace_root=tmp_path, sandbox_mode="local")
    assert "[Repository Map (AST Skeleton)]" in msgs_1[1]["content"]
    (tmp_path / "brand_new.py").write_text("def extra_fn():\n    pass\n", encoding="utf-8")
    msgs_2 = ctx.to_openai_messages([], workspace_root=tmp_path, sandbox_mode="local")
    assert msgs_1[1]["content"] == msgs_2[1]["content"]


def test_openhands_stuck_detector_patterns() -> None:
    # 1. Alternating ping-pong (A -> B -> A -> B)
    sd = StuckDetector(threshold=3, max_nudges=2)
    assert sd.check_pre_call("read_file", {"path": "a.py"}) is None
    assert sd.check_pre_call("read_file", {"path": "b.py"}) is None
    assert sd.check_pre_call("read_file", {"path": "a.py"}) is None
    sig = sd.check_pre_call("read_file", {"path": "b.py"})
    assert sig is not None
    assert sig.pattern == "ping_pong"
    assert sig.recovery_stage == "nudge"

    # 2. Consecutive error spiral with varying arguments
    sd2 = StuckDetector(threshold=3, max_nudges=1)
    assert sd2.record_observation("edit_file", {"path": "a.py", "old_text": "1"}, is_error=True, output="err1") is None
    assert sd2.record_observation("edit_file", {"path": "a.py", "old_text": "2"}, is_error=True, output="err2") is None
    err_sig = sd2.record_observation("edit_file", {"path": "a.py", "old_text": "3"}, is_error=True, output="err3")
    assert err_sig is not None
    assert err_sig.pattern == "repeat_error"
    assert err_sig.recovery_stage == "nudge"

    # Next error spiral breaches max_nudges -> controlled halt!
    assert sd2.record_observation("edit_file", {"path": "a.py", "old_text": "4"}, is_error=True, output="err4") is None
    assert sd2.record_observation("edit_file", {"path": "a.py", "old_text": "5"}, is_error=True, output="err5") is None
    halt_sig = sd2.record_observation("edit_file", {"path": "a.py", "old_text": "6"}, is_error=True, output="err6")
    assert halt_sig is not None
    assert halt_sig.recovery_stage == "halt"


@pytest.mark.asyncio
async def test_harness_two_stage_stuck_halt(tmp_path: Path) -> None:
    """Verify AgentHarness nudges first and cleanly halts with status='stuck' if model ignores nudges."""

    class LoopingLLM:
        model = "loop-stub"

        async def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], on_delta=None) -> LLMResponse:
            return LLMResponse(
                content="Trying again",
                tool_calls=[ToolCall(id="tc_1", name="read_file", arguments={"path": "missing.py"})],
                prompt_tokens=100,
                completion_tokens=20,
            )

    store = SessionStore(tmp_path / "forge.db")
    session = store.create_session(workspace=str(tmp_path), provider="openai", model="loop-stub")
    harness = AgentHarness(
        llm=LoopingLLM(),  # type: ignore[arg-type]
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        max_steps=12,
        doom_loop_threshold=2,
    )
    events: list[AgentEvent] = []

    async def collect(ev: AgentEvent) -> None:
        events.append(ev)

    res = await harness.run(session_id=session["id"], user_input="fix bug", on_event=collect)
    assert res.status == "stuck"
    assert res.steps < 12
    warnings = [e for e in events if e.type == EventType.DOOM_LOOP_WARNING]
    assert len(warnings) >= 2
    assert warnings[-1].payload.get("recovery_stage") == "halt"


def test_granular_permission_rules_and_invariants(tmp_path: Path) -> None:
    perm_store = PermissionRuleStore(tmp_path / "permissions.json")
    assert derive_permission_rule("run_bash", {"command": "npm run test --watch"}) == "run_bash:npm run test*"
    assert derive_permission_rule("edit_file", {"path": "src/calc.py"}) == "edit_file:src/*"

    perm_store.add_rule("allow", "run_bash:npm test*")
    perm_store.add_rule("allow", "edit_file:src/*")
    perm_store.add_rule("deny", "run_bash:git push*")

    hook = SecurityPolicyHook(require_approval_for_edits=True, permission_store=perm_store)

    # Matching user ALLOW rule bypasses HITL approval
    d_allow = hook.evaluate("run_bash", {"command": "npm test --silent"})
    assert d_allow.action == HookAction.ALLOW

    d_edit = hook.evaluate("edit_file", {"path": "src/utils.py"})
    assert d_edit.action == HookAction.ALLOW

    # Non-matching path still requires approval
    d_other = hook.evaluate("edit_file", {"path": "config/prod.py"})
    assert d_other.action == HookAction.REQUIRE_APPROVAL

    # User DENY rule blocks outright
    d_deny = hook.evaluate("run_bash", {"command": "git push origin main"})
    assert d_deny.action == HookAction.DENY

    # Safety invariant: shell chaining NEVER auto-allowed by wildcard rule
    d_chain = hook.evaluate("run_bash", {"command": "npm test && rm -rf build"})
    assert d_chain.action == HookAction.REQUIRE_APPROVAL

    # Safety invariant: catastrophic DENY & secret files ALWAYS beat user ALLOW even if wildcarded
    perm_store.add_rule("allow", "edit_file:*")
    perm_store.add_rule("allow", "run_bash:*")
    assert hook.evaluate("edit_file", {"path": ".env"}).action == HookAction.DENY
    assert hook.evaluate("run_bash", {"command": "rm -rf /"}).action == HookAction.DENY

    # Safety invariant: Plan-Only Mode ALWAYS overrides user ALLOW for edits
    plan_hook = SecurityPolicyHook(require_approval_for_edits=False, plan_only=True, permission_store=perm_store)
    assert plan_hook.evaluate("edit_file", {"path": "src/utils.py"}).action == HookAction.DENY


@pytest.mark.asyncio
async def test_todo_write_persistence_and_v10_apis(tmp_path: Path) -> None:
    (tmp_path / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    cfg = Settings(
        forge_db_path=str(tmp_path / ".forge" / "test.db"),
        forge_llm_provider="openai",
    )
    app = create_app(cfg)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Repo Map REST endpoint
        rm = await client.get("/api/workspace/repomap", params={"workspace": str(tmp_path)})
        assert rm.status_code == 200
        rm_data = rm.json()
        assert rm_data["symbols_count"] >= 1
        assert "def add(a, b)" in rm_data["text"]

        # 2. Permissions REST CRUD
        p_add = await client.post("/api/permissions", json={"kind": "allow", "rule": "run_bash:pytest*"})
        assert p_add.status_code == 200
        assert "run_bash:pytest*" in p_add.json()["allow"]
        p_del = await client.delete("/api/permissions", params={"kind": "allow", "rule": "run_bash:pytest*"})
        assert p_del.status_code == 200
        assert "run_bash:pytest*" not in p_del.json()["allow"]

        # 3. Session todos & Context Pressure Gauge fields
        sess_r = await client.post("/api/sessions", json={"workspace": str(tmp_path), "provider": "openai"})
        sid = sess_r.json()["session"]["id"]

        # Invoke todo_write tool directly against the same SQLite store
        store = SessionStore(cfg.resolved_db_path())
        todo_tool = build_todo_write_tool(store)
        emitted: list[AgentEvent] = []

        async def on_ev(ev: AgentEvent) -> None:
            emitted.append(ev)

        from forge_agent.tools.registry import ToolContext

        t_res = await todo_tool.handler(
            {
                "todos": [
                    {"id": "1", "content": "Inspect calculator", "status": "completed"},
                    {"id": "2", "content": "Fix division edge case", "status": "in_progress"},
                ]
            },
            ToolContext(
                workspace_root=tmp_path,
                sandbox=LocalSandbox(tmp_path),
                session_id=sid,
                run_id="run_test",
                step=1,
                emit_event=on_ev,
            ),
        )
        assert not t_res.is_error
        assert any(e.type == EventType.TODO_UPDATED for e in emitted)

        # Verify ContextManager preserves todos in prompt
        ctx = ContextManager()
        msgs = ctx.to_openai_messages([], workspace_root=tmp_path, sandbox_mode="local", active_todos=store.get_todos(sid))
        assert any("[Active Task Checklist]" in m["content"] and "Fix division edge case" in m["content"] for m in msgs)

        # Verify GET /api/sessions/{id} returns todos + context pressure fields
        detail = (await client.get(f"/api/sessions/{sid}")).json()
        assert len(detail["todos"]) == 2
        assert detail["todos"][0]["status"] == "completed"
        assert "context_tokens_est" in detail["stats"]
        assert "context_pressure_pct" in detail["stats"]
