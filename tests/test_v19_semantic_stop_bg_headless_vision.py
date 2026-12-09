"""Offline unit & E2E tests for ForgeAgent v0.19.0 (Scheme B — Long-Task Intelligence & Headless Automation):
- LLM-driven structured semantic compaction (`maybe_compact_async` + `/compact <focus>` + rule fallback)
- Deterministic `Stop` completion-gate hooks blocking premature completion until verification passes
- Background terminal process management (`run_bash(background=True)`, `process_output`, `process_kill`, cleanup)
- CLI headless `--headless --output-format json|stream-json --bare` & stdin pipe
- Multimodal image attachment Vision message formatting
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from forge_agent.api.server import create_app
from forge_agent.cli import app as cli_app
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalResult
from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import LLMClient, LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.core.post_hooks import PostHookStore, PostToolHookRunner
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.process_manager import get_process_manager
from forge_agent.tools.registry import ToolContext


class _CondenserLLM(LLMClient):
    model = "fake-condenser"

    def __init__(self, should_fail: bool = False) -> None:
        self.should_fail = should_fail
        self.seen_prompt = ""

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta=None,
    ) -> LLMResponse:
        self.seen_prompt = json.dumps(messages, ensure_ascii=False)
        if self.should_fail:
            raise RuntimeError("Upstream 503 during compaction")
        return LLMResponse(
            content="## Goal\nFix auth token expiry.\n## Verified Facts & Findings\nJWT skew was 5m.",
            tool_calls=[],
            prompt_tokens=80,
            completion_tokens=30,
        )


@pytest.mark.asyncio
async def test_llm_semantic_compaction_with_focus_and_fallback(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "compact.db")
    sess = store.create_session(title="Compact Test", workspace=str(tmp_path), model="mock-forge-v1")
    sid = sess["id"]
    for i in range(6):
        store.append_message(sid, "user" if i % 2 == 0 else "assistant", f"Turn {i}: investigating auth token.")

    cm = ContextManager(compact_threshold_tokens=5000)
    condenser = _CondenserLLM(should_fail=False)
    info = await cm.maybe_compact_async(
        store=store,
        session_id=sid,
        workspace_root=tmp_path,
        sandbox_mode="local",
        force=True,
        llm=condenser,
        focus="auth token expiry",
    )
    assert info is not None
    assert info["compaction_mode"] == "llm_semantic"
    assert info["focus"] == "auth token expiry"
    assert "auth token expiry" in condenser.seen_prompt

    # Add more turns and test graceful fallback when LLM raises
    for i in range(6, 12):
        store.append_message(sid, "user" if i % 2 == 0 else "assistant", f"Turn {i}: follow-up details.")
    info_fb = await cm.maybe_compact_async(
        store=store,
        session_id=sid,
        workspace_root=tmp_path,
        sandbox_mode="local",
        force=True,
        llm=_CondenserLLM(should_fail=True),
        focus="fallback check",
    )
    assert info_fb is not None
    assert info_fb["compaction_mode"] == "rule_fallback"

    # Verify REST API `/compact` accepts focus body
    cfg = Settings(forge_db_path=str(tmp_path / "compact.db"), forge_provider="mock")
    client = TestClient(create_app(cfg))
    for i in range(12, 18):
        store.append_message(sid, "user" if i % 2 == 0 else "assistant", f"Turn {i}: more turns.")
    resp = client.post(f"/api/sessions/{sid}/compact", json={"focus": "api focus", "use_llm": False})
    assert resp.status_code == 200
    assert resp.json()["compacted"] is True
    assert resp.json()["focus"] == "api focus"


class _PrematureStopLLM(LLMClient):
    """Tries to conclude prematurely before writing `verified.ok`, then self-heals after Stop gate blocks it."""

    model = "mock-stop-gate"

    def __init__(self) -> None:
        self.turn = 0

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        on_delta=None,
    ) -> LLMResponse:
        self.turn += 1
        if self.turn == 1:
            return LLMResponse(content="All done prematurely!", tool_calls=[], prompt_tokens=50, completion_tokens=10)
        if self.turn == 2:
            # Verify Stop Gate feedback was injected into conversation
            assert any("Stop Completion Gate Blocked" in str(m.get("content", "")) for m in messages)
            return LLMResponse(
                content="Fixing missing marker file.",
                tool_calls=[
                    ToolCall(id="tc_fix_stop", name="write_file", arguments={"path": "verified.ok", "content": "ok\n"})
                ],
                prompt_tokens=80,
                completion_tokens=20,
            )
        return LLMResponse(content="Verified and completed!", tool_calls=[], prompt_tokens=90, completion_tokens=15)


@pytest.mark.asyncio
async def test_stop_completion_gate_blocks_until_verified(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "stop.db")
    sess = store.create_session(title="Stop Gate Test", workspace=str(tmp_path), model="mock-stop-gate")
    sid = sess["id"]

    hook_store = PostHookStore(tmp_path / ".forge" / "hooks.json")
    py_exe = sys.executable.replace("\\", "/")
    hook_store.add_hook(
        name="Require verified.ok",
        command=f'"{py_exe}" -c "import pathlib, sys; sys.exit(0 if pathlib.Path(\'verified.ok\').exists() else 1)"',
        matcher="*",
        event="Stop",
    )

    events: list[AgentEvent] = []

    async def _collect(ev: AgentEvent) -> None:
        events.append(ev)

    async def _approve(_req: dict[str, Any]) -> ApprovalResult:
        return ApprovalResult(approved=True, comment="ok")

    harness = AgentHarness(
        llm=_PrematureStopLLM(),
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
        post_hooks=PostToolHookRunner(hook_store=hook_store),
        max_steps=6,
    )
    res = await harness.run(session_id=sid, user_input="Complete the task", on_event=_collect, inline_approval_resolver=_approve)
    assert res.status == "completed"
    assert res.steps == 3
    assert "Verified and completed" in res.final_answer
    assert (tmp_path / "verified.ok").exists()

    stop_events = [e for e in events if e.type == EventType.POST_HOOK_RESULT and e.payload.get("hook_event") == "Stop"]
    assert len(stop_events) == 2
    assert stop_events[0].payload["all_passed"] is False
    assert stop_events[1].payload["all_passed"] is True


@pytest.mark.asyncio
async def test_background_process_tools_and_cleanup(tmp_path: Path) -> None:
    reg = build_default_registry()
    sandbox = LocalSandbox(tmp_path)
    ctx = ToolContext(workspace_root=tmp_path, sandbox=sandbox, session_id="s_bg", run_id="run_bg_1")

    py_exe = sys.executable.replace("\\", "/")
    cmd = f'"{py_exe}" -c "import time; print(\'BG_SERVER_READY\', flush=True); time.sleep(30)"'
    start_res = await reg.execute("run_bash", {"command": cmd, "background": True}, ctx)
    assert not start_res.is_error
    proc_id = start_res.metadata["process_id"]
    assert proc_id.startswith("bg_")

    import asyncio as _aio
    out_res = await reg.execute("process_output", {"process_id": proc_id, "tail_lines": 20}, ctx)
    for _ in range(30):
        if "BG_SERVER_READY" in out_res.output:
            break
        await _aio.sleep(0.1)
        out_res = await reg.execute("process_output", {"process_id": proc_id, "tail_lines": 20}, ctx)
    assert not out_res.is_error
    assert "BG_SERVER_READY" in out_res.output
    assert out_res.metadata["running"] is True

    kill_res = await reg.execute("process_kill", {"process_id": proc_id}, ctx)
    assert not kill_res.is_error

    cleaned = await get_process_manager().cleanup_run("run_bg_1")
    assert cleaned >= 1
    assert get_process_manager().get(proc_id) is None


def test_cli_headless_json_stream_json_and_stdin_pipe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Copy minimal workspace so we don't mutate repo examples
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "calculator.py").write_text(
        "def safe_divide(a, b):\n    return a / b\n\n"
        "def apply_discount(price, discount_rate):\n    return price * discount_rate\n",
        encoding="utf-8",
    )
    (ws / "test_calc.py").write_text(
        "import pytest\nfrom calculator import safe_divide, apply_discount\n"
        "def test_ok():\n    assert safe_divide(4, 2) == 2\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "cli_headless.db"))

    runner = CliRunner()
    # 1. Headless JSON mode with piped stdin
    res_json = runner.invoke(
        cli_app,
        [
            "run",
            "--workspace", str(ws),
            "--provider", "mock",
            "--headless",
            "--output-format", "json",
            "--auto-approve",
            "--bare",
        ],
        input="检查并说明计算器问题",
    )
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output.strip())
    assert data["status"] == "completed"
    assert data["session_id"]
    assert data["total_tokens"] > 0

    # 2. Stream-JSON NDJSON mode
    res_ndjson = runner.invoke(
        cli_app,
        [
            "run",
            "快速检查工作区",
            "--workspace", str(ws),
            "--provider", "mock",
            "--output-format", "stream-json",
            "--auto-approve",
            "--bare",
        ],
    )
    assert res_ndjson.exit_code == 0, res_ndjson.output
    lines = [json.loads(ln) for ln in res_ndjson.output.strip().splitlines() if ln.strip()]
    ev_types = [ln["type"] for ln in lines]
    assert "run_started" in ev_types
    assert "run_completed" in ev_types


def test_multimodal_image_attachment_vision_blocks(tmp_path: Path) -> None:
    cm = ContextManager()
    stored = [
        {"role": "user", "content": "What is wrong with this UI screenshot?", "is_compacted": False},
    ]
    sample_img = [{"name": "bug.png", "data_url": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"}]

    msgs_with_img = cm.to_openai_messages(stored, tmp_path, "local", attached_images=sample_img)
    user_msg = next(m for m in reversed(msgs_with_img) if m["role"] == "user")
    assert isinstance(user_msg["content"], list)
    assert user_msg["content"][0] == {"type": "text", "text": "What is wrong with this UI screenshot?"}
    assert user_msg["content"][1]["type"] == "image_url"
    assert user_msg["content"][1]["image_url"]["url"].startswith("data:image/png;base64,")

    # Text-only messages remain plain strings for maximum compatibility
    msgs_text_only = cm.to_openai_messages(stored, tmp_path, "local")
    user_text_msg = next(m for m in reversed(msgs_text_only) if m["role"] == "user")
    assert isinstance(user_text_msg["content"], str)
