"""Unit and end-to-end tests for ForgeAgent core harness, hooks, context, and storage."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from forge_agent.core.approval import ApprovalManager, ApprovalResult
from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookAction, HookEngine, SecurityPolicyHook
from forge_agent.core.llm import MockLLMClient
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.base import resolve_safe_path
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry

EXAMPLE_WORKSPACE = Path(__file__).resolve().parent.parent / "examples" / "buggy_calculator"


def test_resolve_safe_path_blocks_traversal(tmp_path: Path) -> None:
    inside = resolve_safe_path(tmp_path, "sub/file.py")
    assert inside.parent == (tmp_path / "sub").resolve()

    with pytest.raises(PermissionError):
        resolve_safe_path(tmp_path, "../outside.txt")


def test_security_policy_hook_classifications() -> None:
    engine = HookEngine([SecurityPolicyHook(require_approval_for_edits=True)])

    assert engine.evaluate_pre_tool("read_file", {"path": "calculator.py"}).action == HookAction.ALLOW
    assert engine.evaluate_pre_tool("read_file", {"path": ".env"}).action == HookAction.DENY
    assert engine.evaluate_pre_tool("edit_file", {"path": "calculator.py"}).action == HookAction.REQUIRE_APPROVAL
    assert engine.evaluate_pre_tool("run_bash", {"command": "python -m pytest -q"}).action == HookAction.ALLOW
    assert engine.evaluate_pre_tool("run_bash", {"command": "rm -rf /"}).action == HookAction.DENY
    assert engine.evaluate_pre_tool("run_bash", {"command": "pip install requests"}).action == HookAction.REQUIRE_APPROVAL
    assert engine.evaluate_pre_tool("run_bash", {"command": "pytest && echo hi"}).action == HookAction.REQUIRE_APPROVAL


def test_context_spill_to_disk_and_compaction(tmp_path: Path) -> None:
    ctx = ContextManager(
        tool_output_max_chars=500,
        compact_threshold_tokens=200,
        keep_recent_messages=2,
    )
    big_text = "\n".join(f"line {i}: " + ("x" * 40) for i in range(50))
    clipped, meta = ctx.truncate_or_spill(big_text, tmp_path, "call_big_1")

    assert meta["truncated"] is True
    assert "spilled_path" in meta
    assert (tmp_path / meta["spilled_path"]).exists()
    assert "OUTPUT TRUNCATED" in clipped

    store = SessionStore(tmp_path / "test.db")
    sess = store.create_session(workspace=str(tmp_path), provider="mock", model="mock-v1")
    for i in range(6):
        store.append_message(sess["id"], "user", f"Turn {i}: " + ("detail " * 30))
        store.append_message(sess["id"], "assistant", f"Answer {i}: " + ("response " * 30))

    compacted = ctx.maybe_compact(store, sess["id"], tmp_path, "local")
    assert compacted is not None
    assert compacted["compacted_messages"] > 0
    assert compacted["after_tokens"] < compacted["before_tokens"]

    openai_msgs = ctx.to_openai_messages(
        store.get_messages(sess["id"], include_compacted=False), tmp_path, "local"
    )
    # Compaction summary must precede recent turns
    summary_indices = [
        idx for idx, m in enumerate(openai_msgs) if "Context Compaction Summary" in m.get("content", "")
    ]
    assert summary_indices == [2]


def test_session_store_fork_branching(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "fork.db")
    s1 = store.create_session(workspace=str(tmp_path), title="Main", provider="mock")
    store.append_message(s1["id"], "user", "msg 1")
    store.append_message(s1["id"], "assistant", "msg 2")
    store.append_message(s1["id"], "user", "msg 3")

    s2 = store.fork_session(s1["id"], up_to_seq=2)
    assert s2["parent_session_id"] == s1["id"]
    assert s2["forked_from_seq"] == 2
    s2_msgs = store.get_messages(s2["id"])
    assert len(s2_msgs) == 2
    assert [m["content"] for m in s2_msgs] == ["msg 1", "msg 2"]


@pytest.mark.asyncio
async def test_end_to_end_mock_agent_fixes_bug_with_hitl_approval(tmp_path: Path) -> None:
    ws = tmp_path / "calc"
    shutil.copytree(EXAMPLE_WORKSPACE, ws)

    store = SessionStore(tmp_path / "e2e.db")
    session = store.create_session(workspace=str(ws), provider="mock", model="mock-forge-v1")

    events: list[AgentEvent] = []

    async def on_event(ev: AgentEvent) -> None:
        events.append(ev)

    approval_requests: list[dict[str, Any]] = []

    async def approve_all(req: dict[str, Any]) -> ApprovalResult:
        approval_requests.append(req)
        return ApprovalResult(approved=True, comment="LGTM")

    harness = AgentHarness(
        llm=MockLLMClient(),
        tools=build_default_registry(),
        sandbox=LocalSandbox(ws),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=True)]),
        approval_manager=ApprovalManager(),
    )

    result = await harness.run(
        session_id=session["id"],
        user_input="修复计算器里的 bug 并跑通测试",
        on_event=on_event,
        inline_approval_resolver=approve_all,
    )

    assert result.status == "completed"
    assert len(approval_requests) == 1
    assert approval_requests[0]["tool_name"] == "edit_file"

    # Verify the bug is genuinely fixed on disk
    patched_code = (ws / "calculator.py").read_text(encoding="utf-8")
    assert "price * (1 - discount_rate)" in patched_code
    assert "Cannot divide by zero" in patched_code

    # Verify observability traces and event stream
    event_types = [e.type for e in events]
    assert EventType.APPROVAL_REQUIRED in event_types
    assert EventType.APPROVAL_RESOLVED in event_types
    assert EventType.RUN_COMPLETED in event_types

    stats = store.get_session_stats(session["id"])
    assert stats["llm_calls"] == 5
    assert stats["tool_calls"] == 4
    assert stats["total_tokens"] > 0


@pytest.mark.asyncio
async def test_hitl_rejection_preserves_workspace_file(tmp_path: Path) -> None:
    ws = tmp_path / "calc_reject"
    shutil.copytree(EXAMPLE_WORKSPACE, ws)
    original_code = (ws / "calculator.py").read_text(encoding="utf-8")

    store = SessionStore(tmp_path / "reject.db")
    session = store.create_session(workspace=str(ws), provider="mock", model="mock-forge-v1")

    async def reject_all(_: dict[str, Any]) -> ApprovalResult:
        return ApprovalResult(approved=False, comment="Do not touch production file")

    harness = AgentHarness(
        llm=MockLLMClient(),
        tools=build_default_registry(),
        sandbox=LocalSandbox(ws),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=True)]),
        approval_manager=ApprovalManager(),
    )

    result = await harness.run(
        session_id=session["id"],
        user_input="修复计算器里的 bug",
        inline_approval_resolver=reject_all,
    )

    assert result.status == "completed"
    assert (ws / "calculator.py").read_text(encoding="utf-8") == original_code
    assert "拒绝" in result.final_answer or "拦截" in result.final_answer
