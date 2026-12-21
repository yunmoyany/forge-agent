"""The registry validates direct calls and the main loop validates before approval."""

from unittest.mock import AsyncMock

import pytest

from forge_agent.core.events import EventType
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


@pytest.mark.parametrize(("name", "args", "field"), [
    ("write_file", {"path": "missing.txt"}, "$.content"),
    ("read_file", {"path": "x", "start_line": True}, "$.start_line"),
    ("multi_edit", {"path": "x", "edits": [{"old_text": "x"}]}, "$.edits[0].new_text"),
    ("git_inspect", {"action": "unrecognized"}, "$.action"),
])
async def test_registry_rejects_before_dispatch(tmp_path, name, args, field):
    tools = build_default_registry()
    handler = AsyncMock()
    tools.get(name).handler = handler
    result = await tools.execute(name, args, ToolContext(tmp_path, LocalSandbox(tmp_path), "s", "r"))
    assert result.is_error and field in result.output
    assert result.metadata["error_type"] == "invalid_arguments"
    handler.assert_not_called()


async def test_invalid_edit_receives_correction_without_approval(tmp_path):
    class Client:
        model = "stub"

        async def complete(self, messages, tools, on_delta=None):
            if messages[-1]["role"] == "user":
                return LLMResponse("", [ToolCall("bad", "write_file", {"path": "x"})])
            assert messages[-1]["role"] == "tool" and "$.content" in messages[-1]["content"]
            return LLMResponse("corrected")

    store = SessionStore(tmp_path / "test.db")
    sid = store.create_session(workspace=str(tmp_path))["id"]
    harness = AgentHarness(Client(), build_default_registry(), LocalSandbox(tmp_path), store, max_steps=2)
    events = []

    async def emit(ev):
        events.append(ev)

    approval = AsyncMock(side_effect=AssertionError("no approval expected"))
    result = await harness.run(sid, "test", on_event=emit, inline_approval_resolver=approval)
    assert result.status == "completed" and result.final_answer == "corrected"
    assert any(ev.type == EventType.TOOL_RESULT and ev.payload["status"] == "invalid_arguments" for ev in events)
    assert not (tmp_path / "x").exists()
    approval.assert_not_called()
