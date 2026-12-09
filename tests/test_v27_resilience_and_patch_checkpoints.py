"""ForgeAgent v0.27.0 tests:
- Resilient tool-call JSON repair & structured self-correction feedback
- Automatic context-overflow emergency compaction & retry recovery
- Transactional multi-file checkpoints & LIFO rollback for `apply_patch`
- `examples/buggy_calculator` demo integrity check
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from forge_agent.core.checkpoints import rollback_run_checkpoints
from forge_agent.core.context import ContextManager
from forge_agent.core.events import AgentEvent, EventType
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMClient,
    LLMResponse,
    ToolCall,
    is_context_overflow_error,
    repair_tool_arguments_json,
)
from forge_agent.core.loop import AgentHarness
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry


def test_repair_tool_arguments_json_handles_common_llm_glitches() -> None:
    # 1. Valid JSON
    args, ok = repair_tool_arguments_json('{"path": "app.py"}')
    assert ok is True and args == {"path": "app.py"}

    # 2. Markdown ```json fence + trailing comma
    args, ok = repair_tool_arguments_json('```json\n{"path": "app.py", "limit": 5,}\n```')
    assert ok is True and args == {"path": "app.py", "limit": 5}

    # 3. Stray prose wrapping JSON object
    args, ok = repair_tool_arguments_json('Sure, calling tool: {"path": "a.py"} done.')
    assert ok is True and args == {"path": "a.py"}

    # 4. Missing single closing brace (truncated stream)
    args, ok = repair_tool_arguments_json('{"path": "a.py", "meta": {"line": 1}')
    assert ok is True and args == {"path": "a.py", "meta": {"line": 1}}

    # 5. Unrecoverable garbage returns _parse_error and ok=False
    args, ok = repair_tool_arguments_json('not valid json at all :::')
    assert ok is False and "_parse_error" in args


def test_is_context_overflow_error_detects_major_providers() -> None:
    assert is_context_overflow_error(RuntimeError("Error code: 400 - context_length_exceeded"))
    assert is_context_overflow_error(RuntimeError("This model's maximum context length is 128000 tokens"))
    assert is_context_overflow_error(RuntimeError("prompt is too long: 210000 tokens > 200000 maximum"))
    assert not is_context_overflow_error(RuntimeError("Rate limit reached for requests per minute"))


@pytest.mark.asyncio
async def test_harness_auto_recovers_from_context_overflow_via_emergency_compaction(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "overflow.db")
    sess = store.create_session(workspace=str(tmp_path), provider="openai", model="deepseek-chat")
    # Seed enough prior history so emergency compaction can summarize older turns
    for i in range(8):
        store.append_message(sess["id"], "user", f"Turn {i}: " + ("context " * 25))
        store.append_message(sess["id"], "assistant", f"Reply {i}: " + ("details " * 25))

    class _OverflowOnceLLM(LLMClient):
        model = "overflow-stub"

        def __init__(self) -> None:
            self.calls = 0

        async def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
            on_delta: Any = None,
        ) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("Error code: 400 - This model's maximum context length is 65536 tokens.")
            return LLMResponse(
                content="Recovered cleanly after emergency compaction.",
                tool_calls=[],
                prompt_tokens=400,
                completion_tokens=20,
                model=self.model,
            )

    events: list[AgentEvent] = []

    async def capture(ev: AgentEvent) -> None:
        events.append(ev)

    llm = _OverflowOnceLLM()
    harness = AgentHarness(
        llm=llm,
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        context_manager=ContextManager(compact_threshold_tokens=999999, keep_recent_messages=2),
    )

    result = await harness.run(sess["id"], "Continue the task", on_event=capture)
    assert result.status == "completed"
    assert "Recovered cleanly" in result.final_answer
    assert llm.calls == 2
    compact_events = [e for e in events if e.type == EventType.CONTEXT_COMPACTED]
    assert len(compact_events) == 1
    assert compact_events[0].payload.get("reason") == "overflow_recovery"


@pytest.mark.asyncio
async def test_harness_returns_structured_parse_error_for_malformed_tool_args(tmp_path: Path) -> None:
    (tmp_path / "note.txt").write_text("hello world\n", encoding="utf-8")
    store = SessionStore(tmp_path / "parse_err.db")
    sess = store.create_session(workspace=str(tmp_path), provider="openai", model="parse-stub")

    class _BadArgsThenFixLLM(LLMClient):
        model = "parse-stub"

        def __init__(self) -> None:
            self.step = 0
            self.seen_tool_feedback: list[str] = []

        async def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
            on_delta: Any = None,
        ) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                return LLMResponse(
                    content="Reading note",
                    tool_calls=[
                        ToolCall(
                            id="tc_bad_1",
                            name="read_file",
                            arguments={"_parse_error": "{path: broken"},
                            raw_arguments="{path: broken",
                        )
                    ],
                    prompt_tokens=100,
                    completion_tokens=20,
                    model=self.model,
                )
            self.seen_tool_feedback = [m["content"] for m in messages if m.get("role") == "tool"]
            return LLMResponse(
                content="Understood, will emit valid JSON.",
                tool_calls=[],
                prompt_tokens=120,
                completion_tokens=15,
                model=self.model,
            )

    llm = _BadArgsThenFixLLM()
    harness = AgentHarness(
        llm=llm,
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
    )
    res = await harness.run(sess["id"], "Read note.txt")
    assert res.status == "completed"
    assert any("Malformed JSON arguments" in msg for msg in llm.seen_tool_feedback)


@pytest.mark.asyncio
async def test_apply_patch_creates_multifile_transactional_checkpoints_and_rolls_back(tmp_path: Path) -> None:
    f1 = tmp_path / "a.py"
    f2 = tmp_path / "b.py"
    f1.write_text("x = 1\n", encoding="utf-8")
    f2.write_text("y = 2\n", encoding="utf-8")

    patch_text = (
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1 +1 @@\n"
        "-x = 1\n"
        "+x = 10\n"
        "--- a/b.py\n"
        "+++ b/b.py\n"
        "@@ -1 +1 @@\n"
        "-y = 2\n"
        "+y = 20\n"
    )

    class _ApplyPatchLLM(LLMClient):
        model = "patch-stub"

        def __init__(self) -> None:
            self.step = 0

        async def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
            on_delta: Any = None,
        ) -> LLMResponse:
            self.step += 1
            if self.step == 1:
                return LLMResponse(
                    content="Patching both files atomically.",
                    tool_calls=[
                        ToolCall(
                            id="tc_patch_1",
                            name="apply_patch",
                            arguments={"patch": patch_text},
                        )
                    ],
                    prompt_tokens=100,
                    completion_tokens=40,
                    model=self.model,
                )
            return LLMResponse(
                content="Patched both files.",
                tool_calls=[],
                prompt_tokens=140,
                completion_tokens=15,
                model=self.model,
            )

    store = SessionStore(tmp_path / "patch_cp.db")
    sess = store.create_session(workspace=str(tmp_path), provider="openai", model="patch-stub")
    harness = AgentHarness(
        llm=_ApplyPatchLLM(),
        tools=build_default_registry(),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        hooks=HookEngine([SecurityPolicyHook(require_approval_for_edits=False)]),
    )
    res = await harness.run(sess["id"], "Patch a.py and b.py")
    assert res.status == "completed"
    assert f1.read_text(encoding="utf-8") == "x = 10\n"
    assert f2.read_text(encoding="utf-8") == "y = 20\n"

    # Both files must have captured transactional checkpoints!
    cps = store.list_checkpoints(sess["id"], run_id=res.run_id)
    assert {c["rel_path"] for c in cps} == {"a.py", "b.py"}

    # One-click LIFO run rollback must restore both files to their exact original contents!
    rolled = rollback_run_checkpoints(store, tmp_path, sess["id"], res.run_id)
    assert len(rolled) == 2
    assert f1.read_text(encoding="utf-8") == "x = 1\n"
    assert f2.read_text(encoding="utf-8") == "y = 2\n"


@pytest.mark.asyncio
async def test_examples_buggy_calculator_has_intentional_failing_tests() -> None:
    ex_dir = Path(__file__).resolve().parent.parent / "examples" / "buggy_calculator"
    sandbox = LocalSandbox(ex_dir)
    res = await sandbox.run_command("python -m pytest -q", timeout=20)
    assert res.exit_code != 0, "examples/buggy_calculator should intentionally fail pytest out of the box"
