"""Wave 2 regression suite covering overflow recovery (C1-C2), compaction fidelity (C3-C5),
pressure parity (C6), and LLM model windows / overflow / reasoning / streaming slots (M1-M4)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from openai import BadRequestError

from forge_agent.api.schemas import CompactSessionRequest
from forge_agent.api.server import create_app
from forge_agent.cli import _ReplState, handle_repl_command
from forge_agent.config import Settings
from forge_agent.core.context import ContextManager
from forge_agent.core.events import EventType
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMResponse,
    OpenAICompatibleClient,
    ToolCall,
    estimate_llm_cost_usd,
    infer_model_context_window,
    is_context_overflow_error,
    pricing_info,
    resolve_compact_threshold,
)
from forge_agent.core.loop import AgentHarness
from forge_agent.core.subagent import ExplorerSubagent, WorkerSubagent
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import ToolContext


def test_m1_m2_model_windows_openrouter_pricing_and_overflow_patterns():
    # M1: Fix dangerous overestimates (32k presets & local Ollama tags)
    assert infer_model_context_window("qwen-max") == 32_000
    assert infer_model_context_window("hunyuan-pro") == 32_000
    assert infer_model_context_window("Qwen/Qwen2.5-72B-Instruct") == 32_000
    assert infer_model_context_window("deepseek-v4:7b") == 32_000
    assert infer_model_context_window("deepseek-v4:128k") == 128_000

    # M1: Fix severe underestimates on modern cloud families & suffixes
    assert infer_model_context_window("gpt-5") == 400_000
    assert infer_model_context_window("openai/gpt-5-codex") == 400_000
    assert infer_model_context_window("google/gemini-3-flash") == 1_000_000
    assert infer_model_context_window("MiniMax-Text-01") == 1_000_000
    assert infer_model_context_window("MiniMax-M1-80k") == 1_000_000
    assert infer_model_context_window("qwen3-coder-plus") == 1_000_000
    assert infer_model_context_window("kimi-k2.5") == 256_000
    assert infer_model_context_window("glm-5") == 200_000
    assert infer_model_context_window("openai/o3") == 200_000
    assert infer_model_context_window("pro3-test") == 128_000  # no o3 substring false positive
    assert infer_model_context_window("claude-sonnet-4-6[1m]") == 1_000_000

    # M1: OpenRouter :free and paid routing suffixes are NOT local 32k Ollama
    assert infer_model_context_window("deepseek/deepseek-r1:free") == 128_000
    assert estimate_llm_cost_usd("deepseek/deepseek-r1:free", 100_000, 10_000) == 0.0
    assert pricing_info("deepseek/deepseek-r1:free")["status"] == "known"
    assert estimate_llm_cost_usd("anthropic/claude-sonnet-4:thinking", 100_000, 10_000) > 0.0
    assert estimate_llm_cost_usd("gpt-5", 1_000_000, 0) == pytest.approx(1.25)

    # M1: <512k tiny 4k window uses 85% high watermark (3,400, never 100%); >=512k scales by ratio (50%/60%/75%)
    assert resolve_compact_threshold("tiny-4k") == 3_400
    assert resolve_compact_threshold("deepseek-v4.1-flash-1214", ratio=0.50) == 500_000
    assert resolve_compact_threshold("deepseek-v4.1-flash-1214", ratio=0.60) == 600_000
    assert resolve_compact_threshold("deepseek-v4.1-flash-1214", ratio=0.75) == 750_000

    # M2: Full provider context-overflow detection (EN + ZH + OpenRouter metadata.raw + 413 vs 429)
    for msg in (
        "Range of input length should be [1, 129024]",
        "输入长度超过最大限制",
        "Invalid request: Your request exceeded model token limit: 131072",
        "Prompt超长，请缩减输入",
        "Total tokens of image and text exceed max message tokens",
        "Input is too long for requested model.",
        "the request exceeds the available context size",
        "Input length (150000) is longer than the model's context length (131072)",
        "Requested tokens exceeds max_model_len",
    ):
        assert is_context_overflow_error(RuntimeError(msg)) is True, msg

    req = httpx.Request("POST", "https://openrouter.ai/api/v1/chat/completions")
    or_resp = httpx.Response(400, request=req)
    or_exc = BadRequestError(
        "Provider returned error",
        response=or_resp,
        body={"error": {"message": "Provider returned error", "metadata": {"raw": "Input is too long for requested model."}}},
    )
    assert is_context_overflow_error(or_exc) is True

    exc_413 = SimpleNamespace(status_code=413, body=None)
    exc_429 = SimpleNamespace(status_code=429, body={"error": {"message": "tokens per minute limit exceeded"}})
    assert is_context_overflow_error(exc_413) is True
    assert is_context_overflow_error(exc_429) is False


@pytest.mark.asyncio
async def test_m3_m4_reasoning_backfill_and_streaming_parallel_tool_slots():
    # M3: Missing reasoning_content error on a keep_reasoning=True model MUST backfill, NOT flip to False!
    client = OpenAICompatibleClient("k", "https://api.deepseek.com/v1", "deepseek-reasoner")
    captured: list[list[dict[str, Any]]] = []

    async def _stream_parallel():
        # M4: Mixed tc.index=None and repeated tc.index=0 with distinct tc.id + repaired trailing-comma JSON
        yield SimpleNamespace(
            model="deepseek-reasoner",
            usage=None,
            choices=[
                SimpleNamespace(
                    finish_reason=None,
                    delta=SimpleNamespace(
                        content="",
                        tool_calls=[
                            SimpleNamespace(index=0, id="call_a", function=SimpleNamespace(name="read_file", arguments='{"path": "a.py",}')),
                            SimpleNamespace(index=0, id="call_b", function=SimpleNamespace(name="read_file", arguments='{"path": "b.py"}')),
                            SimpleNamespace(index=None, id="call_c", function=SimpleNamespace(name="glob_files", arguments='{"pattern": "*.py"}')),
                        ],
                    ),
                )
            ],
        )
        yield SimpleNamespace(
            model="deepseek-reasoner",
            usage={"prompt_tokens": 120, "completion_tokens": 30},
            choices=[SimpleNamespace(finish_reason="tool_calls", delta=SimpleNamespace(content="", tool_calls=None))],
        )

    async def _fake_create(**kwargs):
        captured.append(kwargs["messages"])
        if len(captured) == 1:
            req = httpx.Request("POST", "https://api.deepseek.com/v1/chat/completions")
            resp = httpx.Response(400, request=req, json={"error": {"message": "Missing reasoning_content field in assistant message"}})
            raise BadRequestError("Missing reasoning_content field in assistant message", response=resp, body=None)
        return _stream_parallel()

    client._client.chat.completions.create = AsyncMock(side_effect=_fake_create)
    msgs = [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "old_1", "type": "function", "function": {"name": "read_file", "arguments": '{"path":"x.py"}'}}]},
        {"role": "tool", "tool_call_id": "old_1", "name": "read_file", "content": "ok"},
    ]
    try:
        res = await client.complete(msgs, [])
        # M3: Retry kept reasoning enabled AND backfilled missing reasoning_content=""
        assert client._wire_reasoning_override is True
        assert captured[1][1]["reasoning_content"] == ""
        # M4: All 3 parallel calls cleanly separated despite repeated index=0 and index=None
        assert [tc.id for tc in res.tool_calls] == ["call_a", "call_b", "call_c"]
        assert [tc.name for tc in res.tool_calls] == ["read_file", "read_file", "glob_files"]
        # M4: Repaired JSON (trailing comma in call_a) re-emits valid canonical JSON in to_openai_dict()
        wire_args_a = res.tool_calls[0].to_openai_dict()["function"]["arguments"]
        assert json.loads(wire_args_a) == {"path": "a.py"}
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_c1_c2_multi_stage_overflow_recovery_main_and_subagent(tmp_path: Path):
    # C1: Main AgentHarness recovers from parallel tool-wave overflow where standard force-compact returns None!
    (tmp_path / "f1.py").write_text("X = " + ("1" * 2000) + "\n", encoding="utf-8")
    (tmp_path / "f2.py").write_text("Y = " + ("2" * 2000) + "\n", encoding="utf-8")
    store = SessionStore(tmp_path / "c1.db")
    sid = store.create_session(workspace=str(tmp_path), model="deepseek-v4")["id"]

    class _OverflowOnWaveLLM:
        model = "deepseek-v4"
        base_url = "https://mock.example/v1"

        def __init__(self) -> None:
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(
                    "",
                    [
                        ToolCall("tc1", "read_file", {"path": "f1.py"}),
                        ToolCall("tc2", "read_file", {"path": "f2.py"}),
                    ],
                    prompt_tokens=200,
                )
            if self.calls == 2:
                # Simulate DashScope ZH overflow on the parallel wave `[U1, A1, T1, T2]`
                raise RuntimeError("Range of input length should be [1, 32768]")
            return LLMResponse("Recovered from parallel wave overflow!", prompt_tokens=180, completion_tokens=20)

    hooks = HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="auto")])
    harness = AgentHarness(_OverflowOnWaveLLM(), build_default_registry(), LocalSandbox(tmp_path), store, hooks=hooks)
    res = await harness.run(sid, "Read both files")
    assert res.status == "completed"
    assert "Recovered" in res.final_answer
    # C6: Emergency overflow compaction is logged with kind="compaction" and counted in get_session_stats()!
    stats = store.get_session_stats(sid)
    assert stats["compactions"] >= 1

    # C2: ExplorerSubagent recovers from context overflow AND emits SUBAGENT_COMPLETED on unhandled errors
    class _SubOverflowLLM:
        model = "deepseek-v4"
        base_url = "https://mock.example/v1"

        def __init__(self) -> None:
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return LLMResponse("", [ToolCall("s1", "read_file", {"path": "f1.py"})], prompt_tokens=300)
            if self.calls == 2:
                raise RuntimeError("Input is too long for requested model.")
            return LLMResponse("Explorer recovered after overflow.", prompt_tokens=200, completion_tokens=20)

    exp = ExplorerSubagent(_SubOverflowLLM(), LocalSandbox(tmp_path), max_steps=5)
    exp_res = await exp.explore("inspect f1.py")
    assert "Explorer recovered" in exp_res.report

    # C2: Unhandled non-overflow error in ExplorerSubagent still emits SUBAGENT_COMPLETED before propagating
    seen_events: list[EventType] = []

    async def _collect(ev):
        seen_events.append(ev.type)

    class _BoomSubLLM:
        model = "deepseek-v4"
        base_url = "https://mock.example/v1"

        async def complete(self, messages, tools, **kwargs):
            raise RuntimeError("network down")

    pctx = ToolContext(workspace_root=tmp_path, sandbox=LocalSandbox(tmp_path), session_id=sid, run_id="r1", emit_event=_collect)
    with pytest.raises(RuntimeError, match="network down"):
        await ExplorerSubagent(_BoomSubLLM(), LocalSandbox(tmp_path)).explore("boom", parent_ctx=pctx)
    assert EventType.SUBAGENT_STARTED in seen_events
    assert EventType.SUBAGENT_COMPLETED in seen_events


def test_c3_c5_c6_compaction_fidelity_vision_tokens_and_archived_requests(tmp_path: Path):
    # C5: Modernized ContextManager defaults
    cm_def = ContextManager()
    assert cm_def.tool_output_max_chars == 30_000
    assert cm_def.compact_threshold_tokens == 64_000
    assert cm_def.prune_tool_min_chars == 3000

    # C6: Base64 attached images do NOT inflate estimate_tokens to 300k+!
    huge_b64 = "A" * 400_000
    img_msgs = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "describe this screenshot"},
                {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{huge_b64}"}},
            ],
        }
    ]
    est_img = ContextManager.estimate_tokens(img_msgs)
    assert 1000 <= est_img < 3000

    # C3: _transcript serializes assistant tool_calls even when content is empty, and scales budget
    older_tc = [
        {"seq": 1, "role": "user", "content": "fix bug in app.py"},
        {
            "seq": 2,
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "edit_file", "arguments": '{"path":"app.py"}'}}],
        },
    ]
    tr = ContextManager._transcript(older_tc, "", max_chars=32_000)
    assert "edit_file(path='app.py')" in tr

    # C3: Compaction #2 preserves Compaction #1 files_read/files_edited/errors AND does not leak live user turns!
    store = SessionStore(tmp_path / "c3.db")
    sid = store.create_session(workspace=str(tmp_path), model="deepseek-v4")["id"]
    long_spec = "SPEC_START " + ("requirement detail " * 50) + " SPEC_END"  # > 900 chars (< 1400)
    store.append_message(sid, "user", long_spec)
    store.append_message(
        sid,
        "assistant",
        "patching",
        tool_calls=[
            {"id": "p1", "type": "function", "function": {"name": "apply_patch", "arguments": json.dumps({"patch": "+++ b/core/auth.py\n"})}}
        ],
    )
    store.append_message(sid, "tool", "AssertionError: token mismatch", tool_call_id="p1", name="apply_patch")
    store.append_message(sid, "user", "turn 2 active check")
    store.append_message(sid, "assistant", "checking")
    store.append_message(sid, "user", "turn 3 MUST NOT leak into archived requests")

    cm = ContextManager(compact_threshold_tokens=64_000)
    info1 = cm.maybe_compact(store, sid, tmp_path, "local", force=True)
    assert info1 is not None
    # Now add more turns and run Compaction #2
    store.append_message(sid, "assistant", "done turn 3")
    store.append_message(sid, "user", "turn 4 active latest")
    store.append_message(sid, "assistant", "working on turn 4")
    info2 = cm.maybe_compact(store, sid, tmp_path, "local", force=True)
    assert info2 is not None
    active = store.get_messages(sid, include_compacted=False)
    comp_msg = next(m for m in active if m.get("name") == "context_compaction")
    # Prior edited file from apply_patch & error survived Compaction #2!
    assert "core/auth.py" in comp_msg["content"]
    assert "AssertionError: token mismatch" in comp_msg["content"]
    # Long spec preserved (not chopped at 260 chars!)
    assert "SPEC_START" in comp_msg["content"] and "SPEC_END" in comp_msg["content"]
    # Active uncompacted turn 4 did NOT leak into Archived requests!
    assert "turn 4 active latest" not in comp_msg["content"]


@pytest.mark.asyncio
async def test_c4_c6_manual_compact_defaults_lock_billing_and_pressure_parity(tmp_path: Path):
    # C4: Default use_llm is True
    assert CompactSessionRequest().use_llm is True

    db_path = tmp_path / "c46.db"
    app = create_app(Settings(_env_file=None, forge_db_path=str(db_path)))
    store: SessionStore = app.state.store
    with TestClient(app) as client:
        prov = client.post(
            "/api/providers",
            json={
                "name": "MockProv",
                "providerType": "custom",
                "baseUrl": "https://api.example.com/v1",
                "apiKey": "sk-mock-1234567890",
                "models": ["deepseek-v4.1-flash-1214"],
                "defaultModel": "deepseek-v4.1-flash-1214",
                "isDefault": True,
            },
        )
        assert prov.status_code == 200
        sid = client.post("/api/sessions", json={"workspace": str(tmp_path), "model": "deepseek-v4.1-flash-1214"}).json()["session"]["id"]

        # C6: Subagent & compaction traces MUST NOT corrupt main-agent context pressure!
        store.append_message(sid, "user", "short main prompt")
        store.add_trace(sid, "r1", 1, "llm", "deepseek-v4.1-flash-1214", "ok", prompt_tokens=15_000, completion_tokens=50)
        store.add_trace(
            sid, "r1", 1, "llm", "deepseek-v4.1-flash-1214", "ok",
            prompt_tokens=99_000, completion_tokens=50, metadata={"subagent_id": "sub_1"},
        )
        store.add_trace(
            sid, "r1", 1, "llm", "deepseek-v4.1-flash-1214", "ok",
            prompt_tokens=500, completion_tokens=50, metadata={"purpose": "compaction"},
        )
        light = client.get(f"/api/sessions/{sid}?light=1").json()["stats"]
        full = client.get(f"/api/sessions/{sid}").json()["stats"]
        bd = client.get(f"/api/sessions/{sid}/context-breakdown").json()
        # All 3 views agree on main-agent 15,000 prompt tokens (neither subagent 99k nor condenser 500)!
        assert light["context_tokens_est"] == 15_000
        assert full["context_tokens_est"] == 15_000
        assert bd["total_tokens_est"] == 15_000

        # C4: Manual /compact uses LLM by default and bills usage into traces/stats
        for i in range(4):
            store.append_message(sid, "user", f"msg {i}")
            store.append_message(sid, "assistant", f"reply {i}")

        class _CondenseLLM:
            model = "deepseek-v4.1-flash-1214"
            base_url = "https://api.example.com/v1"

            async def complete(self, messages, tools, **kwargs):
                return LLMResponse(
                    "## Goal\nKeep shipping.",
                    prompt_tokens=400,
                    completion_tokens=60,
                    model=self.model,
                    finish_reason="stop",
                )

        with patch.object(app.state.llm_config, "build_client", return_value=_CondenseLLM()):
            cres = client.post(f"/api/sessions/{sid}/compact", json={})
            assert cres.status_code == 200
            body = cres.json()
            assert body["compacted"] is True
            assert body["compaction_mode"] == "llm_semantic"

        llm_comp_traces = [
            t for t in store.get_traces(sid) if t["kind"] == "llm" and t["metadata"].get("purpose") == "compaction"
        ]
        assert any(t["prompt_tokens"] == 400 and t["completion_tokens"] == 60 for t in llm_comp_traces)

    # C4: CLI /compact supports async LLM compaction and records traces
    cli_store = SessionStore(tmp_path / "cli_cmp.db")
    cli_sid = cli_store.create_session(workspace=str(tmp_path), model="deepseek-v4")["id"]
    for i in range(4):
        cli_store.append_message(cli_sid, "user", f"u{i}")
        cli_store.append_message(cli_sid, "assistant", f"a{i}")
    repl = _ReplState(session_id=cli_sid, mode="code", workspace=tmp_path)
    _, out = await handle_repl_command(
        "/compact focus on tests",
        state=repl,
        store=cli_store,
        provider="openai",
        model="deepseek-v4",
        sandbox_mode="local",
        llm=_CondenseLLM(),
    )
    assert "Compacted" in out
    assert any(t["kind"] == "compaction" for t in cli_store.get_traces(cli_sid))
