"""Comprehensive regression suite for D1-D10:
- D1: max_completion_tokens vs max_tokens sticky adaptation
- D2: Dynamic runtime reasoning detection, delta.thinking & <think> streaming
- D3: Vision/reasoning/tools capability discovery, SQLite calibration persistence, failover/subagent/test_provider probing & vision fallback
- D4: Cloud colon deployment IDs (ft:gpt-4o:..., ep-2025:v1, deepseek-v3:250324) not misclassified as local Ollama
- D5: Truncated tool_calls recovery (loop & subagents) + 3x text continuation
- D6: Settings max_output_tokens set / preserve / null-clear
- D7: Input-limit & CJK-aware compaction transcript cap + safe max_tokens
- D8: Vision-safe fallback token estimation in llm.py (_rough_messages_tokens)
- D9: Dual context pressure metrics (compact threshold vs model window) across context.py & API
- D10: Pre-flight shared-window input + max_tokens clamping
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from openai import BadRequestError

from forge_agent.api.server import create_app
from forge_agent.config import Settings
from forge_agent.core.context import ContextManager
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMResponse,
    OpenAICompatibleClient,
    ToolCall,
    _rough_messages_tokens,
    _split_model_id,
    describe_compact_threshold,
    estimate_llm_cost_usd,
    infer_model_context_window,
    supports_wire_reasoning_content,
)
from forge_agent.core.loop import AgentHarness
from forge_agent.core.model_limits import (
    ModelLimits,
    calibrate_limits_from_error,
    extract_limits_from_model_payload,
    get_model_limits_registry,
    is_vision_unsupported_error,
)
from forge_agent.core.providers import ProviderStore
from forge_agent.core.subagent import ExplorerSubagent, WorkerSubagent
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry


def _make_bad_request(message: str) -> BadRequestError:
    req = httpx.Request("POST", "https://api.example.com/v1/chat/completions")
    resp = httpx.Response(400, request=req, json={"error": {"message": message}})
    return BadRequestError(message=message, response=resp, body={"error": {"message": message}})


class _AsyncChunkStream:
    def __init__(self, chunks: list[Any]) -> None:
        self._chunks = list(chunks)

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self._chunks:
            raise StopAsyncIteration
        return self._chunks.pop(0)


def _chunk(*, content: str = "", reasoning: str = "", thinking: str = "", finish: str | None = None, usage: Any = None):
    delta = SimpleNamespace(content=content or None, tool_calls=None)
    if reasoning:
        delta.reasoning_content = reasoning
    if thinking:
        delta.thinking = thinking
    return SimpleNamespace(
        model="test-model",
        usage=usage,
        choices=[SimpleNamespace(delta=delta, finish_reason=finish)],
    )


@pytest.mark.asyncio
async def test_d1_d2_d10_max_completion_tokens_dynamic_reasoning_and_preflight_clamp():
    # D1: Reasoning-only models (gpt-5 / o3) default to max_completion_tokens
    with patch("forge_agent.core.llm.AsyncOpenAI") as mock_oai:
        c_o3 = OpenAICompatibleClient(
            api_key="sk-test", base_url="https://api.openai.com/v1", model="o3-mini", max_tokens=4096
        )
        assert c_o3._use_max_completion_tokens is True
        seen_kwargs: list[dict] = []

        async def _create(**kw):
            seen_kwargs.append(dict(kw))
            return _AsyncChunkStream([_chunk(content="ok", finish="stop")])

        c_o3._client.chat.completions.create = _create
        await c_o3.complete([{"role": "user", "content": "hi"}], [])
        assert seen_kwargs[0].get("max_completion_tokens") == 4096
        assert "max_tokens" not in seen_kwargs[0]

    # D1: Non-reasoning model adapts sticky max_tokens -> max_completion_tokens on 400
    with patch("forge_agent.core.llm.AsyncOpenAI"):
        c_adapt = OpenAICompatibleClient(
            api_key="sk-test", base_url="https://api.example.com/v1", model="custom-next", max_tokens=2048
        )
        assert c_adapt._use_max_completion_tokens is False
        calls: list[dict] = []

        async def _create_adapt(**kw):
            calls.append(dict(kw))
            if len(calls) == 1:
                raise _make_bad_request("Unsupported parameter: 'max_tokens' is not supported. Use 'max_completion_tokens' instead.")
            return _AsyncChunkStream([_chunk(content="adapted", finish="stop")])

        c_adapt._client.chat.completions.create = _create_adapt
        res = await c_adapt.complete([{"role": "user", "content": "hi"}], [])
        assert res.content == "adapted"
        assert c_adapt._use_max_completion_tokens is True
        assert "max_completion_tokens" in calls[1] and "max_tokens" not in calls[1]

    # D2: Dynamic runtime reasoning learning (delta.thinking + <think> tags) without hardcoded model name
    with patch("forge_agent.core.llm.AsyncOpenAI"):
        c_r = OpenAICompatibleClient(
            api_key="sk-test", base_url="https://cloud.example/v1", model="brand-new-hybrid-v9"
        )
        assert supports_wire_reasoning_content("brand-new-hybrid-v9", "https://cloud.example/v1") is False

        async def _create_think(**kw):
            return _AsyncChunkStream([
                _chunk(thinking="step 1 "),
                _chunk(thinking="step 2"),
                _chunk(content="final answer", finish="stop"),
            ])

        c_r._client.chat.completions.create = _create_think
        r_resp = await c_r.complete([{"role": "user", "content": "solve"}], [])
        assert r_resp.reasoning_content == "step 1 step 2"
        assert r_resp.content == "final answer"
        assert c_r._wire_reasoning_override is True
        assert supports_wire_reasoning_content("brand-new-hybrid-v9", "https://cloud.example/v1") is True

        # Also test inline <think>...</think> split across chunks
        c_tag = OpenAICompatibleClient(
            api_key="sk-test", base_url="https://cloud.example/v1", model="tag-model"
        )
        c_tag._client.chat.completions.create = AsyncMock(
            return_value=_AsyncChunkStream([
                _chunk(content="<thi"),
                _chunk(content="nk>plan A</thi"),
                _chunk(content="nk>Result!"),
                _chunk(finish="stop"),
            ])
        )
        tag_resp = await c_tag.complete([{"role": "user", "content": "go"}], [])
        assert tag_resp.reasoning_content == "plan A"
        assert tag_resp.content == "Result!"

    # D10: Pre-flight shared-window clamping prevents input + max_tokens > context_window
    get_model_limits_registry().record_probe(
        "https://clamp.example/v1",
        "shared-16k",
        ModelLimits(context_window=16_000, max_output_tokens=16_000, source="api_probe"),
    )
    with patch("forge_agent.core.llm.AsyncOpenAI"):
        c_cl = OpenAICompatibleClient(
            api_key="sk-test", base_url="https://clamp.example/v1", model="shared-16k", max_tokens=12_000
        )
        captured: list[dict] = []

        async def _create_cl(**kw):
            captured.append(dict(kw))
            return _AsyncChunkStream([_chunk(content="ok", finish="stop")])

        c_cl._client.chat.completions.create = _create_cl
        # ~10,000 tokens of input -> remaining in 16k shared window is ~5,488 (< 12,000!)
        await c_cl.complete([{"role": "user", "content": "a" * 40_000}], [])
        assert captured[0]["max_tokens"] < 6_500
        assert captured[0]["max_tokens"] >= 512


def test_d4_d8_cloud_colon_ids_and_vision_safe_rough_tokens():
    # D4: Cloud deployment IDs with `:` are NOT misclassified as local Ollama 32k/$0
    for cloud_id in ("ft:gpt-4o:my-org:custom-1", "ep-2025:v1", "deepseek-v3:250324"):
        base, _suf, is_local, _free = _split_model_id(cloud_id)
        assert is_local is False, cloud_id
        assert estimate_llm_cost_usd(cloud_id, 100_000, 10_000) > 0.0
    assert _split_model_id("ft:gpt-4o:my-org:custom-1")[0] == "gpt-4o"
    assert infer_model_context_window("deepseek-v3:250324") == 128_000

    # Local Ollama parameter/quantization tags STILL recognized as local
    for local_id in ("qwen2.5-coder:7b", "deepseek-v4:7b", "llama3.1:8b", "mistral:q4_k_m"):
        assert _split_model_id(local_id)[2] is True, local_id
        assert infer_model_context_window(local_id) == 32_000

    # D8: 1 MB base64 image counts as ~1024 tokens, NOT 250,000+!
    big_b64 = "data:image/png;base64," + ("A" * 1_000_000)
    msgs = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "Describe this image"},
                {"type": "image_url", "image_url": {"url": big_b64}},
            ],
        }
    ]
    toks = _rough_messages_tokens(msgs)
    assert 1000 <= toks <= 1200


def test_d3_capability_extraction_and_sqlite_calibration_persistence(tmp_path: Path):
    # Capability extraction: OpenRouter modalities & Ollama capabilities list
    or_cap = extract_limits_from_model_payload(
        {
            "id": "openrouter/vision-pro",
            "context_length": 200_000,
            "architecture": {"input_modalities": ["text", "image"]},
            "supported_parameters": ["tools", "reasoning"],
        }
    )
    assert or_cap is not None
    assert or_cap.supports_vision is True
    assert or_cap.supports_reasoning is True
    assert or_cap.supports_tools is True

    text_only = extract_limits_from_model_payload(
        {"id": "text-only-m", "context_length": 128_000, "architecture": {"modality": "text->text"}}
    )
    assert text_only is not None and text_only.supports_vision is False

    # SQLite calibration persistence survives restart without clobbering user_override!
    db_path = tmp_path / "cal.db"
    pstore1 = ProviderStore(db_path)
    pstore1.create_provider(
        name="GW",
        base_url="https://persist.example/v1",
        api_key="sk-key",
        models=["m-cal"],
        default_model="m-cal",
    )
    cal = calibrate_limits_from_error(
        RuntimeError("Range of input length should be [1, 258048]; image_url is not supported"),
        model="m-cal",
        base_url="https://persist.example/v1",
    )
    assert cal is not None and cal.max_input_tokens == 258_048 and cal.supports_vision is False

    # Simulate cold process restart: wipe in-memory registry and reload ProviderStore from SQLite!
    get_model_limits_registry().reset()
    ProviderStore(db_path)
    reloaded = get_model_limits_registry().get_known_limits("m-cal", base_url="https://persist.example/v1")
    assert reloaded is not None
    assert reloaded.max_input_tokens == 258_048
    assert reloaded.supports_vision is False
    assert is_vision_unsupported_error(RuntimeError("模型不支持图片输入")) is True


@pytest.mark.asyncio
async def test_d3_d5_d7_loop_vision_fallback_truncated_tool_recovery_and_cjk_compaction(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "note.txt").write_text("hello", encoding="utf-8")
    store = SessionStore(tmp_path / "loop.db")
    hooks = HookEngine([SecurityPolicyHook(require_approval_for_edits=False, permission_mode="turbo")])

    # D5: Truncated tool_calls on step 1 recovers cleanly on step 2 (never executing the truncated call!)
    class _TruncatedToolLLM:
        model = "small-out-8k"
        base_url = ""

        def __init__(self):
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(
                    "",
                    tool_calls=[ToolCall("tc_bad", "write_file", {"path": "never.txt", "content": "half"})],
                    finish_reason="length",
                )
            if self.calls == 2:
                # Verify recovery prompt arrived
                assert any("[Output Limit Reached]" in str(m.get("content") or "") for m in messages if m.get("role") == "user")
                return LLMResponse(
                    "",
                    tool_calls=[ToolCall("tc_ok", "write_file", {"path": "ok.txt", "content": "small"})],
                    finish_reason="tool_calls",
                )
            return LLMResponse("recovered and written", finish_reason="stop")

    sid = store.create_session(workspace=str(ws), model="small-out-8k")["id"]
    h = AgentHarness(_TruncatedToolLLM(), build_default_registry(), LocalSandbox(ws), store, hooks=hooks)
    res = await h.run(sid, "write ok.txt")
    assert res.status == "completed"
    assert not (ws / "never.txt").exists()
    assert (ws / "ok.txt").read_text(encoding="utf-8") == "small"

    # D3: Vision unsupported 400 gracefully retries without images when text prompt exists
    class _NoVisionLLM:
        model = "text-only-llm"
        base_url = "https://novision.example/v1"

        def __init__(self):
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            self.calls += 1
            if self.calls == 1:
                raise _make_bad_request("unknown variant `image_url`, expected `text`")
            # Retry must NOT carry image_url blocks
            assert "image_url" not in json.dumps(messages)
            return LLMResponse("answered text without image", finish_reason="stop")

    sid2 = store.create_session(workspace=str(ws), model="text-only-llm")["id"]
    h2 = AgentHarness(_NoVisionLLM(), build_default_registry(), LocalSandbox(ws), store, hooks=hooks)
    res2 = await h2.run(
        sid2,
        "Please summarize note.txt",
        images=[{"name": "shot.png", "data_url": "data:image/png;base64,iVBORw0KGgo="}],
    )
    assert res2.status == "completed"
    assert "answered text without image" in res2.final_answer

    # D5: ExplorerSubagent recovers from 1 truncated tool call
    class _SubTruncLLM:
        model = "sub-8k"
        base_url = ""

        def __init__(self):
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return LLMResponse("", tool_calls=[ToolCall("t1", "read_file", {"path": "note.txt"})], finish_reason="length")
            return LLMResponse("explorer recovered", finish_reason="stop")

    exp = ExplorerSubagent(_SubTruncLLM(), LocalSandbox(ws), max_steps=5)
    exp_res = await exp.explore("check note")
    assert exp_res.steps == 2 and "explorer recovered" in exp_res.report

    # D7: Compaction transcript cap respects model's real effective_input_limit (CJK-safe) & safe max_tokens
    get_model_limits_registry().record_probe(
        "https://small32.example/v1",
        "tiny-32k",
        ModelLimits(context_window=32_000, max_output_tokens=2048, source="api_probe"),
    )
    captured_compact: dict = {}

    class _CompactLLM:
        model = "tiny-32k"
        base_url = "https://small32.example/v1"

        async def complete(self, messages, tools, max_tokens=None, **kwargs):
            captured_compact["len"] = len(messages[1]["content"])
            captured_compact["max_tokens"] = max_tokens
            return LLMResponse("## Goal\nCompacted cleanly", finish_reason="stop", prompt_tokens=500, completion_tokens=50)

    cm = ContextManager(compact_threshold_tokens=200_000)  # intentionally huge to test eff_in clamp!
    sid3 = store.create_session(workspace=str(ws), model="tiny-32k")["id"]
    for i in range(12):
        store.append_message(sid3, "user", f"中文历史消息 {i}: " + ("汉" * 4000))
        store.append_message(sid3, "assistant", f"回复 {i}: " + ("字" * 4000))
    cres = await cm.maybe_compact_async(store, sid3, ws, "local", force=True, llm=_CompactLLM())
    assert cres is not None and cres["compaction_mode"] == "llm_semantic"
    # Bounded by int(32000 * 0.55 * 1.5) = 26400 chars (plus small prompt wrapper)
    assert captured_compact["len"] < 27_500
    assert captured_compact["max_tokens"] == 2048


def test_d3_d6_d9_api_test_provider_vision_guard_max_output_clear_and_dual_pressure(tmp_path: Path):
    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "api_d.db"))
    app = create_app(cfg)

    async def _fake_probe_conn(**kwargs):
        return {
            "ok": True,
            "model": "gw-text-only",
            "latencyMs": 42,
            "latency_ms": 42,
            "reply": "OK",
            "endpoint": "https://api-d.example/v1/chat/completions",
            "modelLimits": {
                "contextWindow": 131072,
                "maxInputTokens": 129024,
                "maxOutputTokens": 8192,
                "supportsVision": False,
                "supportsReasoning": True,
                "source": "api_probe",
            },
        }

    with (
        patch("forge_agent.core.providers.validate_provider_url", return_value=(True, "")),
        patch("forge_agent.api.server.probe_provider_connection", side_effect=_fake_probe_conn),
        TestClient(app, base_url="http://127.0.0.1:8000") as client,
    ):
        pid = client.post(
            "/api/providers",
            json={
                "name": "ApiD",
                "baseUrl": "https://api-d.example/v1",
                "apiKey": "sk-d-123",
                "models": ["gw-text-only"],
                "defaultModel": "gw-text-only",
            },
        ).json()["provider"]["id"]

        # D3: test_provider persists & returns modelLimits + compactThresholdInfo
        tr = client.post(f"/api/providers/{pid}/test").json()
        assert tr["ok"] is True
        assert tr["modelLimits"]["contextWindow"] == 131072
        assert tr["modelLimits"]["supportsVision"] is False
        assert tr["compactThresholdInfo"]["threshold_tokens"] == 109670

        # D6: max_output_tokens set, partial-update preserve, and explicit null clear
        s1 = client.post("/api/config/settings", json={"max_output_tokens": 6000}).json()
        assert s1["max_output_tokens"] == 6000
        s2 = client.post("/api/config/settings", json={"temperature": 0.2}).json()
        assert s2["max_output_tokens"] == 6000  # preserved!
        s3 = client.post("/api/config/settings", json={"max_output_tokens": None}).json()
        assert s3["max_output_tokens"] is None  # cleared back to auto!

        # D9: Dual pressure metrics on session detail & context-breakdown
        sid = client.post("/api/sessions", json={"workspace": str(tmp_path), "model": "gw-text-only"}).json()["session"]["id"]
        det = client.get(f"/api/sessions/{sid}").json()
        assert det["stats"]["context_window"] == 131072
        assert det["stats"]["effective_input_limit"] == 129024
        assert det["stats"]["max_output_tokens"] == 8192
        assert "window_pressure_pct" in det["stats"]
        bd = client.get(f"/api/sessions/{sid}/context-breakdown").json()
        assert bd["context_window"] == 131072
        assert bd["effective_input_limit"] == 129024
        assert bd["model_limits"]["supports_reasoning"] is True

        # D3: Sending image to confirmed non-vision model fails fast with helpful Chinese message (HTTP 400)
        r_img = client.post(
            f"/api/sessions/{sid}/runs",
            json={
                "prompt": "看看这张图",
                "images": [{"name": "a.png", "data_url": "data:image/png;base64,iVBORw0KGgo="}],
            },
        )
        assert r_img.status_code == 400
        assert "不支持图片/视觉输入" in r_img.json()["detail"]
