"""Wave 4 regression suite covering M5, M6, T7 & T8 (Anthropic/Router/Providers/Eval/Recovery/Rules/UI)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from forge_agent.api.server import _MAX_MCP_PROMPT_CHARS, _bound_mcp_prompt
from forge_agent.config import Settings
from forge_agent.core.checkpoints import file_version
from forge_agent.core.hooks import HookEngine, SecurityPolicyHook
from forge_agent.core.llm import (
    LLMResponse,
    OpenAICompatibleClient,
    ToolCall,
    _rough_tokens,
    inject_anthropic_cache_control,
    inject_anthropic_tools_cache_control,
    parse_cache_usage,
)
from forge_agent.core.loop import AgentHarness, _MAX_TRACE_DIFF_CHARS
from forge_agent.core.providers import (
    ProviderStore,
    is_reasoning_only_temp_model,
    resolve_completions_url,
)
from forge_agent.core.recovery import _extract_tool_call_path, inspect_session_recovery
from forge_agent.core.router import ModelRouterClient, classify_llm_error
from forge_agent.core.rule_provenance import discover_subdir_instruction_files, resolve_effective_rules
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.eval.tasks import BENCHMARK_TASKS
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore
from forge_agent.tools.builtin import build_default_registry
from forge_agent.tools.registry import Tool, ToolExecutionResult


def test_m5_anthropic_cache_tools_short_sys0_and_no_tool_array():
    # Tools cache control adds breakpoint on last tool without mutating caller's list
    orig_tools = [
        {"type": "function", "function": {"name": "a", "parameters": {}}},
        {"type": "function", "function": {"name": "b", "parameters": {}}},
    ]
    cached_tools = inject_anthropic_tools_cache_control(orig_tools)
    assert "cache_control" not in orig_tools[-1]
    assert cached_tools[-1]["cache_control"] == {"type": "ephemeral"}
    assert "cache_control" not in cached_tools[0]

    # When sys0 is short (<3600) and sys0+sys1 >= 3600, skip wasting breakpoint on sys0 and mark sys1
    msgs = [
        {"role": "system", "content": "Short system prompt"},
        {"role": "system", "content": "W" * 4000},
        {"role": "user", "content": "Hello"},
        {"role": "assistant", "content": "Running tool"},
        {"role": "tool", "tool_call_id": "tc1", "content": "plain tool text"},
    ]
    out = inject_anthropic_cache_control(msgs)
    assert isinstance(out[0]["content"], str)  # skipped short sys0
    assert out[1]["content"][0]["cache_control"] == {"type": "ephemeral"}
    assert out[3]["content"][0]["cache_control"] == {"type": "ephemeral"}
    assert isinstance(out[4]["content"], str)  # role="tool" NEVER converted to array!


def test_m5_parse_cache_usage_max_across_fields_and_cjk_rough_tokens():
    # A 0 in prompt_tokens_details.cached_tokens must NOT mask real hits in another field
    usage = SimpleNamespace(
        prompt_tokens=3000,
        completion_tokens=100,
        prompt_tokens_details=SimpleNamespace(cached_tokens=0),
        input_tokens_details=SimpleNamespace(cached_tokens=1800),
        cached_tokens=500,
        cached_content_token_count=None,
    )
    prompt_t, out_t, hits, reported = parse_cache_usage(usage)
    assert prompt_t == 3000 and out_t == 100
    assert hits == 1800
    assert reported is True

    # Gemini cached_content_token_count & top-level cached_tokens
    _, _, hits_g, rep_g = parse_cache_usage(SimpleNamespace(prompt_tokens=5000, cached_content_token_count=4200))
    assert hits_g == 4200 and rep_g is True
    _, _, hits_k, rep_k = parse_cache_usage(SimpleNamespace(prompt_tokens=5000, cached_tokens=3100))
    assert hits_k == 3100 and rep_k is True

    # CJK-aware rough token estimator counts Chinese densely (~1.5 chars/token vs 4 for ASCII)
    ascii_tok = _rough_tokens("a" * 300)
    cjk_tok = _rough_tokens("中" * 300)
    assert cjk_tok > ascii_tok * 2


def test_m5_m6_providers_url_gpt5_ready_precedence_and_env_fallthrough(tmp_path: Path):
    # gpt-5 reasoning temp model detection
    assert is_reasoning_only_temp_model("gpt-5") is True
    assert is_reasoning_only_temp_model("gpt-5-mini") is True
    assert is_reasoning_only_temp_model("openai/gpt-5.1") is True
    assert is_reasoning_only_temp_model("gpt-4o") is False

    # Versioned non-/v1 base URLs strip leading /v1 from default /v1/chat/completions
    assert (
        resolve_completions_url("https://open.bigmodel.cn/api/paas/v4", "/v1/chat/completions")
        == "https://open.bigmodel.cn/api/paas/v4/chat/completions"
    )
    assert (
        resolve_completions_url("https://generativelanguage.googleapis.com/v1beta/openai", "/v1/chat/completions")
        == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    )
    assert (
        resolve_completions_url("https://ark.cn-beijing.volces.com/api/v3", "/v1/chat/completions")
        == "https://ark.cn-beijing.volces.com/api/v3/chat/completions"
    )
    assert (
        resolve_completions_url("https://qianfan.baidubce.com/v2", "/v1/chat/completions")
        == "https://qianfan.baidubce.com/v2/chat/completions"
    )
    # Unversioned host keeps /v1/chat/completions
    assert (
        resolve_completions_url("https://api.example.com", "/v1/chat/completions")
        == "https://api.example.com/v1/chat/completions"
    )

    # ProviderStore prioritizes isReady=True over unready enabled providers
    db_path = tmp_path / "test.db"
    pstore = ProviderStore(db_path)
    p_unready = pstore.create_provider(
        name="Unready",
        provider_type="custom",
        base_url="https://unready.example/v1",
        api_key="",
        models=["shared-model"],
        default_model="shared-model",
        enabled=True,
        is_default=True,
    )
    p_ready = pstore.create_provider(
        name="Ready",
        provider_type="custom",
        base_url="https://ready.example/v1",
        api_key="sk-real-key-123",
        models=["shared-model"],
        default_model="shared-model",
        enabled=True,
        is_default=False,
    )
    found = pstore.find_provider_for_model("shared-model")
    assert found is not None and found["id"] == p_ready["id"]

    # RuntimeLLMConfig falls through to working .env credentials if ONLY unready DB providers exist
    pstore.delete_provider(p_ready["id"])
    assert p_unready["isReady"] is False
    settings = Settings(
        _env_file=None,
        forge_db_path=str(db_path),
        openai_api_key="sk-working-env-key",
        openai_base_url="https://env.example/v1",
        forge_model="env-model",
    )
    rcm = RuntimeLLMConfig(settings, config_path=tmp_path / "llm_config.json", provider_store=pstore)
    creds = rcm.resolve_credentials()
    assert creds["api_key"] == "sk-working-env-key"
    assert creds["base_url"] == "https://env.example/v1"


@pytest.mark.asyncio
async def test_m5_llm_max_retries_zero_sticky_flags_and_router_classification():
    # AsyncOpenAI receives max_retries=0 to prevent 6x retry amplification
    with patch("forge_agent.core.llm.AsyncOpenAI") as mock_oai:
        client = OpenAICompatibleClient(
            api_key="sk-test",
            base_url="https://api.openai.com/v1",
            model="gpt-4o",
            max_tokens=4096,
        )
        assert mock_oai.call_args.kwargs.get("max_retries") == 0
        assert client._disable_stream_options is False
        assert client._disable_temperature is False
        assert client._disable_anthropic_cache is False

    # Router error classification & RFC 7231 Retry-After
    err_422 = RuntimeError("Unprocessable Entity")
    err_422.status_code = 422  # type: ignore[attr-defined]
    assert classify_llm_error(err_422)[0] == "non_retryable"

    err_400 = RuntimeError("Bad Request: invalid parameter foo")
    err_400.status_code = 400  # type: ignore[attr-defined]
    assert classify_llm_error(err_400)[0] == "non_retryable"

    err_overflow = RuntimeError("This model's maximum context length is 128000 tokens")
    err_overflow.status_code = 400  # type: ignore[attr-defined]
    assert classify_llm_error(err_overflow)[0] == "overflow"

    future_dt = datetime.now(timezone.utc) + timedelta(seconds=7)
    http_date = format_datetime(future_dt, usegmt=True)
    err_ra = RuntimeError("Rate limited")
    err_ra.response = SimpleNamespace(headers={"retry-after": http_date})  # type: ignore[attr-defined]
    cat_ra, parsed = classify_llm_error(err_ra)
    assert cat_ra == "retryable"
    assert parsed is not None and 2.0 <= parsed <= 10.0

    # Streamed failure without on_stream_reset records circuit failure before re-raising
    class _StreamFailClient:
        model = "m1"
        base_url = "https://x.test/v1"

        async def complete(self, messages, tools, on_delta=None, **kwargs):
            if on_delta:
                await on_delta("partial")
            raise RuntimeError("503 Service Unavailable")

    router = ModelRouterClient(
        primary=_StreamFailClient(),
        fallbacks=[],
        max_retries_per_provider=1,
        circuit_failure_threshold=1,
    )
    with pytest.raises(RuntimeError):
        await router.complete([], [], on_delta=AsyncMock(), on_stream_reset=None)
    assert router._consecutive_failures.get(0, 0) >= 1
    assert router.stats.circuit_trips >= 1


def test_t7_eval_strategies_dynamic_compaction_and_bug12_spill(tmp_path: Path):
    # baseline_react uses -1 disabled sentinel; adaptive_harness uses 0 dynamic; max_steps raised to 25
    assert EVAL_STRATEGIES["baseline_react"].compact_threshold_tokens == -1
    assert EVAL_STRATEGIES["adaptive_harness"].compact_threshold_tokens == 0
    assert EVAL_STRATEGIES["full_harness"].max_steps == 25

    cfg = Settings(
        _env_file=None,
        forge_db_path=str(tmp_path / "eval.db"),
        forge_model="deepseek-v4.1-flash-1214",
        forge_compact_threshold_tokens=24000,  # simulate legacy .env override
    )
    dummy_llm = SimpleNamespace(model="deepseek-v4.1-flash-1214", base_url="https://cloud.example/v1")
    store = SessionStore(tmp_path / "eval.db")
    runner = EvalRunner(cfg, eval_dir=tmp_path / "eval_runs")

    h_base = runner._build_strategy_harness(
        EVAL_STRATEGIES["baseline_react"], dummy_llm, tmp_path, "local", store, max_token_budget=0
    )
    assert h_base.context.compact_threshold_tokens == 10_000_000
    assert h_base.context.auto_compact_threshold is False
    assert h_base.max_token_budget == 0  # 0=unlimited honored!

    h_dyn = runner._build_strategy_harness(
        EVAL_STRATEGIES["adaptive_harness"], dummy_llm, tmp_path, "local", store, max_steps_override=9
    )
    assert h_dyn.context.auto_compact_threshold is True
    assert h_dyn.context.compact_threshold_tokens == 600_000
    assert h_dyn.max_steps == 9

    # bug-12-noisy-pipeline-spill exceeds 30k default spill threshold
    bug12 = next(t for t in BENCHMARK_TASKS if t.id == "bug-12-noisy-pipeline-spill")
    test_src = bug12.files["test_pipeline.py"]
    assert "range(400)" in test_src


@pytest.mark.asyncio
async def test_t8_recovery_synthetic_user_apply_patch_r3_diff_cap_rules_cache_and_mcp_bound(tmp_path: Path):
    # 1. _bound_mcp_prompt caps oversized remote prompts at 32,768 chars
    huge_prompt = "P" * (_MAX_MCP_PROMPT_CHARS + 5000)
    bounded = _bound_mcp_prompt(huge_prompt)
    assert len(bounded) < _MAX_MCP_PROMPT_CHARS + 128
    assert "MCP prompt truncated at 32,768 chars" in bounded

    # 2. recovery.py extracts apply_patch path & skips synthetic harness user messages
    patch_str = "*** Begin Patch\n*** Update File: src/billing.py\n@@\n-a=1\n+a=2\n*** End Patch\n"
    assert _extract_tool_call_path("apply_patch", {"patch": patch_str}) == "src/billing.py"

    store = SessionStore(tmp_path / "sess.db")
    sid = store.create_session(workspace=str(tmp_path), title="t8", model="gpt-4o")["id"]
    store.begin_run(sid, "run_1", "Fix billing bug")
    store.append_message(sid, "user", "Fix billing bug")
    store.append_message(
        sid,
        "assistant",
        "",
        tool_calls=[
            {
                "id": "tc_ap",
                "type": "function",
                "function": {
                    "name": "apply_patch",
                    "arguments": f'{{"patch": "{patch_str.replace(chr(10), chr(92) + "n")}"}}',
                },
            }
        ],
    )
    # Synthetic user injection after interrupted tool call must NOT hijack turn_start!
    store.append_message(sid, "user", "[Stuck Guard] try another approach", name="stuck_guard")
    snap = inspect_session_recovery(store, sid, tmp_path)
    assert snap is not None and snap["interrupted"] is True
    assert any(
        t["tool"] == "apply_patch" and t["target"] == "src/billing.py"
        for t in snap["uncertain_actions"]
    )

    # 3. loop.py: R3 edit_file old_text/new_text duplicate guard + 32KB diff cap + cached subdir discovery
    ws = tmp_path / "ws"
    (ws / "sub").mkdir(parents=True)
    (ws / "sub" / "FORGE.md").write_text("Sub rule", encoding="utf-8")
    (ws / "app.py").write_text("VALUE = 2\n", encoding="utf-8")  # already has new_text!

    orig_meta: dict = {"diff": "+" * (_MAX_TRACE_DIFF_CHARS + 10_000)}

    async def _big_diff_handler(args, ctx):
        return ToolExecutionResult(output="ok", metadata=orig_meta)

    reg = build_default_registry()
    reg.register(
        Tool(
            name="big_diff_tool",
            description="Returns huge diff metadata",
            parameters={"type": "object", "properties": {}},
            handler=_big_diff_handler,
            read_only=True,
        )
    )

    class _ScriptLLM:
        model = "gpt-4o"

        def __init__(self):
            self.calls = 0

        async def complete(self, messages, tools, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(
                    "",
                    tool_calls=[
                        ToolCall(
                            id="tc1",
                            name="edit_file",
                            arguments={"path": "app.py", "old_text": "VALUE = 1", "new_text": "VALUE = 2"},
                        )
                    ],
                )
            if self.calls == 2:
                return LLMResponse(
                    "",
                    tool_calls=[ToolCall(id="tc2", name="big_diff_tool", arguments={})],
                )
            return LLMResponse("all done")

    sid2 = store.create_session(workspace=str(ws), title="loop_t8", model="gpt-4o")["id"]
    # Simulate interrupted recovery with checkpoint on app.py so R3 duplicate-write guard activates
    store.begin_run(sid2, "prev_run", "Update VALUE")
    store.append_message(sid2, "user", "Update VALUE")
    store.append_message(
        sid2,
        "assistant",
        "",
        tool_calls=[
            {
                "id": "prev_tc",
                "type": "function",
                "function": {
                    "name": "edit_file",
                    "arguments": '{"path": "app.py", "old_text": "VALUE = 1", "new_text": "VALUE = 2"}',
                },
            }
        ],
    )
    store.record_file_checkpoint(
        session_id=sid2,
        run_id="prev_run",
        step=1,
        tool_name="edit_file",
        rel_path="app.py",
        existed=True,
        before_content="VALUE = 1\n",
        after_version=file_version(ws, "app.py"),
    )

    walk_count = 0
    orig_discover = discover_subdir_instruction_files

    def _counted_discover(root: Path):
        nonlocal walk_count
        walk_count += 1
        return orig_discover(root)

    hooks = HookEngine(
        [
            SecurityPolicyHook(
                require_approval_for_edits=False,
                read_only_tools=reg.read_only_names(),
                permission_mode="turbo",
            )
        ]
    )
    events = []

    async def _on_ev(ev):
        events.append(ev)

    with patch("forge_agent.core.loop.discover_subdir_instruction_files", side_effect=_counted_discover):
        harness = AgentHarness(_ScriptLLM(), reg, LocalSandbox(ws), store, hooks=hooks)
        res = await harness.run(sid2, "continue", on_event=_on_ev)
        assert res.status == "completed"

    # Discovered subdir rules only walked ONCE across a 3-step run (no instruction files modified)!
    assert walk_count == 1
    # Duplicate edit_file using old_text/new_text was safely prevented by R3!
    traces = store.get_traces(sid2)
    assert any(t["name"] == "edit_file" and t["metadata"].get("duplicate_write_prevented") for t in traces)
    # Huge diff metadata truncated in both persisted trace and SSE event without mutating orig_meta!
    assert len(orig_meta["diff"]) == _MAX_TRACE_DIFF_CHARS + 10_000
    assert "diff_truncated" not in orig_meta
    big_trace = next(t for t in traces if t["name"] == "big_diff_tool")
    assert big_trace["metadata"].get("diff_truncated") is True
    assert len(big_trace["metadata"]["diff"]) <= _MAX_TRACE_DIFF_CHARS + 64
    big_ev = next(e for e in events if e.payload.get("name") == "big_diff_tool" and e.type.value == "tool_result")
    assert big_ev.payload["metadata"].get("diff_truncated") is True

    # 4. rule_provenance.py preserves default truncation caps (max_project_chars=12000)
    (ws / "FORGE.md").write_text("P" * 12500, encoding="utf-8")
    r = resolve_effective_rules(ws)
    proj = next(e for e in r.entries if e.id == "project:FORGE.md")
    assert proj.status == "truncated"
    assert proj.included_chars <= 12000
