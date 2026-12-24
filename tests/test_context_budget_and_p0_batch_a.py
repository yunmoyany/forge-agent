"""Batch A regression tests covering context/budget/compaction (#1-#5, #7) and P0 cancel/event bugs (#13-#14)."""

from __future__ import annotations

import asyncio
import json
from collections import OrderedDict
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from forge_agent.api.server import create_app
from forge_agent.cli import _ReplState, handle_repl_command
from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.context import SYSTEM_PROMPT, ContextManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import LLMResponse, ToolCall, resolve_session_compact_threshold
from forge_agent.core.loop import RunResult
from forge_agent.core.ratelimit import TenantRateLimiter
from forge_agent.core.recipes import RecipeSpec, RecipeStep, run_recipe
from forge_agent.core.repomap import _PARSE_CACHE, _parse_file_cached
from forge_agent.core.runtime_config import RuntimeLLMConfig
from forge_agent.core.subagent import ExplorerSubagent, WorkerSubagent, _prune_ephemeral_messages
from forge_agent.tools.registry import ToolContext
from forge_agent.eval.runner import EvalRunner
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore


class _MockLLM:
    def __init__(self, model: str, responses: list[LLMResponse] | None = None) -> None:
        self.model = model
        self.base_url = "https://mock.example/v1"
        self._responses = list(responses or [LLMResponse(content="ok", prompt_tokens=100, completion_tokens=20, model=model)])
        self.calls = 0

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        on_delta: Any = None,
        on_reasoning_delta: Any = None,
        on_stream_reset: Any = None,
    ) -> LLMResponse:
        idx = min(self.calls, len(self._responses) - 1)
        self.calls += 1
        return self._responses[idx]


@pytest.mark.asyncio
async def test_a1_dynamic_compaction_persists_across_settings_reload_and_full_stack_parity(tmp_path: Path):
    db_path = tmp_path / "forge.db"
    cfg_path = tmp_path / "llm_config.json"

    # 1. Save unrelated settings -> reload fresh Settings -> 1M model MUST stay at 512k (not poisoned to 64k)
    cfg1 = Settings(_env_file=None, forge_db_path=str(db_path))
    rc1 = RuntimeLLMConfig(cfg1, config_path=cfg_path)
    rc1.providers.create_provider(
        name="Mock1M",
        provider_type="custom",
        base_url="https://api.example.com/v1",
        api_key="sk-test-123456",
        models=["deepseek-v4.1-flash-1214"],
        default_model="deepseek-v4.1-flash-1214",
        is_default=True,
    )
    rc1.update_full_settings({"temperature": 0.25, "sandbox_mode": "local"})

    cfg2 = Settings(_env_file=None, forge_db_path=str(db_path))
    rc2 = RuntimeLLMConfig(cfg2, config_path=cfg_path)
    assert cfg2.forge_auto_compact_threshold is True
    assert "forge_compact_threshold_tokens" not in cfg2.model_fields_set
    assert resolve_session_compact_threshold(cfg2, "deepseek-v4.1-flash-1214") == 600_000
    assert rc2.to_full_settings_dict()["effective_compact_threshold_tokens"] == 600_000

    store = SessionStore(db_path)
    harness, _ = assemble_harness(
        cfg=cfg2,
        llm=_MockLLM("deepseek-v4.1-flash-1214"),
        sandbox=LocalSandbox(tmp_path),
        store=store,
        approvals=ApprovalManager(),
    )
    assert harness.context.compact_threshold_tokens == 600_000
    assert harness.context.auto_compact_threshold is True

    # 2. Legacy llm_config.json migration: 64000 keeps auto, customized value stays manual
    cfg_path.write_text(json.dumps({"compact_threshold_tokens": 64000}), encoding="utf-8")
    cfg_leg_default = Settings(_env_file=None, forge_db_path=str(db_path))
    RuntimeLLMConfig(cfg_leg_default, config_path=cfg_path)
    assert cfg_leg_default.forge_auto_compact_threshold is True
    assert resolve_session_compact_threshold(cfg_leg_default, "deepseek-v4.1-flash-1214") == 600_000

    cfg_path.write_text(json.dumps({"compact_threshold_tokens": 95000}), encoding="utf-8")
    cfg_leg_custom = Settings(_env_file=None, forge_db_path=str(db_path))
    RuntimeLLMConfig(cfg_leg_custom, config_path=cfg_path)
    assert cfg_leg_custom.forge_auto_compact_threshold is False
    assert resolve_session_compact_threshold(cfg_leg_custom, "deepseek-v4.1-flash-1214") == 95_000

    # 3. API endpoints (full detail, light detail, context-breakdown, settings caps) + CLI /context parity
    cfg_path.unlink()
    app = create_app(Settings(_env_file=None, forge_db_path=str(db_path)))
    with TestClient(app) as client:
        sess_res = client.post(
            "/api/sessions",
            json={"workspace": str(tmp_path), "model": "deepseek-v4.1-flash-1214"},
        )
        assert sess_res.status_code == 200
        sid = sess_res.json()["session"]["id"]

        # Append messages + an LLM trace so light=1 has a realistic baseline
        store.append_message(sid, "user", "请帮我分析上下文压缩阈值的问题")
        store.add_trace(
            session_id=sid,
            run_id="r1",
            step=1,
            kind="llm",
            name="deepseek-v4.1-flash-1214",
            status="ok",
            prompt_tokens=12_000,
            completion_tokens=200,
        )

        full_detail = client.get(f"/api/sessions/{sid}").json()
        light_detail = client.get(f"/api/sessions/{sid}?light=1").json()
        breakdown = client.get(f"/api/sessions/{sid}/context-breakdown").json()

        assert full_detail["stats"]["compact_threshold_tokens"] == 600_000
        assert light_detail["stats"]["compact_threshold_tokens"] == 600_000
        assert breakdown["compact_threshold_tokens"] == 600_000
        # light=1 must include SYSTEM_PROMPT / observed LLM prompt_tokens and never collapse to ~10 tokens
        assert light_detail["stats"]["context_tokens_est"] >= 12_000

        # Raised caps: 800k compact threshold, 0 (unlimited) or 3M max_token_budget, 200 max_steps, 120k tool chars, 60 subagent steps
        upd = client.post(
            "/api/config/settings",
            json={
                "auto_compact_threshold": False,
                "compact_threshold_tokens": 800_000,
                "max_token_budget": 3_000_000,
                "max_steps": 200,
                "tool_output_max_chars": 120_000,
                "subagent_max_steps": 60,
            },
        )
        assert upd.status_code == 200
        assert upd.json()["compact_threshold_tokens"] == 800_000
        assert upd.json()["max_token_budget"] == 3_000_000
        assert upd.json()["max_steps"] == 200
        assert upd.json()["tool_output_max_chars"] == 120_000
        assert upd.json()["subagent_max_steps"] == 60
        assert upd.json()["auto_compact_threshold"] is False
        upd_unlim = client.post("/api/config/settings", json={"max_token_budget": 0})
        assert upd_unlim.status_code == 200
        assert upd_unlim.json()["max_token_budget"] == 0

    # CLI /context defaults dynamically when compact_threshold is not overridden
    repl_state = _ReplState(session_id=sid, mode="code", workspace=tmp_path)
    _, out = await handle_repl_command(
        "/context",
        state=repl_state,
        store=store,
        provider="openai",
        model="deepseek-v4.1-flash-1214",
        sandbox_mode="local",
    )
    assert "/ 600000 tok" in out


@pytest.mark.asyncio
async def test_a2_subagent_defaults_budget_scaling_and_worker_stuck_detector(tmp_path: Path):
    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "forge.db"))
    assert cfg.forge_max_steps == 50
    assert cfg.forge_max_token_budget == 5_000_000
    assert cfg.forge_tool_output_max_chars == 30_000
    assert cfg.forge_subagent_max_steps == 15
    assert cfg.forge_tenant_tpm_limit == 2_000_000

    sandbox = LocalSandbox(tmp_path)
    exp = ExplorerSubagent(_MockLLM("deepseek-v4"), sandbox)
    wrk = WorkerSubagent(_MockLLM("deepseek-v4"), sandbox)
    assert exp.max_steps == 15
    assert exp.max_token_budget is None
    assert exp.context.tool_output_max_chars == 30_000
    assert exp.context.compact_threshold_tokens == 600_000
    assert wrk.max_steps == 25
    assert wrk.max_token_budget is None
    assert wrk.context.tool_output_max_chars == 30_000
    assert wrk.context.compact_threshold_tokens == 600_000

    # Subagents do NOT artificially stop at 240k+ cumulative tokens when max_token_budget=None,
    # and DO respect parent.budget_exhausted() when parent budget runs out.
    (tmp_path / "a.txt").write_text("hello", encoding="utf-8")
    heavy_step = LLMResponse(
        content="",
        tool_calls=[ToolCall(id="tc_big", name="read_file", arguments={"path": "a.txt"})],
        prompt_tokens=300_000,
        completion_tokens=1_000,
        model="deepseek-v4",
    )
    done_step = LLMResponse(content="finished after 600k cumulative", prompt_tokens=300_000, completion_tokens=500, model="deepseek-v4")
    exp_high = ExplorerSubagent(_MockLLM("deepseek-v4", responses=[heavy_step, done_step]), sandbox)
    res_high = await exp_high.explore("inspect heavy repo")
    assert res_high.total_tokens == 601_500
    assert "finished after 600k" in res_high.report

    parent_hit = {"exhausted": False}
    pctx = ToolContext(
        workspace_root=tmp_path,
        sandbox=sandbox,
        session_id="s1",
        run_id="r1",
        budget_exhausted=lambda: parent_hit["exhausted"],
    )
    parent_hit["exhausted"] = True
    exp_parent_stop = ExplorerSubagent(_MockLLM("deepseek-v4", responses=[done_step]), sandbox)
    res_pstop = await exp_parent_stop.explore("blocked by parent", parent_ctx=pctx)
    assert res_pstop.steps == 0 and "budget" in res_pstop.report.lower()

    # ExplorerSubagent catches repeated identical read calls via StuckDetector and halts before max_steps
    repeat_call = LLMResponse(
        content="",
        tool_calls=[ToolCall(id="tc1", name="read_file", arguments={"path": "a.txt"})],
        prompt_tokens=200,
        completion_tokens=40,
        model="deepseek-v4",
    )
    exp_loop = ExplorerSubagent(_MockLLM("deepseek-v4", responses=[repeat_call] * 12), sandbox, max_steps=10, doom_loop_threshold=2)
    exp_res = await exp_loop.explore("Inspect a.txt repeatedly")
    assert exp_res.steps < 10
    assert "stuck" in exp_res.report.lower()

    # WorkerSubagent catches repeated identical tool calls via StuckDetector and halts before max_steps
    looping_llm = _MockLLM("deepseek-v4", responses=[repeat_call] * 12)
    worker = WorkerSubagent(looping_llm, sandbox, max_steps=10, doom_loop_threshold=2)
    res = await worker.execute_task("Inspect a.txt repeatedly")
    assert res.status == "stuck_halted"
    assert res.steps < 10
    assert "stuck" in res.report.lower()

    # Subagent ephemeral context pruning condenses stale tool outputs and collapses middle turns above threshold
    cm_small = ContextManager(compact_threshold_tokens=4_000)
    ephem: list[dict[str, Any]] = [
        {"role": "system", "content": "sys"},
        {"role": "system", "content": "ws"},
        {"role": "user", "content": "task"},
    ]
    for i in range(6):
        ephem.append({"role": "assistant", "content": f"step {i}", "tool_calls": [{"id": f"c{i}", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]})
        ephem.append({"role": "tool", "tool_call_id": f"c{i}", "name": "read_file", "content": ("line\n" * 600)})
    before_tok = cm_small.estimate_tokens(ephem)
    assert _prune_ephemeral_messages(ephem, cm_small, keep_recent=4) is True
    assert cm_small.estimate_tokens(ephem) < before_tok

    # AgentHarness max_token_budget=0 means unlimited cumulative tokens
    store = SessionStore(tmp_path / "unlim.db")
    sid = store.create_session(workspace=str(tmp_path), title="unlim", sandbox_mode="local", model="deepseek-v4")["id"]
    unlim_cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "unlim.db"), forge_max_token_budget=0)
    h_unlim, _ = assemble_harness(
        cfg=unlim_cfg,
        llm=_MockLLM("deepseek-v4", responses=[LLMResponse(content="done", prompt_tokens=10_000_000, completion_tokens=500, model="deepseek-v4")]),
        sandbox=sandbox,
        store=store,
        approvals=ApprovalManager(),
    )
    run_res = await h_unlim.run(sid, "huge prompt")
    assert run_res.status == "completed"
    assert run_res.total_tokens == 10_000_500


@pytest.mark.asyncio
async def test_a3_transcript_bound_cjk_tokens_always_rules_repomap_lru_and_failover_sync(tmp_path: Path):
    # 1. _transcript MUST stay strictly <= 12000 chars even when prefix >= 12000
    huge_snapshot = "S" * 13_500
    older = [
        {"seq": 1, "role": "user", "content": "first message"},
        {"seq": 2, "role": "assistant", "content": "A" * 5000},
        {"seq": 3, "role": "tool", "name": "read_file", "content": "B" * 5000},
    ]
    out_over = ContextManager._transcript(older, huge_snapshot)
    assert len(out_over) == 12_000
    out_exact = ContextManager._transcript(older, "X" * 11_980)
    assert len(out_exact) <= 12_000

    # 2. CJK-aware token estimation: ASCII stays ~len//4; Chinese is no longer 4x underestimated
    assert ContextManager.estimate_text_tokens("a" * 400) == 100
    assert ContextManager.estimate_text_tokens("中文" * 200) == 400

    # 3. inspect_context_breakdown includes always-on rules in workspace segment
    cm = ContextManager(compact_threshold_tokens=64_000)
    base_bd = cm.inspect_context_breakdown([], tmp_path, "local")
    rules_dir = tmp_path / ".forge" / "rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "strict.md").write_text(
        "---\ndescription: Always rule\nalways_apply: true\n---\n" + ("永远遵守严格代码规范。" * 40),
        encoding="utf-8",
    )
    cm2 = ContextManager(compact_threshold_tokens=64_000)
    with_rules_bd = cm2.inspect_context_breakdown([], tmp_path, "local")
    ws_before = next(s["tokens"] for s in base_bd["segments"] if s["id"] == "workspace")
    ws_after = next(s["tokens"] for s in with_rules_bd["segments"] if s["id"] == "workspace")
    assert ws_after > ws_before + 200

    # 4. repomap _PARSE_CACHE uses OrderedDict LRU eviction
    assert isinstance(_PARSE_CACHE, OrderedDict)
    _PARSE_CACHE.clear()
    f1 = tmp_path / "m1.py"
    f2 = tmp_path / "m2.py"
    f1.write_text("def foo():\n    return 1\n", encoding="utf-8")
    f2.write_text("def bar():\n    return 2\n", encoding="utf-8")
    _parse_file_cached(f1)
    _parse_file_cached(f2)
    # Touch f1 again so f2 becomes oldest
    _parse_file_cached(f1)
    keys = list(_PARSE_CACHE.keys())
    assert keys[-1][0] == str(f1.resolve())

    # 5. Failover model switch dynamically updates compact_threshold_tokens in AgentHarness.run
    store = SessionStore(tmp_path / "failover.db")
    sess = store.create_session(workspace=str(tmp_path), title="failover", sandbox_mode="local", model="deepseek-v4.1-flash-1214")
    failover_llm = _MockLLM(
        model="deepseek-v4.1-flash-1214",
        responses=[LLMResponse(content="fallback done", prompt_tokens=150, completion_tokens=30, model="deepseek-chat")],
    )
    harness, _ = assemble_harness(
        cfg=Settings(_env_file=None, forge_db_path=str(tmp_path / "failover.db")),
        llm=failover_llm,
        sandbox=LocalSandbox(tmp_path),
        store=store,
        approvals=ApprovalManager(),
    )
    assert harness.context.compact_threshold_tokens == 600_000
    await harness.run(session_id=sess["id"], user_input="hi")
    assert harness.context.compact_threshold_tokens == 108_800


def test_a4_a7_rate_limiter_live_updates_existing_buckets(tmp_path: Path):
    rl = TenantRateLimiter(rpm_limit=5, tpm_limit=2_000)
    ok, _, _ = rl.check_and_consume_request("t1", estimated_tokens=500)
    assert ok
    rl.record_token_usage("t1", 1_900)
    # Exhausted under 2,000 TPM
    ok2, _, msg = rl.check_and_consume_request("t1", estimated_tokens=1_000)
    assert not ok2 and "TPM" in msg

    # Live raise immediately unblocks existing tenant bucket
    rl.update_limits(tpm_limit=10_000)
    ok3, _, _ = rl.check_and_consume_request("t1", estimated_tokens=1_000)
    assert ok3

    # Live lower immediately clamps existing tenant bucket
    rl.update_limits(rpm_limit=2, tpm_limit=1_500)
    snap = rl.snapshot()["tenants"]["t1"]
    assert snap["rpm_limit"] == 2
    assert snap["rpm_remaining"] <= 2
    assert snap["tpm_limit"] == 1_500
    assert snap["tpm_remaining"] <= 1_500

    # Verify /api/config/settings applies live via update_limits
    app = create_app(Settings(_env_file=None, forge_db_path=str(tmp_path / "rl.db")))
    with TestClient(app) as client:
        r = client.post("/api/config/settings", json={"tenant_rpm_limit": 12, "tenant_tpm_limit": 2_500_000})
        assert r.status_code == 200
        q = client.get("/api/governance/quotas").json()
        assert q["defaults"]["rpm_limit"] == 12
        assert q["defaults"]["tpm_limit"] == 2_500_000


@pytest.mark.asyncio
async def test_a13_a14_eval_and_recipe_cancellation_plus_worker_event_payload(tmp_path: Path):
    # 1. EvalRunner._run_single propagates asyncio.CancelledError when harness.run returns status='cancelled'
    cfg = Settings(_env_file=None, forge_db_path=str(tmp_path / "eval.db"))
    rc = RuntimeLLMConfig(cfg, config_path=tmp_path / "llm_config.json")
    runner = EvalRunner(cfg, rc, eval_dir=tmp_path / "eval_runs")

    from forge_agent.eval.runner import EVAL_STRATEGIES
    from forge_agent.eval.tasks import BENCHMARK_TASKS

    cancelled_res = RunResult(
        run_id="r_cancel",
        session_id="s_cancel",
        status="cancelled",
        final_answer="Cancelled.",
        steps=1,
        total_tokens=10,
    )
    fake_harness = type("FakeHarness", (), {"tools": type("T", (), {"list_names": lambda self: []})(), "run": AsyncMock(return_value=cancelled_res)})()
    with patch.object(runner, "_build_strategy_harness", return_value=fake_harness):
        with patch.object(rc, "build_client", return_value=_MockLLM("deepseek-v4")):
            with pytest.raises(asyncio.CancelledError):
                await runner._run_single(
                    BENCHMARK_TASKS[0],
                    EVAL_STRATEGIES["baseline_react"],
                    "openai",
                    "deepseek-v4",
                    "local",
                    task_timeout_sec=60.0,
                )

    # 2. run_recipe aborts immediately with CancelledError when a step returns status='cancelled'
    recipe = RecipeSpec(
        name="cancel-test",
        description="test",
        steps=[RecipeStep(id="s1", prompt="step 1"), RecipeStep(id="s2", prompt="step 2")],
    )
    store = SessionStore(tmp_path / "recipe.db")
    with patch("forge_agent.core.recipes.assemble_harness", return_value=(fake_harness, None)):
        with pytest.raises(asyncio.CancelledError):
            await run_recipe(
                recipe,
                params={},
                cfg=cfg,
                llm=_MockLLM("deepseek-v4"),
                sandbox=LocalSandbox(tmp_path),
                store=store,
            )

    # 3. Server _worker failure handler uses valid AgentEvent(payload=...) and records progress cleanly
    app = create_app(Settings(_env_file=None, forge_db_path=str(tmp_path / "srv.db")))
    with TestClient(app) as client:
        # Configure a dummy provider so /run starts
        prov_res = client.post(
            "/api/providers",
            json={
                "name": "FailMock",
                "providerType": "custom",
                "baseUrl": "https://api.example.com/v1",
                "apiKey": "sk-secret-abc1234567890",
                "models": ["deepseek-v4"],
                "defaultModel": "deepseek-v4",
                "isDefault": True,
            },
        )
        assert prov_res.status_code == 200
        sid = client.post("/api/sessions", json={"workspace": str(tmp_path), "model": "deepseek-v4"}).json()["session"]["id"]

        boom_harness = type(
            "BoomHarness",
            (),
            {"run": AsyncMock(side_effect=RuntimeError("boom with sk-secret-abc1234567890"))},
        )()
        with patch("forge_agent.api.server.assemble_harness", return_value=(boom_harness, None)):
            run_resp = client.post(f"/api/sessions/{sid}/runs", json={"prompt": "trigger failure"})
            assert run_resp.status_code == 200
            run_id = run_resp.json()["run_id"]
            # Stream SSE events until terminal run_failed event arrives cleanly (no TypeError on data=!)
            with client.stream("GET", f"/api/runs/{run_id}/events") as stream:
                raw_sse = "".join(stream.iter_text())
        assert "run_failed" in raw_sse
        assert "sk-secret-abc1234567890" not in raw_sse
        detail = client.get(f"/api/sessions/{sid}").json()
        assert detail["progress"]["phase"] == "run_failed"

        # 4. _eval_worker closes _EvalChannel cleanly in finally even if run_benchmark exits early without terminal event
        with patch.object(EvalRunner, "run_benchmark", new=AsyncMock(return_value=None)):
            ev_resp = client.post(
                "/api/eval/runs",
                json={"strategies": ["baseline_react"], "task_ids": ["t1_calculator_precedence"]},
            )
            assert ev_resp.status_code == 200
            eval_id = ev_resp.json()["eval_id"]
            with client.stream("GET", f"/api/eval/runs/{eval_id}/events") as ev_stream:
                _ = "".join(ev_stream.iter_text())
