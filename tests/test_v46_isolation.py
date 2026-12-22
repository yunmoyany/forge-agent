from unittest.mock import AsyncMock

from forge_agent.config import Settings
from forge_agent.core.approval import ApprovalManager
from forge_agent.core.factory import assemble_harness
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.subagent import ExplorerSubagent
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore


async def test_no_summary_request_after_budget(tmp_path):
    llm = AsyncMock()
    llm.model = "gpt-4o"
    llm.complete.return_value = LLMResponse("", [ToolCall("e", "glob_files", {"pattern": "*.py"})],
                                            prompt_tokens=100, model="gpt-4o")
    result = await ExplorerSubagent(llm, LocalSandbox(tmp_path), max_token_budget=100).explore("test")
    assert result.total_tokens == 100
    assert "budget" in result.report
    llm.complete.assert_awaited_once()
    await ExplorerSubagent(llm, LocalSandbox(tmp_path), max_token_budget=0).explore("test")
    llm.complete.assert_awaited_once()


def test_eval_ignores_personal_files(tmp_path, monkeypatch):
    memory = tmp_path / "profile.md"
    memory.write_text("SYNTHETIC-USER-MEMORY")
    monkeypatch.setenv("FORGE_GLOBAL_MEMORY_PATH", str(memory))
    personal = tmp_path / "skills" / "secret-skill"
    personal.mkdir(parents=True)
    (personal / "SKILL.md").write_text("---\nname: secret-skill\ndescription: private\n---\nsecret")
    cfg = Settings(forge_db_path=str(tmp_path / "test.db"))
    store = SessionStore(cfg.resolved_db_path())
    runner = EvalRunner(cfg)
    for strategy in EVAL_STRATEGIES.values():
        harness = runner._build_strategy_harness(strategy, AsyncMock(), tmp_path, "local", store)
        assert "SYNTHETIC-USER-MEMORY" not in str(harness.context.to_openai_messages([], tmp_path, "local"))
        assert not harness.tools.get("memory_write")
        assert "secret-skill" not in harness.context.skills_catalog


async def test_child_usage_survives_subsequent_failure(tmp_path):
    cfg = Settings(forge_db_path=str(tmp_path / "test.db"))
    store = SessionStore(cfg.resolved_db_path())
    sid = store.create_session(workspace=str(tmp_path))["id"]
    llm = AsyncMock()
    llm.model = "gpt-4o"
    llm.base_url = ""
    llm.complete.side_effect = [
        LLMResponse("", [ToolCall("start", "delegate_explore", {"task": "look"})], prompt_tokens=100),
        LLMResponse("", [ToolCall("find", "glob_files", {"pattern": "*.py"})],
                    prompt_tokens=1000, completion_tokens=100, cached_tokens=800),
        RuntimeError("interrupted request"),
        LLMResponse("report", prompt_tokens=100),
    ]
    harness, _ = assemble_harness(
        cfg=cfg, llm=llm, sandbox=LocalSandbox(tmp_path), store=store, approvals=ApprovalManager(),
        enable_explorer=True, adaptive_file_threshold=0, use_user_post_hooks=False, use_user_permissions=False,
    )
    result = await harness.run(sid, "look")
    assert llm.complete.await_count == 4
    for stats in (store.get_session_stats(sid), store.get_global_usage_summary()):
        assert stats["total_tokens"] == result.total_tokens == 1300
        assert stats["cached_tokens"] == result.cached_tokens == 800
        assert stats["estimated_cost_usd"] == result.estimated_cost_usd == 0.003
        assert stats["llm_calls"] == 3
        assert stats["by_model"][0]["tokens"] == 1300


def test_legacy_subagent_aggregate(tmp_path):
    store = SessionStore(tmp_path / "old.db")
    sid = store.create_session(workspace=str(tmp_path))["id"]
    store.add_trace(sid, "old", 1, "subagent", "delegate_explore", "ok",
                    prompt_tokens=40, completion_tokens=10,
                    metadata={"subagent_cached_tokens": 12, "subagent_cost_usd": 0.001})
    stats = store.get_global_usage_summary()
    assert stats["legacy_subagent_spans"] == 1
    assert stats["by_model"][0]["model"] == "legacy-subagent"
    assert stats["total_tokens"] == 50 and stats["cached_tokens"] == 12
    assert stats["estimated_cost_usd"] == 0.001


def test_child_latency_is_not_counted_twice(tmp_path):
    store = SessionStore(tmp_path / "test.db")
    sid = store.create_session(workspace=str(tmp_path))["id"]
    store.add_trace(sid, "run", 1, "llm", "gpt-4o", "ok", latency_ms=350, metadata={"subagent_id": "sub"})
    store.add_trace(sid, "run", 1, "subagent", "delegate_explore", "ok", latency_ms=400)
    assert store.get_session_stats(sid)["total_latency_ms"] == 400
