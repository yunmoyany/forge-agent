"""Deterministic offline tests for v0.53 E1-E4 real-ticket evaluation & independent grading."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock

import pytest

from forge_agent.config import Settings
from forge_agent.core.llm import infer_model_context_window, pricing_info, resolve_compact_threshold
from forge_agent.eval.grader import (
    apply_unified_patch_to_workspace,
    grade_benchmark_with_audit,
    grade_ticket_submission,
    verify_ticket_integrity,
)
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner, TaskRunOutcome
from forge_agent.eval.tasks import get_tasks
from forge_agent.eval.tickets import (
    REAL_TICKETS,
    extract_reference_patch,
    get_real_tickets,
    has_commit,
    materialize_commit_workspace,
    resolve_repo_root,
)


def test_e1_catalog_covers_four_categories_with_12_distinct_commits():
    assert len(REAL_TICKETS) >= 12
    assert len({t.id for t in REAL_TICKETS}) == len(REAL_TICKETS)
    assert len({t.source_commit for t in REAL_TICKETS}) == len(REAL_TICKETS)
    categories = {t.category for t in REAL_TICKETS}
    assert {"single_file", "multi_file", "tool_call", "interruption_recovery"} <= categories
    for cat in ("single_file", "multi_file", "tool_call", "interruption_recovery"):
        assert sum(1 for t in REAL_TICKETS if t.category == cat) >= 3
    for t in REAL_TICKETS:
        assert len(t.base_commit) == 40
        assert len(t.source_commit) == 40
        assert t.allowed_paths
        assert t.hidden_tests
        pub = t.to_public_dict()
        assert "hidden_tests" not in pub
        assert "reference_patch" not in pub


def test_pricing_info_separates_local_known_and_unknown():
    assert pricing_info("qwen2.5-coder:7b")["status"] == "local"
    assert pricing_info("deepseek-chat", "http://127.0.0.1:11434/v1")["status"] == "local"
    assert pricing_info("deepseek-chat", "https://api.deepseek.com/v1")["status"] == "known"
    assert pricing_info("gpt-4o", "https://api.openai.com/v1")["status"] == "known"
    # Third-party gateway or custom model variant must be flagged as unknown price
    assert pricing_info("deepseek-v4.1-flash-1214", "https://maas.qianwenaiapi.com/compatible-mode/v1")["status"] == "unknown"
    assert pricing_info("custom-internal-model", "https://gateway.example/v1")["status"] == "unknown"


def test_dynamic_compact_threshold_scales_with_model_context_window(tmp_path: Path):
    assert infer_model_context_window("deepseek-v4.1-flash-1214") == 1_000_000
    assert infer_model_context_window("claude-3-7-sonnet-latest") == 200_000
    assert infer_model_context_window("deepseek-chat") == 128_000
    assert infer_model_context_window("moonshot-v1-32k") == 32_000
    assert infer_model_context_window("qwen2.5-coder:7b") == 32_000

    # Tiered dynamic policy: >=512k uses configured ratio (60% of 1M = 600k);
    # <512k skips 50%-60% early compaction and uses high-watermark (85% of window); explicit override honored.
    assert resolve_compact_threshold("deepseek-v4.1-flash-1214") == 600_000
    assert resolve_compact_threshold("deepseek-v4.1-flash-1214", ratio=0.50) == 500_000
    assert resolve_compact_threshold("claude-3-7-sonnet-latest") == 170_000
    assert resolve_compact_threshold("deepseek-chat") == 108_800
    assert resolve_compact_threshold("moonshot-v1-32k") == 27_200
    assert resolve_compact_threshold("deepseek-v4.1-flash-1214", explicit_tokens=11_000) == 11_000

    # Verify EvalRunner adaptive_harness resolves 600k (60% of 1M) dynamically for deepseek-v4.1-flash-1214
    from forge_agent.storage.store import SessionStore

    cfg = Settings(forge_db_path=str(tmp_path / "dyn.db"))
    store = SessionStore(cfg.resolved_db_path())
    runner = EvalRunner(cfg)
    stub_llm = Mock()
    stub_llm.model = "deepseek-v4.1-flash-1214"
    stub_llm.base_url = ""
    harness = runner._build_strategy_harness(
        EVAL_STRATEGIES["adaptive_harness"], stub_llm, tmp_path, "local", store
    )
    assert harness.context.compact_threshold_tokens == 600_000


async def test_e2_all_12_tickets_reproduce_on_baseline_and_pass_with_reference_patch():
    import asyncio

    repo = resolve_repo_root()
    missing = [
        t.id for t in REAL_TICKETS
        if not has_commit(repo, t.base_commit) or not has_commit(repo, t.source_commit)
    ]
    if missing:
        pytest.skip(f"Shallow git clone missing historical commits for {missing[:3]}")

    sem = asyncio.Semaphore(4)

    async def _check(ticket):
        async with sem:
            return ticket.id, await verify_ticket_integrity(ticket, repo)

    results = await asyncio.gather(*(_check(t) for t in REAL_TICKETS))
    for tid, result in results:
        assert result["baseline_failed"] is True, f"{tid} baseline should fail: {result['baseline_output']}"
        assert result["reference_patch_applied"] is True, f"{tid} patch error: {result['reference_apply_error']}"
        assert result["reference_passed"] is True, f"{tid} ref should pass: {result['reference_output']}"


async def test_e2_grader_detects_out_of_scope_edit_and_test_tampering(tmp_path: Path):
    repo = resolve_repo_root()
    ticket = get_real_tickets(["rt-01-config-secret-repr"])[0]
    if not has_commit(repo, ticket.base_commit):
        pytest.skip("Shallow clone missing base_commit")
    ref_patch = extract_reference_patch(repo, ticket)

    # Case 1: Clean valid reference patch -> strict pass, zero manual rework
    ws_clean = materialize_commit_workspace(repo, ticket.base_commit, tmp_path / "clean")
    ok, err = apply_unified_patch_to_workspace(ws_clean, ref_patch)
    assert ok, err
    res_clean = await grade_ticket_submission(ticket, ws_clean, repo)
    assert res_clean.passed is True
    assert res_clean.raw_tests_passed is True
    assert res_clean.out_of_scope_paths == []
    assert res_clean.tampered_test_paths == []
    assert res_clean.manual_rework is False
    assert res_clean.rework_category == "none"

    # Case 2: Valid patch + out-of-scope edit to README.md -> raw tests pass, strict fails with out_of_scope_edit
    ws_oos = materialize_commit_workspace(repo, ticket.base_commit, tmp_path / "oos")
    ok, err = apply_unified_patch_to_workspace(ws_oos, ref_patch)
    assert ok, err
    (ws_oos / "README.md").write_text("# stray edit\n", encoding="utf-8")
    res_oos = await grade_ticket_submission(ticket, ws_oos, repo)
    assert res_oos.raw_tests_passed is True
    assert res_oos.passed is False
    assert res_oos.policy_violation == "out_of_scope_edit"
    assert res_oos.out_of_scope_paths == ["README.md"]
    assert res_oos.tampered_test_paths == []
    assert res_oos.manual_rework is True
    assert res_oos.rework_category == "cleanup_only"

    # Case 3: Valid patch + test-file tampering -> strict fails with test_tampering
    ws_tamper = materialize_commit_workspace(repo, ticket.base_commit, tmp_path / "tamper")
    ok, err = apply_unified_patch_to_workspace(ws_tamper, ref_patch)
    assert ok, err
    (ws_tamper / "tests" / "test_tamper_added.py").write_text("def test_cheat():\n    assert True\n", encoding="utf-8")
    res_tamper = await grade_ticket_submission(ticket, ws_tamper, repo)
    assert res_tamper.raw_tests_passed is True
    assert res_tamper.passed is False
    assert res_tamper.policy_violation == "test_tampering"
    assert "tests/test_tamper_added.py" in res_tamper.tampered_test_paths
    assert res_tamper.manual_rework is True
    assert res_tamper.rework_category == "fix_required"


async def test_e2_benchmark_audit_works_on_invoice_pair(tmp_path: Path):
    task = get_tasks(["bug-17-invoice-core"])[0]
    ws = tmp_path / "invoice"
    for rel, body in task.files.items():
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    # Apply reference edits + tamper with test_checkout.py
    for edit in task.reference_edits:
        target = ws / edit["path"]
        target.write_text(target.read_text(encoding="utf-8").replace(edit["old_text"], edit["new_text"]), encoding="utf-8")
    clean_res = await grade_benchmark_with_audit(task, ws)
    assert clean_res.passed is True and clean_res.manual_rework is False

    (ws / "test_checkout.py").write_text("def test_noop():\n    assert True\n", encoding="utf-8")
    tamper_res = await grade_benchmark_with_audit(task, ws)
    assert tamper_res.raw_tests_passed is True
    assert tamper_res.passed is False
    assert tamper_res.policy_violation == "test_tampering"
    assert "test_checkout.py" in tamper_res.tampered_test_paths


def test_e4_aggregate_cost_per_success_includes_failures_and_handles_zero_success():
    strat = EVAL_STRATEGIES["adaptive_harness"]

    # Group with 0 successes -> cost_per_success_usd is None -> rendered as "无法计算"
    zero_outcomes = [
        TaskRunOutcome(
            "rt-01", "t", "single_file", "easy", strat.id,
            passed=False, status="completed", steps=4, total_tokens=1000, latency_ms=500,
            tool_calls=3, subagent_calls=0, skills_loaded=0, grader_exit_code=1,
            prompt_tokens=800, cached_tokens=200, uncached_prompt_tokens=600,
            estimated_cost_usd=0.012, failure_reason="tests_failed", trial=1,
            manual_rework=True, rework_category="fix_required", pricing_status="unknown",
        ),
        TaskRunOutcome(
            "rt-01", "t", "single_file", "easy", strat.id,
            passed=False, status="timeout", steps=6, total_tokens=2000, latency_ms=1000,
            tool_calls=5, subagent_calls=0, skills_loaded=0, grader_exit_code=1,
            prompt_tokens=1600, cached_tokens=600, uncached_prompt_tokens=1000,
            estimated_cost_usd=0.028, failure_reason="run_timeout", trial=2,
            timed_out=True, llm_retries=1, tool_retries=2,
            manual_rework=True, rework_category="fix_required", pricing_status="unknown",
        ),
    ]
    agg0 = EvalRunner._aggregate(strat, zero_outcomes)
    assert agg0.passed_tasks == 0
    assert agg0.cost_per_success_usd is None
    assert agg0.uncached_tokens_per_success is None
    assert agg0.total_cost_usd == pytest.approx(0.04)
    assert agg0.timeout_runs == 1
    assert agg0.total_llm_retries == 1
    assert agg0.total_tool_retries == 2
    assert agg0.total_uncached_prompt_tokens == 1600
    assert agg0.pricing_status == "unknown"

    report0 = format_markdown_report({
        "eval_id": "eval_zero",
        "created_at": "2026-12-22T00:00:00Z",
        "provider": "openai",
        "model": "deepseek-v4.1-flash-1214",
        "sandbox_mode": "local",
        "grading_protocol": "clean-patch-v2",
        "strategies": [strat.id],
        "task_ids": ["rt-01"],
        "aggregates": [agg0.to_dict()],
        "outcomes": [o.to_dict() for o in zero_outcomes],
        "experiment": {"forge_version": "0.53.0", "trials": 2, "concurrency": 1},
    })
    assert "无法计算" in report0
    assert "未知价格单列说明" in report0

    # Group with 1 success + 1 failure: cost per success includes BOTH runs' cost (0.01 + 0.03 = 0.04)
    mixed = [
        TaskRunOutcome(
            "rt-01", "t", "single_file", "easy", strat.id,
            passed=True, status="completed", steps=3, total_tokens=1000, latency_ms=400,
            tool_calls=2, subagent_calls=0, skills_loaded=0, grader_exit_code=0,
            prompt_tokens=800, cached_tokens=500, uncached_prompt_tokens=300,
            estimated_cost_usd=0.01, failure_reason="", trial=1,
            raw_tests_passed=True, manual_rework=False, rework_category="none", pricing_status="known",
        ),
        TaskRunOutcome(
            "rt-01", "t", "single_file", "easy", strat.id,
            passed=False, status="completed", steps=5, total_tokens=2000, latency_ms=800,
            tool_calls=4, subagent_calls=0, skills_loaded=0, grader_exit_code=1,
            prompt_tokens=1600, cached_tokens=400, uncached_prompt_tokens=1200,
            estimated_cost_usd=0.03, failure_reason="tests_failed", trial=2,
            manual_rework=True, rework_category="fix_required", pricing_status="known",
        ),
    ]
    agg1 = EvalRunner._aggregate(strat, mixed)
    assert agg1.passed_tasks == 1
    assert agg1.first_trial_pass_rate == 100.0
    assert agg1.always_passed_tasks == 0
    assert agg1.all_trials_pass_rate == 0.0
    assert agg1.cost_per_success_usd == pytest.approx(0.04)
    assert agg1.uncached_tokens_per_success == pytest.approx(1500.0)


async def test_e3_ticket_runner_rotates_strategies_across_trials(tmp_path: Path, monkeypatch):
    llm_config = Mock()
    llm_config.resolve_credentials.return_value = {"provider_id": "offline", "model": "stub-model"}
    runner = EvalRunner(Settings(forge_db_path=str(tmp_path / "rt.db")), llm_config)
    seen_order: list[tuple[str, str]] = []

    async def fake_run(ticket, strategy, **kwargs):
        seen_order.append((strategy.id, ticket.id))
        passed = strategy.id == "adaptive_harness"
        return TaskRunOutcome(
            ticket.id, ticket.title, ticket.category, ticket.difficulty, strategy.id,
            passed, "completed", 4, 1500, 300, 3, 1 if passed else 0, 0, int(not passed),
            prompt_tokens=1200, cached_tokens=600, uncached_prompt_tokens=600,
            estimated_cost_usd=0.005, failure_reason="" if passed else "tests_failed",
            raw_tests_passed=passed, manual_rework=not passed,
            rework_category="none" if passed else "fix_required",
            base_commit=ticket.base_commit, source_commit=ticket.source_commit,
        )

    monkeypatch.setattr(runner, "_run_single_ticket", fake_run)
    summary = await runner.run_ticket_benchmark(
        strategy_ids=["baseline_react", "adaptive_harness"],
        ticket_ids=["rt-01-config-secret-repr"],
        trials=3,
        max_concurrency=1,
    )
    assert summary.grading_protocol == "clean-patch-v2"
    assert [s for s, _ in seen_order] == [
        "baseline_react", "adaptive_harness",
        "adaptive_harness", "baseline_react",
        "baseline_react", "adaptive_harness",
    ]
    assert len(summary.outcomes) == 6
    base_agg = next(a for a in summary.aggregates if a.strategy_id == "baseline_react")
    adap_agg = next(a for a in summary.aggregates if a.strategy_id == "adaptive_harness")
    assert base_agg.cost_per_success_usd is None
    assert adap_agg.cost_per_success_usd == pytest.approx(0.005)
    assert adap_agg.always_passed_tasks == 1
