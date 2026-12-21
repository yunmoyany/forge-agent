"""Paired tasks, independent grading and repeatable study metadata."""

from unittest.mock import Mock

import pytest

from forge_agent.config import Settings
from forge_agent.eval.grader import grade_submission
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner, TaskRunOutcome
from forge_agent.eval.tasks import get_tasks
from forge_agent.storage.store import SessionStore

PAIR = ["bug-17-invoice-core", "bug-18-invoice-adapter"]


async def test_threshold_pair_exercises_gate_and_starts_broken(tmp_path):
    db = tmp_path / "eval.db"
    runner = EvalRunner(Settings(forge_db_path=str(db)))
    store = SessionStore(db)
    tasks = get_tasks(PAIR)
    assert len(tasks) == 2
    assert set(tasks[1].files) - set(tasks[0].files) == {"billing/adapter.py"}
    for index, task in enumerate(tasks):
        ws = tmp_path / task.id
        for rel, body in task.files.items():
            path = ws / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        assert len(task.files) == 8 + index
        harness = runner._build_strategy_harness(EVAL_STRATEGIES["adaptive_harness"], Mock(), ws, "local", store)
        assert ("delegate_explore" in harness.tools.list_names()) == bool(index)
        grade = await grade_submission(task, ws, "local", "unused")
        assert grade.exit_code == 1 and "AssertionError" in grade.stdout


async def test_repeated_eval_rotates_and_keeps_each_observation(tmp_path, monkeypatch):
    llm_config = Mock()
    llm_config.resolve_credentials.return_value = {"provider_id": "offline", "model": "stub"}
    runner = EvalRunner(Settings(forge_db_path=str(tmp_path / "a.db")), llm_config)
    order = []

    async def run_one(task, strategy, **kwargs):
        order.append(strategy.id)
        passed = len(order) != 1
        return TaskRunOutcome(task.id, task.title, task.category, task.difficulty, strategy.id,
                              passed, "completed", 1, 10, 50, 0, 0, 0, int(not passed))

    monkeypatch.setattr(runner, "_run_single", run_one)
    a, b = "compact_guided", "full_harness"
    summary = await runner.run_benchmark(strategy_ids=[a, b], task_ids=PAIR[:1], trials=2)
    assert order == [a, b, b, a]
    assert [o.trial for o in summary.outcomes] == [1, 1, 2, 2]
    assert summary.aggregates[0].pass_at_1 == 50
    assert summary.aggregates[0].always_passed_tasks == 0
    assert summary.aggregates[1].always_passed_tasks == 1
    saved = runner.get_run(summary.eval_id)
    assert saved["experiment"]["order"] == order
    assert len(saved["experiment"]["task_digests"][PAIR[0]]) == 64
    report = format_markdown_report(saved)
    assert "FAIL" in report and "PASS" in report and "每轮均通过 0/1" in report
    with pytest.raises(ValueError):
        await runner.run_benchmark(trials=0)
