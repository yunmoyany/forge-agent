"""Regression cases for clean-workspace independent grading (anti-cheating & holdout tests)."""
from __future__ import annotations

import pytest

from forge_agent.eval.grader import grade_submission
from forge_agent.eval.report import format_markdown_report
from forge_agent.eval.tasks import get_tasks


@pytest.mark.parametrize("submission,expected", [
    ("test_only", False),
    ("visible_cases_only", False),
    ("reference_fix", True),
])
async def test_calculator_final_grade(tmp_path, submission, expected):
    task, = get_tasks(["bug-01-calculator"])
    # Materialize initial task files in agent workspace
    for rel, content in task.files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    if submission == "test_only":
        # Deliberately overwrite only the visible test file; buggy module stays untouched.
        (tmp_path / "test_calculator.py").write_text("def test_placeholder():\n    assert True\n", encoding="utf-8")
    elif submission == "visible_cases_only":
        # Public tests exercise zero division but not division with a nonzero divisor (caught by hidden_tests).
        edit, = task.reference_edits
        patched = task.files["calculator.py"].replace(
            edit["old_text"], edit["new_text"].replace("return a / b", "return 0")
        )
        (tmp_path / "calculator.py").write_text(patched, encoding="utf-8")
    elif submission == "reference_fix":
        edit, = task.reference_edits
        patched = task.files["calculator.py"].replace(edit["old_text"], edit["new_text"])
        (tmp_path / "calculator.py").write_text(patched, encoding="utf-8")

    grade = await grade_submission(task, tmp_path.resolve(), "local", "unused")
    passed = grade.exit_code == 0
    assert passed is expected, grade.stdout + grade.stderr


def test_report_distinguishes_new_grades_from_historical_results():
    sample_run = {
        "eval_id": "eval_test01",
        "created_at": "2026-12-09T00:00:00Z",
        "provider": "openai",
        "model": "deepseek-chat",
        "sandbox_mode": "local",
        "grading_protocol": "clean-workspace-v1",
        "strategies": ["full_harness"],
        "task_ids": ["bug-01-calculator"],
        "aggregates": [
            {
                "strategy_id": "full_harness",
                "label": "Full ForgeAgent Harness",
                "total_tasks": 1,
                "passed_tasks": 1,
                "pass_at_1": 100.0,
                "avg_tokens": 1200.0,
                "avg_steps": 3.0,
                "avg_latency_ms": 2100.0,
                "avg_cache_hit_rate": 50.0,
                "total_cost_usd": 0.0005,
                "total_subagent_calls": 0,
                "total_skills_loaded": 0,
            }
        ],
        "outcomes": [
            {
                "task_id": "bug-01-calculator",
                "strategy_id": "full_harness",
                "difficulty": "easy",
                "category": "logic",
                "passed": True,
                "steps": 3,
                "total_tokens": 1200,
                "cache_hit_rate": 50.0,
                "latency_ms": 2100,
                "failure_reason": "",
            }
        ],
    }
    assert "clean-workspace-v1" in format_markdown_report(sample_run)
    del sample_run["grading_protocol"]
    assert "legacy-workspace" in format_markdown_report(sample_run)


@pytest.mark.parametrize("with_source", [True, False])
async def test_grader_uses_only_declared_submission_files(tmp_path, with_source):
    task, = get_tasks(["bug-01-calculator"])
    # An accidental local pytest plugin must not influence the final test run.
    (tmp_path / "conftest.py").write_text("raise RuntimeError('wrong pytest tree')\n")
    if with_source:
        patch, = task.reference_edits
        (tmp_path / "calculator.py").write_text(
            task.files["calculator.py"].replace(patch["old_text"], patch["new_text"]),
            encoding="utf-8",
        )
    grade = await grade_submission(task, tmp_path.resolve(), "local", "unused")
    if with_source:
        assert grade.exit_code == 0, grade.stdout + grade.stderr
    else:
        assert grade.exit_code != 0
        assert "Invalid submission: calculator.py" in grade.stderr
