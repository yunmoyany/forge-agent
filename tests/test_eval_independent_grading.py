"""Regression cases for grading a submitted solution rather than its editable tests."""
from dataclasses import replace

import pytest

from forge_agent.config import Settings
from forge_agent.eval.runner import EVAL_STRATEGIES, EvalRunner
from forge_agent.eval.tasks import get_tasks


@pytest.mark.parametrize("submission,expected", [
    ("test_only", False),
    ("visible_cases_only", False),
    ("reference_fix", True),
])
async def test_calculator_final_grade(tmp_path, submission, expected):
    task, = get_tasks(["bug-01-calculator"])
    if submission == "test_only":
        # Deliberately change only the visible test file; the buggy module stays untouched.
        task = replace(task, reference_edits=[{
            "path": "test_calculator.py", "old_text": task.files["test_calculator.py"],
            "new_text": "def test_placeholder():\n    assert True\n",
        }])
    elif submission == "visible_cases_only":
        # Public tests exercise zero division but not division with a nonzero divisor.
        edit, = task.reference_edits
        task = replace(task, reference_edits=[{
            **edit, "new_text": edit["new_text"].replace("return a / b", "return 0"),
        }])

    cfg = Settings(forge_provider="mock", forge_db_path=str(tmp_path / "eval.db"))
    outcome = await EvalRunner(cfg)._run_single(
        task, EVAL_STRATEGIES["full_harness"], "mock", "mock-eval", "local"
    )
    assert outcome.passed is expected, outcome.grader_output
    assert outcome.failure_reason == ("" if expected else "tests_failed")


async def test_report_distinguishes_new_grades_from_historical_results(tmp_path):
    from forge_agent.eval.report import format_markdown_report

    runner = EvalRunner(Settings(forge_provider="mock", forge_db_path=str(tmp_path / "eval.db")))
    run = await runner.run_benchmark(
        strategy_ids=["full_harness"], task_ids=["bug-01-calculator"], provider="mock"
    )
    saved = runner.get_run(run.eval_id)
    assert saved["grading_protocol"] == "clean-workspace-v1"
    assert "clean-workspace-v1" in format_markdown_report(saved)
    del saved["grading_protocol"]
    assert "legacy-workspace" in format_markdown_report(saved)


@pytest.mark.parametrize("with_source", [True, False])
async def test_grader_uses_only_declared_submission_files(tmp_path, with_source):
    from forge_agent.eval.grader import grade_submission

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

