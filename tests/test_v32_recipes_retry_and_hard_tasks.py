"""ForgeAgent v0.32.0 tests:
- Recipe stage `verify_cmd` automatic self-heal retry loop (`max_retries`)
- Clean-workspace independent grading of new hard tasks:
  `bug-15-async-race-cache` (Python asyncio single-flight) & `bug-16-js-workflow-state` (multi-file JS)
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from forge_agent.config import Settings
from forge_agent.core.llm import LLMResponse, ToolCall
from forge_agent.core.recipes import parse_recipe_yaml, run_recipe
from forge_agent.eval.grader import grade_submission
from forge_agent.eval.tasks import get_tasks
from forge_agent.sandbox.local import LocalSandbox
from forge_agent.storage.store import SessionStore


@pytest.mark.asyncio
async def test_recipe_verify_cmd_auto_retries_and_self_heals(tmp_path: Path) -> None:
    (tmp_path / "val.py").write_text("X = 0\n", encoding="utf-8")

    recipe_yaml = """
name: self-heal-demo
description: Verifies automatic retry feedback when verify_cmd fails on first attempt.
steps:
  - id: fix_val
    mode: code
    max_retries: 2
    verify_cmd: "python -c \\"import val; assert val.X == 42, f'got {val.X}'\\""
    prompt: "Set X = 42 in val.py"
"""
    spec = parse_recipe_yaml(recipe_yaml)
    assert spec.steps[0].max_retries == 2

    class _FailOnceThenFixLLM:
        model = "recipe-retry-stub"

        def __init__(self) -> None:
            self.run_idx = 0
            self.seen_retry_feedback = False

        async def complete(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]],
            **kwargs: Any,
        ) -> LLMResponse:
            user_msgs = [str(m.get("content") or "") for m in messages if m.get("role") == "user"]
            latest_user = user_msgs[-1] if user_msgs else ""
            if "Verification command" in latest_user:
                self.seen_retry_feedback = True
            tool_msgs = [m for m in messages if m.get("role") == "tool"]

            # Attempt 1: leaves X = 0 so verify_cmd fails
            if not self.seen_retry_feedback:
                return LLMResponse(content="Attempt 1 done (forgot to edit).", prompt_tokens=30, completion_tokens=10, model=self.model)

            # Attempt 2: edits val.py to X = 42 so verify_cmd passes!
            if not tool_msgs:
                return LLMResponse(
                    content="Fixing val.py now.",
                    tool_calls=[
                        ToolCall(
                            id="tc_fix_val",
                            name="write_file",
                            arguments={"path": "val.py", "content": "X = 42\n"},
                        )
                    ],
                    prompt_tokens=40,
                    completion_tokens=15,
                    model=self.model,
                )
            return LLMResponse(content="Updated X = 42.", prompt_tokens=50, completion_tokens=10, model=self.model)

    llm = _FailOnceThenFixLLM()
    cfg = Settings(forge_provider="openai", forge_db_path=str(tmp_path / "rec_retry.db"))
    store = SessionStore(tmp_path / "rec_retry.db")
    res = await run_recipe(
        spec,
        params={},
        cfg=cfg,
        llm=llm,
        sandbox=LocalSandbox(tmp_path),
        store=store,
        auto_approve=True,
    )
    assert res.status == "completed"
    assert llm.seen_retry_feedback is True
    assert len(res.step_outcomes) == 1
    assert res.step_outcomes[0].attempts == 2
    assert res.step_outcomes[0].verify_exit_code == 0
    assert (tmp_path / "val.py").read_text(encoding="utf-8") == "X = 42\n"


@pytest.mark.asyncio
async def test_new_hard_tasks_bug15_and_bug16_clean_workspace_grading(tmp_path: Path) -> None:
    tasks = get_tasks(["bug-15-async-race-cache", "bug-16-js-workflow-state"])
    assert len(tasks) == 2

    for task in tasks:
        if task.category == "javascript" and not shutil.which("node"):
            pytest.skip("Node.js not available on host")
        ws = tmp_path / task.id
        ws.mkdir()
        for rel, content in task.files.items():
            p = ws / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

        # Buggy starter MUST fail clean-workspace grading
        bad = await grade_submission(task, ws.resolve(), "local", "unused")
        assert bad.exit_code != 0, f"{task.id} buggy starter unexpectedly passed"

        # Reference edits MUST pass visible + hidden holdout tests
        for edit in task.reference_edits:
            p = ws / edit["path"]
            orig = p.read_text(encoding="utf-8")
            assert edit["old_text"] in orig, f"Reference edit old_text not found in {task.id}/{edit['path']}"
            p.write_text(orig.replace(edit["old_text"], edit["new_text"], 1), encoding="utf-8")

        good = await grade_submission(task, ws.resolve(), "local", "unused")
        assert good.exit_code == 0, f"{task.id} reference fix failed:\n{good.stdout}\n{good.stderr}"
