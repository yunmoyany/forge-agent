"""ForgeAgent v0.31.0 tests:
- Non-repeating full-pool rotating task selector (`select_rotating_tasks`)
- Shadow Git SHA option-injection guard & expanded secret/build excludes
- `forge eval rotate --help` CLI surface
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from forge_agent.cli import app as cli_app
from forge_agent.core.shadow_git import restore_workspace_snapshot
from forge_agent.eval.tasks import BENCHMARK_TASKS, select_rotating_tasks


def test_select_rotating_tasks_cycles_full_pool_without_repeats(tmp_path: Path) -> None:
    state_file = tmp_path / "rot.json"
    all_py_ids = {t.id for t in BENCHMARK_TASKS if t.category != "javascript"}
    assert len(all_py_ids) == 12

    seen_cycle_1: list[str] = []
    # 4 batches of 3 must visit all 12 Python tasks with ZERO repeats!
    for i in range(4):
        batch = select_rotating_tasks(count=3, state_path=state_file, language="python", seed=100 + i)
        assert len(batch) == 3
        seen_cycle_1.extend(t.id for t in batch)

    assert len(seen_cycle_1) == 12
    assert set(seen_cycle_1) == all_py_ids

    # Next batch starts a fresh cycle cleanly
    next_batch = select_rotating_tasks(count=2, state_path=state_file, language="python", seed=200)
    assert len(next_batch) == 2

    # JS pool rotates between both JS tasks without repeating
    js1 = select_rotating_tasks(count=1, state_path=state_file, language="js", seed=1)
    js2 = select_rotating_tasks(count=1, state_path=state_file, language="js", seed=2)
    assert {js1[0].id, js2[0].id} == {"bug-13-js-rate-window", "bug-14-js-query-parser"}


@pytest.mark.asyncio
async def test_shadow_git_restore_rejects_non_hex_or_option_injection_sha(tmp_path: Path) -> None:
    ok1, msg1 = await restore_workspace_snapshot(tmp_path, "--upload-pack=calc")
    assert ok1 is False and "Invalid snapshot SHA" in msg1

    ok2, msg2 = await restore_workspace_snapshot(tmp_path, "not-a-sha!")
    assert ok2 is False and "Invalid snapshot SHA" in msg2


def test_cli_eval_rotate_help() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["eval", "rotate", "--help"])
    assert res.exit_code == 0
    assert "rotate" in res.output.lower()
    assert "--count" in res.output
    assert "--language" in res.output
