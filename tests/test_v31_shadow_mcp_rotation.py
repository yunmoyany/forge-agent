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
    assert len(all_py_ids) == 15

    seen_cycle_1: list[str] = []
    # Batches of 4 + 4 + 7 must visit all 15 Python tasks with ZERO repeats!
    for idx, cnt in enumerate((4, 4, 7)):
        batch = select_rotating_tasks(count=cnt, state_path=state_file, language="python", seed=100 + idx)
        assert len(batch) == cnt
        seen_cycle_1.extend(t.id for t in batch)

    assert len(seen_cycle_1) == 15
    assert set(seen_cycle_1) == all_py_ids

    # Next batch starts a fresh cycle cleanly
    next_batch = select_rotating_tasks(count=2, state_path=state_file, language="python", seed=200)
    assert len(next_batch) == 2

    # JS pool rotates across all 3 JS tasks without repeating
    js_seen = [
        select_rotating_tasks(count=1, state_path=state_file, language="js", seed=i)[0].id
        for i in range(3)
    ]
    assert set(js_seen) == {
        "bug-13-js-rate-window",
        "bug-14-js-query-parser",
        "bug-16-js-workflow-state",
    }


@pytest.mark.asyncio
async def test_shadow_git_restore_rejects_non_hex_or_option_injection_sha(tmp_path: Path) -> None:
    ok1, msg1 = await restore_workspace_snapshot(tmp_path, "--upload-pack=calc")
    assert ok1 is False and "Invalid snapshot SHA" in msg1

    ok2, msg2 = await restore_workspace_snapshot(tmp_path, "not-a-sha!")
    assert ok2 is False and "Invalid snapshot SHA" in msg2


def test_cli_eval_rotate_help() -> None:
    import re

    runner = CliRunner()
    res = runner.invoke(cli_app, ["eval", "rotate", "--help"], env={"NO_COLOR": "1", "TERM": "dumb"})
    assert res.exit_code == 0
    plain = re.sub(r"\x1b\[[0-9;]*m", "", res.output)
    assert "rotate" in plain.lower()
    assert "--count" in plain
    assert "--language" in plain
