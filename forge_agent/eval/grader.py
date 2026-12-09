"""Stage a candidate's declared source files separately from the writable agent workspace."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from forge_agent.eval.tasks import BenchmarkTask
from forge_agent.sandbox import create_sandbox
from forge_agent.sandbox.base import CommandResult


async def grade_submission(
    task: BenchmarkTask, workspace: Path, sandbox_mode: str, docker_image: str
) -> CommandResult:
    # Create the grading workspace only after the agent finishes. Never clone its
    # tree: tests, pytest config, plugins and generated files are not submissions.
    ws_root = workspace.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="forge_grade_", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        for name, original in (task.files | task.hidden_tests).items():
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            if name not in task.editable_files:
                dest.write_text(original, encoding="utf-8")
                continue

            source = ws_root / name
            try:
                resolved = source.resolve(strict=True)
                if source.is_symlink() or not resolved.is_relative_to(ws_root) or not resolved.is_file():
                    raise ValueError("expected a regular, non-linked file inside workspace")
                # Also reject symlinks in any intermediate parent directory inside workspace
                rel_parts = Path(name).parts
                cur = ws_root
                for part in rel_parts:
                    cur = cur / part
                    if cur.is_symlink():
                        raise ValueError("expected a regular, non-linked path")
                shutil.copyfile(resolved, dest)
            except (OSError, RuntimeError, ValueError) as exc:
                return CommandResult(1, "", f"Invalid submission: {name}: {exc}")

        sandbox = create_sandbox(
            mode=sandbox_mode, workspace_root=str(root), docker_image=docker_image
        )
        return await sandbox.run_command(task.test_command, timeout=30)
