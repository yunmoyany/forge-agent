"""Local workspace-confined subprocess sandbox."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

from forge_agent.sandbox.base import CommandResult


class LocalSandbox:
    """Runs commands locally inside a fixed workspace directory with timeout guards."""

    mode: str = "local"

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)

    async def run_command(self, command: str, timeout: int = 30) -> CommandResult:
        start = time.perf_counter()
        env = os.environ.copy()
        # Preserve the venv bin/Scripts dir WITHOUT resolving symlinks: on Linux `uv venv`,
        # `.venv/bin/python` symlinks to a base Python outside the venv that lacks pytest/deps!
        venv_bin = str(Path(sys.executable).parent)
        path_key = next((k for k in env if k.lower() == "path"), "PATH")
        current_path = env.get(path_key, "")
        path_parts = [p for p in current_path.split(os.pathsep) if p]
        if not path_parts or os.path.normcase(path_parts[0]) != os.path.normcase(venv_bin):
            env[path_key] = f"{venv_bin}{os.pathsep}{current_path}" if current_path else venv_bin
        env["PYTHONUTF8"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=str(self.workspace_root),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(), timeout=timeout
            )
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=proc.returncode if proc.returncode is not None else -1,
                stdout=stdout_b.decode("utf-8", errors="replace"),
                stderr=stderr_b.decode("utf-8", errors="replace"),
                timed_out=False,
                duration_ms=duration_ms,
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.communicate()
            except ProcessLookupError:
                pass
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=-1,
                stdout="",
                stderr=f"Command timed out after {timeout}s.",
                timed_out=True,
                duration_ms=duration_ms,
            )
