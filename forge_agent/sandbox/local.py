"""Local workspace-confined subprocess sandbox."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

from forge_agent.paths import is_frozen
from forge_agent.sandbox.base import CommandResult, OutputCallback


class LocalSandbox:
    """Runs commands locally inside a fixed workspace directory with timeout guards and live output streaming."""

    mode: str = "local"

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)

    async def run_command(
        self,
        command: str,
        timeout: int = 30,
        on_output: OutputCallback | None = None,
    ) -> CommandResult:
        start = time.perf_counter()
        env = os.environ.copy()
        # Preserve the venv bin/Scripts dir WITHOUT resolving symlinks: on Linux `uv venv`,
        # `.venv/bin/python` symlinks to a base Python outside the venv that lacks pytest/deps!
        # Skip in frozen sidecar binaries where `sys.executable` is the bundled app binary itself.
        if not is_frozen():
            venv_bin = str(Path(sys.executable).parent)
            path_key = next((k for k in env if k.lower() == "path"), "PATH")
            current_path = env.get(path_key, "")
            path_parts = [p for p in current_path.split(os.pathsep) if p]
            if not path_parts or os.path.normcase(path_parts[0]) != os.path.normcase(venv_bin):
                env[path_key] = f"{venv_bin}{os.pathsep}{current_path}" if current_path else venv_bin
        env["PYTHONUTF8"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUNBUFFERED"] = "1"

        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=str(self.workspace_root),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []

        async def _pump(stream: asyncio.StreamReader | None, bucket: list[str]) -> None:
            if stream is None:
                return
            while True:
                line_b = await stream.readline()
                if not line_b:
                    break
                text = line_b.decode("utf-8", errors="replace")
                bucket.append(text)
                if on_output is not None:
                    await on_output(text)

        try:
            if on_output is None:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
                stdout_str = stdout_b.decode("utf-8", errors="replace")
                stderr_str = stderr_b.decode("utf-8", errors="replace")
            else:
                await asyncio.wait_for(
                    asyncio.gather(
                        _pump(proc.stdout, stdout_chunks),
                        _pump(proc.stderr, stderr_chunks),
                        proc.wait(),
                    ),
                    timeout=timeout,
                )
                stdout_str = "".join(stdout_chunks)
                stderr_str = "".join(stderr_chunks)
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=proc.returncode if proc.returncode is not None else -1,
                stdout=stdout_str,
                stderr=stderr_str,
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
                stdout="".join(stdout_chunks),
                stderr=f"Command timed out after {timeout}s.",
                timed_out=True,
                duration_ms=duration_ms,
            )
        finally:
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
