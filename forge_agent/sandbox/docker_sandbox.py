"""Docker container sandbox with network isolation and resource quotas."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from forge_agent.sandbox.base import CommandResult, OutputCallback


class DockerSandbox:
    """Executes shell commands inside an ephemeral, network-isolated Docker container."""

    mode: str = "docker"

    def __init__(
        self,
        workspace_root: str | Path,
        image: str = "python:3.12-slim",
        memory_limit: str = "512m",
        cpu_limit: str = "1",
        pids_limit: int = 128,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.image = image
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit

    def build_docker_args(self, command: str) -> list[str]:
        """Build hardened, least-privilege Docker invocation flags."""
        return [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            f"--pids-limit={self.pids_limit}",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-v",
            f"{self.workspace_root}:/workspace",
            "-w",
            "/workspace",
            self.image,
            "sh",
            "-c",
            command,
        ]

    async def run_command(
        self,
        command: str,
        timeout: int = 60,
        on_output: OutputCallback | None = None,
    ) -> CommandResult:
        start = time.perf_counter()
        docker_args = self.build_docker_args(command)
        try:
            proc = await asyncio.create_subprocess_exec(
                *docker_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return CommandResult(
                exit_code=127,
                stdout="",
                stderr="Docker CLI not found. Switch sandbox_mode to 'local' or install Docker.",
                timed_out=False,
                duration_ms=int((time.perf_counter() - start) * 1000),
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
                stdout="",
                stderr=f"Docker command timed out after {timeout}s.",
                timed_out=True,
                duration_ms=duration_ms,
            )
