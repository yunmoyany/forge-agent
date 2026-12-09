"""Background Terminal Process Manager (Claude Code / Gemini CLI pattern).

Allows the agent to start long-running background commands (dev servers, watchers,
builds) via `run_bash(background=True)`, inspect incremental logs via `process_output`,
and terminate processes via `process_kill`, with automatic cleanup when a run ends.
"""

from __future__ import annotations

import asyncio
import os
import sys
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ManagedProcess:
    id: str
    run_id: str
    command: str
    cwd: Path
    proc: asyncio.subprocess.Process
    started_at: float = field(default_factory=time.monotonic)
    lines: deque[str] = field(default_factory=lambda: deque(maxlen=400))
    _reader_tasks: list[asyncio.Task[None]] = field(default_factory=list)

    @property
    def running(self) -> bool:
        return self.proc.returncode is None

    def status_summary(self) -> dict[str, Any]:
        return {
            "process_id": self.id,
            "pid": self.proc.pid,
            "command": self.command,
            "running": self.running,
            "exit_code": self.proc.returncode,
            "uptime_sec": round(time.monotonic() - self.started_at, 1),
            "buffered_lines": len(self.lines),
        }


class BackgroundProcessManager:
    """Tracks run-scoped background subprocesses with ring-buffered output and safe teardown."""

    def __init__(self, max_concurrent: int = 6) -> None:
        self.max_concurrent = max_concurrent
        self._procs: dict[str, ManagedProcess] = {}

    @staticmethod
    def _build_env() -> dict[str, str]:
        env = os.environ.copy()
        venv_bin = str(Path(sys.executable).parent)
        path_key = next((k for k in env if k.lower() == "path"), "PATH")
        current_path = env.get(path_key, "")
        path_parts = [p for p in current_path.split(os.pathsep) if p]
        if not path_parts or os.path.normcase(path_parts[0]) != os.path.normcase(venv_bin):
            env[path_key] = f"{venv_bin}{os.pathsep}{current_path}" if current_path else venv_bin
        env["PYTHONUTF8"] = "1"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        return env

    async def start(
        self,
        *,
        command: str,
        cwd: Path,
        run_id: str = "",
        initial_wait_sec: float = 0.25,
    ) -> ManagedProcess:
        active = [p for p in self._procs.values() if p.running]
        if len(active) >= self.max_concurrent:
            raise RuntimeError(
                f"Background process limit reached ({self.max_concurrent}). Kill an existing process first."
            )
        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=str(cwd.resolve()),
            env=self._build_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        proc_id = f"bg_{uuid.uuid4().hex[:8]}"
        mp = ManagedProcess(id=proc_id, run_id=run_id, command=command, cwd=cwd.resolve(), proc=proc)

        async def _pump(stream: asyncio.StreamReader | None, prefix: str = "") -> None:
            if stream is None:
                return
            try:
                while True:
                    raw = await stream.readline()
                    if not raw:
                        break
                    text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    mp.lines.append(f"{prefix}{text}")
            except asyncio.CancelledError:
                pass

        mp._reader_tasks = [
            asyncio.create_task(_pump(proc.stdout)),
            asyncio.create_task(_pump(proc.stderr, "[stderr] ")),
        ]
        self._procs[proc_id] = mp
        if initial_wait_sec > 0:
            await asyncio.sleep(initial_wait_sec)
        return mp

    def get(self, process_id: str) -> ManagedProcess | None:
        return self._procs.get(process_id)

    def read_output(self, process_id: str, tail_lines: int = 60) -> tuple[ManagedProcess | None, str]:
        mp = self._procs.get(process_id)
        if mp is None:
            return None, ""
        n = max(1, min(200, int(tail_lines)))
        tail = list(mp.lines)[-n:]
        return mp, "\n".join(tail)

    async def kill(self, process_id: str) -> bool:
        mp = self._procs.get(process_id)
        if mp is None:
            return False
        if mp.running:
            try:
                mp.proc.terminate()
                try:
                    await asyncio.wait_for(mp.proc.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    mp.proc.kill()
                    await mp.proc.wait()
            except ProcessLookupError:
                pass
        for t in mp._reader_tasks:
            if not t.done():
                t.cancel()
        if mp._reader_tasks:
            await asyncio.gather(*mp._reader_tasks, return_exceptions=True)
        transport = getattr(mp.proc, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        return True

    async def cleanup_run(self, run_id: str) -> int:
        """Terminate and remove all background processes spawned by `run_id`."""
        targets = [pid for pid, mp in self._procs.items() if mp.run_id == run_id]
        for pid in targets:
            await self.kill(pid)
            self._procs.pop(pid, None)
        return len(targets)

    async def kill_all(self) -> int:
        targets = list(self._procs.keys())
        for pid in targets:
            await self.kill(pid)
            self._procs.pop(pid, None)
        return len(targets)


# Shared process manager instance for built-in tools & AgentHarness cleanup
_GLOBAL_PROCESS_MANAGER = BackgroundProcessManager()


def get_process_manager() -> BackgroundProcessManager:
    return _GLOBAL_PROCESS_MANAGER
