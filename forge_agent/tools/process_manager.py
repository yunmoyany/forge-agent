"""Background Terminal Process Manager (Claude Code / Gemini CLI pattern).

Allows the agent to start long-running background commands (dev servers, watchers,
builds) via `run_bash(background=True)`, inspect incremental logs via `process_output`,
and terminate processes via `process_kill`, with automatic cleanup when a run ends.
"""

from __future__ import annotations

import asyncio
import codecs
import os
import subprocess
import sys
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forge_agent.sandbox.local import LocalSandbox, attach_windows_process_job, kill_process_tree


@dataclass
class ManagedProcess:
    id: str
    run_id: str
    command: str
    cwd: Path
    proc: asyncio.subprocess.Process
    started_at: float = field(default_factory=time.monotonic)
    lines: deque[str] = field(default_factory=lambda: deque(maxlen=4000))
    total_lines: int = 0
    _reader_tasks: list[asyncio.Task[None]] = field(default_factory=list)
    _job: Any = None

    def append_line(self, line: str) -> None:
        from forge_agent.core.redaction import redact_text

        self.lines.append(redact_text(line)[:4000])
        self.total_lines += 1

    @property
    def running(self) -> bool:
        return self.proc.returncode is None

    def status_summary(self) -> dict[str, Any]:
        return {
            "process_id": self.id,
            "pid": self.proc.pid,
            "command": self.command[:240],
            "running": self.running,
            "exit_code": self.proc.returncode,
            "uptime_sec": round(time.monotonic() - self.started_at, 1),
            "buffered_lines": len(self.lines),
            "total_lines": self.total_lines,
        }


class BackgroundProcessManager:
    """Tracks run-scoped background subprocesses with ring-buffered output and safe teardown."""

    def __init__(self, max_concurrent: int = 6) -> None:
        self.max_concurrent = max_concurrent
        self._procs: dict[str, ManagedProcess] = {}

    @staticmethod
    def _build_env() -> dict[str, str]:
        return LocalSandbox._build_safe_env()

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
        popen_kwargs: dict[str, object] = {}
        if sys.platform != "win32":
            popen_kwargs["start_new_session"] = True
        else:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=str(cwd.resolve()),
            env=self._build_env(),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **popen_kwargs,  # type: ignore[arg-type]
        )
        win_job = attach_windows_process_job(proc.pid)
        proc_id = f"bg_{uuid.uuid4().hex[:8]}"
        mp = ManagedProcess(
            id=proc_id,
            run_id=run_id,
            command=command,
            cwd=cwd.resolve(),
            proc=proc,
            _job=win_job,
        )

        async def _pump(stream: asyncio.StreamReader | None, prefix: str = "") -> None:
            if stream is None:
                return
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            pending = ""
            try:
                while True:
                    raw = await stream.read(8192)
                    if not raw:
                        break
                    text = pending + decoder.decode(raw, final=False)
                    lines = text.splitlines()
                    if text.endswith(("\n", "\r")):
                        pending = ""
                    elif lines:
                        pending = lines.pop()
                    for ln in lines:
                        mp.append_line(f"{prefix}{ln}")
                    if len(pending) >= 4096:
                        mp.append_line(f"{prefix}{pending}")
                        pending = ""
                tail = pending + decoder.decode(b"", final=True)
                if tail:
                    for ln in tail.splitlines():
                        mp.append_line(f"{prefix}{ln}")
            except asyncio.CancelledError:
                pass
            finally:
                # Reap dead transport once process exits naturally so Windows ProactorEventLoop does not leak pipes
                if proc.returncode is not None and all(
                    t.done() or t is asyncio.current_task() for t in mp._reader_tasks
                ):
                    tr = getattr(proc, "_transport", None)
                    if tr is not None:
                        try:
                            tr.close()
                        except Exception:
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

    def read_output_window(
        self,
        process_id: str,
        tail_lines: int = 100,
        *,
        since_line: int | None = None,
    ) -> tuple[ManagedProcess | None, str, int, int]:
        """Return `(mp, text, actual_next_line, dropped_lines)` without skipping unread output."""
        mp = self._procs.get(process_id)
        if mp is None:
            return None, "", 0, 0
        buf = list(mp.lines)
        buf_start_idx = max(0, mp.total_lines - len(buf))
        if since_line is not None and since_line >= 0:
            dropped = max(0, buf_start_idx - since_line)
            offset = max(0, since_line - buf_start_idx)
            max_slice = max(1, min(1000, int(tail_lines))) if tail_lines else 1000
            sliced = buf[offset : offset + max_slice]
            actual_next_line = buf_start_idx + offset + len(sliced)
            return mp, "\n".join(sliced), actual_next_line, dropped
        n = max(1, min(1000, int(tail_lines)))
        tail = buf[-n:]
        return mp, "\n".join(tail), mp.total_lines, 0

    def read_output(
        self,
        process_id: str,
        tail_lines: int = 100,
        *,
        since_line: int | None = None,
    ) -> tuple[ManagedProcess | None, str]:
        mp, text, _, _ = self.read_output_window(process_id, tail_lines=tail_lines, since_line=since_line)
        return mp, text

    def list_processes(self, *, run_id: str = "") -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for mp in self._procs.values():
            if run_id and mp.run_id and mp.run_id != run_id:
                continue
            out.append(mp.status_summary())
        return out

    async def kill(self, process_id: str) -> bool:
        mp = self._procs.get(process_id)
        if mp is None:
            return False
        await kill_process_tree(mp.proc, job=mp._job)
        mp._job = None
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
