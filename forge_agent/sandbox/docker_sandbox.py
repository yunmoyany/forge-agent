"""Docker container sandbox with network isolation, resource quotas, and optional warm session container reuse."""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from pathlib import Path

from forge_agent.sandbox.base import CommandResult, OutputCallback

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_.-]+")


def _close_proc_transport(proc: asyncio.subprocess.Process | None) -> None:
    """Close Windows ProactorEventLoop subprocess pipe transport cleanly to avoid ResourceWarning."""
    if proc is None:
        return
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:
            pass


class DockerSandbox:
    """Executes shell commands inside a hardened, network-isolated Docker container.

    Supports two execution lifecycles:
    - `persistent=False` (ephemeral): each command runs inside `docker run --rm ...`.
    - `persistent=True` (warm session container): starts one least-privilege background container
      per session (`docker run -d --rm ... sleep infinity`) and reuses it via `docker exec` so
      virtual environments, caches, and build artifacts persist across commands with sub-second latency.
    """

    mode: str = "docker"

    def __init__(
        self,
        workspace_root: str | Path,
        image: str = "python:3.12-slim",
        memory_limit: str = "512m",
        cpu_limit: str = "1",
        pids_limit: int = 128,
        *,
        persistent: bool = False,
        session_id: str | None = None,
        idle_timeout_sec: int = 900,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.image = image
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self.pids_limit = pids_limit
        self.persistent = persistent
        self.session_id = session_id
        self.idle_timeout_sec = max(30, int(idle_timeout_sec))

        raw_tag = _SAFE_NAME_RE.sub("-", (session_id or uuid.uuid4().hex[:10])).strip("-") or "default"
        self.container_name = f"forge-sb-{raw_tag[:40]}"
        self._started: bool = False
        self._start_lock = asyncio.Lock()
        self.last_used_at: float = time.monotonic()

    @property
    def is_running(self) -> bool:
        return self._started

    def _security_flags(self) -> list[str]:
        return [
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
        ]

    def build_docker_args(self, command: str, *, container_name: str | None = None) -> list[str]:
        """Build hardened, least-privilege ephemeral `docker run` invocation flags."""
        args = ["docker", "run"]
        if container_name:
            args.extend(["--name", container_name])
        args.extend(
            [
                *self._security_flags(),
                self.image,
                "sh",
                "-c",
                command,
            ]
        )
        return args

    def build_start_args(self) -> list[str]:
        """Build hardened `docker run -d` args to launch a warm session container."""
        return [
            "docker",
            "run",
            "-d",
            "--name",
            self.container_name,
            *self._security_flags(),
            self.image,
            "sh",
            "-c",
            "while true; do sleep 3600; done",
        ]

    def build_exec_args(self, command: str) -> list[str]:
        """Build `docker exec` args against the warm session container."""
        return [
            "docker",
            "exec",
            "-w",
            "/workspace",
            self.container_name,
            "sh",
            "-c",
            command,
        ]

    async def ensure_started(self) -> CommandResult | None:
        """Lazily start the warm persistent container. Returns error CommandResult on failure, else None."""
        if not self.persistent:
            return None
        async with self._start_lock:
            if self._started:
                return None
            t0 = time.perf_counter()
            args = self.build_start_args()
            try:
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
            except FileNotFoundError:
                return CommandResult(
                    exit_code=127,
                    stdout="",
                    stderr="Docker CLI not found. Switch sandbox_mode to 'local' or install Docker.",
                    timed_out=False,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                )
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                try:
                    proc.kill()
                    await asyncio.wait_for(proc.communicate(), timeout=2.0)
                except Exception:
                    pass
                raise
            finally:
                _close_proc_transport(proc)
            if proc.returncode != 0:
                return CommandResult(
                    exit_code=proc.returncode if proc.returncode is not None else 1,
                    stdout=stdout_b.decode("utf-8", errors="replace"),
                    stderr=stderr_b.decode("utf-8", errors="replace")
                    or f"Failed to start warm Docker container '{self.container_name}'.",
                    timed_out=False,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                )
            self._started = True
            self.last_used_at = time.monotonic()
            return None

    async def close(self) -> None:
        """Stop and remove the warm session container if running."""
        if not self._started:
            return
        self._started = False
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker",
                "rm",
                "-f",
                self.container_name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=10.0)
        except Exception:
            pass
        finally:
            _close_proc_transport(proc)

    async def run_command(
        self,
        command: str,
        timeout: int = 60,
        on_output: OutputCallback | None = None,
    ) -> CommandResult:
        start = time.perf_counter()
        self.last_used_at = time.monotonic()

        ephemeral_name: str | None = None
        if self.persistent:
            start_err = await self.ensure_started()
            if start_err is not None:
                return start_err
            docker_args = self.build_exec_args(command)
        else:
            ephemeral_name = f"forge-eph-{uuid.uuid4().hex[:10]}"
            docker_args = self.build_docker_args(command, container_name=ephemeral_name)

        async def _rm_ephemeral() -> None:
            if not ephemeral_name:
                return
            rm_proc = None
            try:
                rm_proc = await asyncio.create_subprocess_exec(
                    "docker", "rm", "-f", ephemeral_name,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(rm_proc.wait(), timeout=5.0)
            except Exception:
                pass
            finally:
                _close_proc_transport(rm_proc)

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
            """Chunked stream reader immune to asyncio's 64 KiB readline() ValueError limit."""
            if stream is None:
                return
            pending = ""
            while True:
                raw = await stream.read(8192)
                if not raw:
                    break
                text = pending + raw.decode("utf-8", errors="replace")
                if "\n" in text:
                    parts = text.splitlines(keepends=True)
                    pending = parts.pop() if (parts and not parts[-1].endswith("\n")) else ""
                    for seg in parts:
                        bucket.append(seg)
                        if on_output is not None:
                            await on_output(seg)
                elif len(text) >= 4096:
                    bucket.append(text)
                    if on_output is not None:
                        await on_output(text)
                    pending = ""
                else:
                    pending = text
            if pending:
                bucket.append(pending)
                if on_output is not None:
                    await on_output(pending)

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
            self.last_used_at = time.monotonic()
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=proc.returncode if proc.returncode is not None else -1,
                stdout=stdout_str,
                stderr=stderr_str,
                timed_out=False,
                duration_ms=duration_ms,
            )
        except asyncio.CancelledError:
            try:
                proc.kill()
                await asyncio.wait_for(proc.communicate(), timeout=2.0)
            except Exception:
                pass
            await _rm_ephemeral()
            raise
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await asyncio.wait_for(proc.communicate(), timeout=2.0)
            except Exception:
                pass
            await _rm_ephemeral()
            duration_ms = int((time.perf_counter() - start) * 1000)
            return CommandResult(
                exit_code=-1,
                stdout="".join(stdout_chunks),
                stderr=f"Docker command timed out after {timeout}s.",
                timed_out=True,
                duration_ms=duration_ms,
            )
        finally:
            _close_proc_transport(proc)


class DockerSandboxPool:
    """Manages warm per-session DockerSandbox instances with idle timeout reclamation."""

    def __init__(self, idle_timeout_sec: int = 900) -> None:
        self.idle_timeout_sec = max(30, int(idle_timeout_sec))
        self._sandboxes: dict[str, DockerSandbox] = {}

    def get_or_create(
        self,
        session_id: str,
        workspace_root: str | Path,
        image: str = "python:3.12-slim",
    ) -> DockerSandbox:
        existing = self._sandboxes.get(session_id)
        resolved_ws = Path(workspace_root).resolve()
        if (
            existing is not None
            and existing.workspace_root == resolved_ws
            and existing.image == image
        ):
            existing.last_used_at = time.monotonic()
            return existing
        if existing is not None:
            # Schedule asynchronous teardown of replaced container & give new sandbox a non-colliding suffix
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(existing.close())
            except RuntimeError:
                pass
            sid_tag = f"{session_id}-{uuid.uuid4().hex[:6]}"
        else:
            sid_tag = session_id
        sb = DockerSandbox(
            workspace_root=resolved_ws,
            image=image,
            persistent=True,
            session_id=sid_tag,
            idle_timeout_sec=self.idle_timeout_sec,
        )
        self._sandboxes[session_id] = sb
        return sb

    async def release(self, session_id: str) -> bool:
        sb = self._sandboxes.pop(session_id, None)
        if sb is None:
            return False
        await sb.close()
        return True

    async def cleanup_idle(self, now: float | None = None) -> list[str]:
        ts = time.monotonic() if now is None else now
        reclaimed: list[str] = []
        for sid, sb in list(self._sandboxes.items()):
            if (ts - sb.last_used_at) >= sb.idle_timeout_sec:
                self._sandboxes.pop(sid, None)
                await sb.close()
                reclaimed.append(sid)
        return reclaimed

    async def close_all(self) -> None:
        for sid in list(self._sandboxes.keys()):
            await self.release(sid)

    def active_sessions(self) -> list[str]:
        return list(self._sandboxes.keys())
