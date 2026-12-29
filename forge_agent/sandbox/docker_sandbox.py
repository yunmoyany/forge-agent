"""Docker container sandbox with network isolation, resource quotas, and optional warm session container reuse."""

from __future__ import annotations

import asyncio
import codecs
import hashlib
import re
import time
import uuid
from pathlib import Path

from forge_agent.sandbox.base import CommandResult, OutputCallback

_SAFE_NAME_RE = re.compile(r"[^a-zA-Z0-9_.-]+")
_DOCKER_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
_DOCKER_MEM_LIMIT_RE = re.compile(r"^\d+(?:\.\d+)?[bkmg]?$", re.IGNORECASE)
_DOCKER_CPU_LIMIT_RE = re.compile(r"^\d+(?:\.\d+)?$")
_SANDBOX_LABEL = "forge.agent.sandbox"
_MAX_CAPTURE_BYTES = 4 * 1024 * 1024  # 4 MB per-stream hard capture cap


def validate_docker_image_ref(image: str) -> str:
    """Validate a Docker image reference so it can never be interpreted as a `docker run` flag."""
    clean = (image or "").strip()
    if not clean or clean.startswith("-") or not _DOCKER_IMAGE_REF_RE.fullmatch(clean):
        raise ValueError(f"Invalid Docker image reference: {image!r}")
    if "://" in clean or ".." in clean or clean.startswith("/") or clean.endswith("/"):
        raise ValueError(f"Invalid Docker image reference: {image!r}")
    return clean
_MAX_STREAM_CALLBACK_BYTES = 512 * 1024  # 512 KB per-command cap for live on_output callbacks
_STREAM_TRUNCATION_NOTICE = "\n... [stream truncated at 4MB cap] ..."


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
        self.image = validate_docker_image_ref(image)
        mem_clean = str(memory_limit or "").strip().lower()
        if not _DOCKER_MEM_LIMIT_RE.fullmatch(mem_clean) or float(re.sub(r"[a-z]", "", mem_clean) or 0) <= 0:
            raise ValueError(f"Invalid Docker memory_limit: {memory_limit!r}")
        cpu_clean = str(cpu_limit or "").strip()
        if not _DOCKER_CPU_LIMIT_RE.fullmatch(cpu_clean) or float(cpu_clean) <= 0:
            raise ValueError(f"Invalid Docker cpu_limit: {cpu_limit!r}")
        pids_val = int(pids_limit)
        if not (16 <= pids_val <= 262_144):
            raise ValueError(f"Invalid Docker pids_limit: {pids_limit!r}")
        self.memory_limit = mem_clean
        self.cpu_limit = cpu_clean
        self.pids_limit = pids_val
        self.persistent = persistent
        self.session_id = session_id
        self.idle_timeout_sec = max(30, int(idle_timeout_sec))

        raw_tag = _SAFE_NAME_RE.sub("-", (session_id or uuid.uuid4().hex[:10])).strip("-") or "default"
        if len(raw_tag) > 40:
            tag_hash = hashlib.sha1(raw_tag.encode("utf-8")).hexdigest()[:8]
            safe_tag = f"{raw_tag[:31].rstrip('-')}-{tag_hash}"
        else:
            safe_tag = raw_tag
        self.container_name = f"forge-sb-{safe_tag}"
        self._session_tag = safe_tag
        self._started: bool = False
        self._owns_container: bool = False
        self._start_lock = asyncio.Lock()
        self.last_used_at: float = time.monotonic()

    @property
    def is_running(self) -> bool:
        return self._started

    def _security_flags(self) -> list[str]:
        return [
            "--rm",
            "--init",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--stop-timeout=2",
            "--label",
            f"{_SANDBOX_LABEL}=true",
            "--label",
            f"forge.agent.session={self._session_tag}",
            f"--memory={self.memory_limit}",
            f"--cpus={self.cpu_limit}",
            f"--pids-limit={self.pids_limit}",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "GIT_CONFIG_COUNT=2",
            "-e",
            "GIT_CONFIG_KEY_0=core.fsmonitor",
            "-e",
            "GIT_CONFIG_VALUE_0=false",
            "-e",
            "GIT_CONFIG_KEY_1=core.pager",
            "-e",
            "GIT_CONFIG_VALUE_1=cat",
            "-e",
            "GIT_PAGER=cat",
            "-v",
            f"{self.workspace_root}:/workspace:rw",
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

    def build_exec_args(self, command: str, *, timeout: int | None = None) -> list[str]:
        """Build `docker exec` args against the warm session container.

        When `timeout` is provided, wraps execution with POSIX `timeout -k 5 <int_timeout>`
        inside the persistent container (passing `command` safely as `$1` with zero shell quoting)
        so runaway commands are actually terminated inside the container on timeout.
        """
        if timeout is not None:
            int_timeout = max(1, int(timeout))
            wrapper = (
                f'if command -v timeout >/dev/null 2>&1; then '
                f'timeout -k 5 {int_timeout} sh -c "$1"; '
                f'else sh -c "$1"; fi'
            )
            return [
                "docker",
                "exec",
                "-w",
                "/workspace",
                self.container_name,
                "sh",
                "-c",
                wrapper,
                "_",
                command,
            ]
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
            except OSError as exc:
                return CommandResult(
                    exit_code=1,
                    stdout="",
                    stderr=f"Failed to launch Docker CLI: {exc}",
                    timed_out=False,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                )
            started_cmd_ok = False
            try:
                stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=30.0)
                started_cmd_ok = proc.returncode == 0
            except (asyncio.TimeoutError, asyncio.CancelledError):
                try:
                    proc.kill()
                    await asyncio.wait_for(proc.communicate(), timeout=2.0)
                except Exception:
                    pass
                # Only clean up a container that is verifiably labelled as ours (never a pre-existing same-name container).
                await self._rm_verified_forge_container(self.container_name)
                raise
            finally:
                _close_proc_transport(proc)
            if proc.returncode != 0 or not started_cmd_ok:
                err_text = (
                    stderr_b.decode("utf-8", errors="replace")
                    or f"Failed to start warm Docker container '{self.container_name}'."
                )
                # Do NOT remove self.container_name here: `docker run` failed (e.g. name already in use by
                # another workload), so the existing container may belong to someone else.
                return CommandResult(
                    exit_code=proc.returncode if proc.returncode is not None else 1,
                    stdout=stdout_b.decode("utf-8", errors="replace"),
                    stderr=err_text,
                    timed_out=False,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                )
            self._started = True
            self._owns_container = True
            self.last_used_at = time.monotonic()
            return None

    @staticmethod
    async def _force_rm_container(name: str) -> None:
        if not name:
            return
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker",
                "rm",
                "-f",
                name,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=8.0)
        except Exception:
            pass
        finally:
            _close_proc_transport(proc)

    @staticmethod
    async def _rm_verified_forge_container(name: str) -> bool:
        """Remove a container ONLY if Docker inspect confirms our `forge.agent.sandbox=true` label."""
        if not name:
            return False
        inspect_proc = None
        try:
            inspect_proc = await asyncio.create_subprocess_exec(
                "docker", "inspect", "--format",
                f'{{{{index .Config.Labels "{_SANDBOX_LABEL}"}}}}', name,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            out_b, _ = await asyncio.wait_for(inspect_proc.communicate(), timeout=5.0)
            if inspect_proc.returncode != 0 or out_b.decode("utf-8", errors="replace").strip() != "true":
                return False
        except Exception:
            return False
        finally:
            _close_proc_transport(inspect_proc)
        await DockerSandbox._force_rm_container(name)
        return True

    async def close(self) -> None:
        """Stop and remove the warm session container whenever owned by this instance."""
        async with self._start_lock:
            if not self._started and not self._owns_container:
                return
            owned = self._owns_container
            self._started = False
            self._owns_container = False
            if owned:
                await self._force_rm_container(self.container_name)

    async def run_command(
        self,
        command: str,
        timeout: int = 60,
        on_output: OutputCallback | None = None,
        _retry_dead_container: bool = True,
    ) -> CommandResult:
        start = time.perf_counter()
        self.last_used_at = time.monotonic()

        ephemeral_name: str | None = None
        if self.persistent:
            start_err = await self.ensure_started()
            if start_err is not None:
                return start_err
            docker_args = self.build_exec_args(command, timeout=timeout)
            # Allow in-container `timeout -k 5 <timeout>` to terminate cleanly & report exit 124
            host_wait_timeout = max(1, int(timeout)) + 6
        else:
            ephemeral_name = f"forge-eph-{uuid.uuid4().hex[:10]}"
            docker_args = self.build_docker_args(command, container_name=ephemeral_name)
            host_wait_timeout = max(1, int(timeout))

        async def _rm_ephemeral() -> None:
            if ephemeral_name:
                await self._force_rm_container(ephemeral_name)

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
        streamed_bytes = 0

        async def _emit_callback(seg: str) -> None:
            nonlocal streamed_bytes
            if on_output is None or streamed_bytes >= _MAX_STREAM_CALLBACK_BYTES:
                return
            seg_bytes = len(seg.encode("utf-8", errors="replace"))
            remaining_cb = _MAX_STREAM_CALLBACK_BYTES - streamed_bytes
            if seg_bytes <= remaining_cb:
                streamed_bytes += seg_bytes
                await on_output(seg)
            else:
                clipped = (
                    seg.encode("utf-8", errors="replace")[:remaining_cb]
                    .decode("utf-8", errors="ignore")
                )
                streamed_bytes = _MAX_STREAM_CALLBACK_BYTES
                if clipped:
                    await on_output(clipped)

        async def _pump(stream: asyncio.StreamReader | None, bucket: list[str]) -> None:
            """Bounded chunked stream reader immune to 64 KiB readline() errors and OOM blowups."""
            if stream is None:
                return
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            pending = ""
            captured_bytes = 0
            truncated = False
            try:
                while True:
                    raw = await stream.read(8192)
                    if not raw:
                        break
                    if truncated:
                        # Keep draining pipe so child never deadlocks on full buffers
                        continue
                    remaining = _MAX_CAPTURE_BYTES - captured_bytes
                    if len(raw) > remaining:
                        raw_keep = raw[:remaining]
                        captured_bytes = _MAX_CAPTURE_BYTES
                        truncated = True
                    else:
                        raw_keep = raw
                        captured_bytes += len(raw_keep)
                    decoded = decoder.decode(raw_keep, final=truncated)
                    text = pending + decoded
                    if "\n" in text:
                        parts = text.splitlines(keepends=True)
                        pending = parts.pop() if (parts and not parts[-1].endswith("\n")) else ""
                        for seg in parts:
                            bucket.append(seg)
                            await _emit_callback(seg)
                    elif len(text) >= 4096:
                        bucket.append(text)
                        await _emit_callback(text)
                        pending = ""
                    else:
                        pending = text
                    if truncated:
                        if pending:
                            bucket.append(pending)
                            await _emit_callback(pending)
                            pending = ""
                        bucket.append(_STREAM_TRUNCATION_NOTICE)
                if not truncated:
                    tail = pending + decoder.decode(b"", final=True)
                    pending = ""
                    if tail:
                        bucket.append(tail)
                        await _emit_callback(tail)
            except asyncio.CancelledError:
                if not truncated:
                    tail = pending + decoder.decode(b"", final=True)
                    pending = ""
                    if tail:
                        bucket.append(tail)
                raise

        try:
            await asyncio.wait_for(
                asyncio.gather(
                    _pump(proc.stdout, stdout_chunks),
                    _pump(proc.stderr, stderr_chunks),
                    proc.wait(),
                ),
                timeout=host_wait_timeout,
            )
            stdout_str = "".join(stdout_chunks)
            stderr_str = "".join(stderr_chunks)
            self.last_used_at = time.monotonic()
            elapsed_sec = time.perf_counter() - start
            duration_ms = int(elapsed_sec * 1000)
            rc = proc.returncode if proc.returncode is not None else -1

            # Auto-recover on Docker daemon container-missing/stopped errors (Docker CLI exits 1 for
            # `No such container` / `Container ... is not running`, and 125/126/127 for CLI/daemon errors),
            # and clean up any stopped verified Forge container before restarting.
            if self.persistent and rc in (1, 125, 126, 127) and not stdout_str:
                err_low = stderr_str.strip().lower()
                is_daemon_dead = (
                    rc in (125, 126, 127)
                    and ("error response from daemon:" in err_low or "no such container" in err_low)
                ) or (
                    rc == 1
                    and err_low.startswith("error response from daemon:")
                    and ("no such container" in err_low or "is not running" in err_low)
                )
                if is_daemon_dead:
                    async with self._start_lock:
                        self._started = False
                        await self._rm_verified_forge_container(self.container_name)
                        self._owns_container = False
                    if _retry_dead_container:
                        return await self.run_command(
                            command,
                            timeout=timeout,
                            on_output=on_output,
                            _retry_dead_container=False,
                        )

            # In-container POSIX `timeout -k 5` exits with 124 (SIGTERM), 137 (SIGKILL after grace),
            # or 143 (busybox/shell SIGTERM) when timed out.
            in_container_timed_out = bool(
                self.persistent
                and rc in (124, 137, 143)
                and elapsed_sec >= max(0.0, float(timeout) - 1.5)
            )
            if in_container_timed_out:
                timeout_msg = f"Docker command timed out after {timeout}s."
                sep = "" if (not stderr_str or stderr_str.endswith("\n")) else "\n"
                stderr_str = f"{stderr_str}{sep}{timeout_msg}" if stderr_str else timeout_msg
                return CommandResult(
                    exit_code=rc,
                    stdout=stdout_str,
                    stderr=stderr_str,
                    timed_out=True,
                    duration_ms=duration_ms,
                )

            return CommandResult(
                exit_code=rc,
                stdout=stdout_str,
                stderr=stderr_str,
                timed_out=False,
                duration_ms=duration_ms,
            )
        except asyncio.CancelledError:
            try:
                proc.kill()
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass
            if self.persistent:
                # Recycle the warm container on cancellation so runaway processes inside do not leak forever
                await self.close()
            else:
                await _rm_ephemeral()
            raise
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except Exception:
                pass
            if self.persistent:
                await self.close()
            else:
                await _rm_ephemeral()
            duration_ms = int((time.perf_counter() - start) * 1000)
            partial_stderr = "".join(stderr_chunks)
            timeout_msg = f"Docker command timed out after {timeout}s."
            if partial_stderr:
                sep = "" if partial_stderr.endswith("\n") else "\n"
                stderr_out = f"{partial_stderr}{sep}{timeout_msg}"
            else:
                stderr_out = timeout_msg
            return CommandResult(
                exit_code=-1,
                stdout="".join(stdout_chunks),
                stderr=stderr_out,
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
        self._bg_close_tasks: set[asyncio.Task[None]] = set()

    def get_or_create(
        self,
        session_id: str,
        workspace_root: str | Path,
        image: str = "python:3.12-slim",
    ) -> DockerSandbox:
        existing = self._sandboxes.get(session_id)
        resolved_ws = Path(workspace_root).resolve()
        clean_image = validate_docker_image_ref(image)
        if (
            existing is not None
            and existing.workspace_root == resolved_ws
            and existing.image == clean_image
        ):
            existing.last_used_at = time.monotonic()
            return existing
        if existing is not None:
            # Schedule asynchronous teardown of replaced container & give new sandbox a non-colliding suffix
            # Track task strongly so it is never GC'd mid-flight and is awaited on close_all().
            try:
                loop = asyncio.get_running_loop()
                t = loop.create_task(existing.close())
                self._bg_close_tasks.add(t)
                t.add_done_callback(self._bg_close_tasks.discard)
            except RuntimeError:
                pass
            sid_tag = f"{session_id}-{uuid.uuid4().hex[:6]}"
        else:
            sid_tag = session_id
        sb = DockerSandbox(
            workspace_root=resolved_ws,
            image=clean_image,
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
        pending = list(self._bg_close_tasks)
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._bg_close_tasks.clear()

    def active_sessions(self) -> list[str]:
        return list(self._sandboxes.keys())
