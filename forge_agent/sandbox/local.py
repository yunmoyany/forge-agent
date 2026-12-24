"""Local workspace-confined subprocess sandbox."""

from __future__ import annotations

import asyncio
import codecs
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from forge_agent.paths import is_frozen
from forge_agent.sandbox.base import CommandResult, OutputCallback

_MAX_CAPTURE_BYTES = 4 * 1024 * 1024  # 4 MB per-stream hard capture cap
_MAX_STREAM_CALLBACK_BYTES = 512 * 1024  # 512 KB per-command cap for live on_output callbacks
_STREAM_TRUNCATION_NOTICE = "\n... [stream truncated at 4MB cap] ..."

# Host secret env vars scrubbed from child sandbox processes so shell commands cannot dump ForgeAgent secrets.
_SCRUBBED_ENV_KEYS = frozenset(
    {
        "FORGE_ENCRYPTION_KEY",
        "FORGE_API_TOKEN",
        "OPENAI_API_KEY",
        "FORGE_FALLBACK_API_KEY",
    }
)


async def kill_process_tree(proc: asyncio.subprocess.Process) -> None:
    """Terminate a subprocess and its entire child process tree across Windows and POSIX."""
    if proc.returncode is not None:
        return
    pid = proc.pid
    if pid is not None:
        if sys.platform == "win32":
            try:
                tk = await asyncio.create_subprocess_exec(
                    "taskkill",
                    "/F",
                    "/T",
                    "/PID",
                    str(pid),
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                try:
                    await asyncio.wait_for(tk.wait(), timeout=3.0)
                finally:
                    tr = getattr(tk, "_transport", None)
                    if tr is not None:
                        try:
                            tr.close()
                        except Exception:
                            pass
            except Exception:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
        else:
            try:
                os.killpg(os.getpgid(pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=2.5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


class LocalSandbox:
    """Runs commands locally inside a fixed workspace directory with timeout guards and live output streaming."""

    mode: str = "local"

    def __init__(self, workspace_root: str | Path) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _build_safe_env() -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k.upper() not in _SCRUBBED_ENV_KEYS}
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
        return env

    async def run_command(
        self,
        command: str,
        timeout: int = 30,
        on_output: OutputCallback | None = None,
    ) -> CommandResult:
        start = time.perf_counter()
        env = self._build_safe_env()
        popen_kwargs: dict[str, object] = {}
        if sys.platform != "win32":
            popen_kwargs["start_new_session"] = True
        else:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=str(self.workspace_root),
            env=env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **popen_kwargs,  # type: ignore[arg-type]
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
                        # Continue draining the pipe so the child never deadlocks on full buffers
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
                        if parts and not parts[-1].endswith("\n"):
                            pending = parts.pop()
                        else:
                            pending = ""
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
        except asyncio.CancelledError:
            await kill_process_tree(proc)
            raise
        except asyncio.TimeoutError:
            await kill_process_tree(proc)
            duration_ms = int((time.perf_counter() - start) * 1000)
            partial_stderr = "".join(stderr_chunks)
            timeout_msg = f"Command timed out after {timeout}s."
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
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
