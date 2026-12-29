"""Local workspace-confined subprocess sandbox."""

from __future__ import annotations

import asyncio
import codecs
import ctypes
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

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
        "FORGE_AUTH_TOKEN",
        "FORGE_RUNNER_TOKEN",
        "OPENAI_API_KEY",
        "FORGE_FALLBACK_API_KEY",
        "ANTHROPIC_API_KEY",
        "DEEPSEEK_API_KEY",
        "DASHSCOPE_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENROUTER_API_KEY",
        "MOONSHOT_API_KEY",
        "ZHIPU_API_KEY",
        "ARK_API_KEY",
        "SILICONFLOW_API_KEY",
        "GROQ_API_KEY",
        "TOGETHER_API_KEY",
        "FIREWORKS_API_KEY",
    }
)
# Generic secret-bearing suffix/substring rules catch provider, cloud, CI, and host-agent tokens
# (e.g. AWS_SECRET_ACCESS_KEY, GITHUB_TOKEN, EDITOR_SDK_TOKEN, WORKBUDDY_*_TOKEN) not in the fixed list.
_SECRET_ENV_SUFFIXES = (
    "_API_KEY", "_APIKEY", "_AUTH_TOKEN", "_TOKEN", "_SECRET", "_SECRET_KEY",
    "_PRIVATE_KEY", "_PASSWORD", "_PASSWD", "_CREDENTIALS", "_CREDENTIAL",
)
_SECRET_ENV_SUBSTRINGS = ("_API_KEY", "_SECRET", "ACCESS_KEY_SECRET", "PRIVATE_KEY")


def _is_secret_env_key(key: str) -> bool:
    k = key.upper()
    return (
        k in _SCRUBBED_ENV_KEYS
        or k.endswith(_SECRET_ENV_SUFFIXES)
        or any(part in k for part in _SECRET_ENV_SUBSTRINGS)
    )


def build_scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return host environment with all secret-like variables removed (plus optional explicit overrides)."""
    is_win = sys.platform == "win32"
    env = {k: v for k, v in os.environ.items() if not _is_secret_env_key(k)}
    if extra:
        if is_win:
            existing_ci = {k.upper(): k for k in env}
            for k, v in extra.items():
                ks, vs = str(k), str(v)
                old_k = existing_ci.get(ks.upper())
                if old_k is not None and old_k != ks:
                    env.pop(old_k, None)
                env[ks] = vs
                existing_ci[ks.upper()] = ks
        else:
            env.update({str(k): str(v) for k, v in extra.items()})

    # Normalize GIT_CONFIG_* and GIT_PAGER keys case-insensitively on Windows, compact only valid
    # contiguous existing GIT_CONFIG_KEY_i/VALUE_i pairs (stripping existing core.fsmonitor/core.pager),
    # fall back to 0 on invalid/gapped counts, then append core.fsmonitor=false & core.pager=cat.
    git_cfg_entries: dict[str, str] = {}
    for k in list(env.keys()):
        ku = k.upper() if is_win else k
        if (
            ku == "GIT_CONFIG_COUNT"
            or ku == "GIT_PAGER"
            or ku.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
        ):
            git_cfg_entries[ku] = env.pop(k)

    preserved_pairs: list[tuple[str, str]] = []
    raw_count = git_cfg_entries.get("GIT_CONFIG_COUNT", "")
    parsed_count = 0
    if raw_count:
        try:
            c_val = int(raw_count)
            if 0 < c_val <= 1024:
                parsed_count = c_val
        except ValueError:
            parsed_count = 0

    if parsed_count > 0:
        valid_pairs: list[tuple[str, str]] = []
        contiguous_ok = True
        for idx in range(parsed_count):
            k_name = f"GIT_CONFIG_KEY_{idx}"
            v_name = f"GIT_CONFIG_VALUE_{idx}"
            if k_name not in git_cfg_entries or v_name not in git_cfg_entries:
                contiguous_ok = False
                break
            cfg_key = git_cfg_entries[k_name].strip()
            if not cfg_key:
                contiguous_ok = False
                break
            valid_pairs.append((cfg_key, git_cfg_entries[v_name]))
        if contiguous_ok:
            for cfg_key, cfg_val in valid_pairs:
                if cfg_key.lower() in {"core.fsmonitor", "core.pager"}:
                    continue
                preserved_pairs.append((cfg_key, cfg_val))

    final_pairs = preserved_pairs + [("core.fsmonitor", "false"), ("core.pager", "cat")]
    for idx, (cfg_key, cfg_val) in enumerate(final_pairs):
        env[f"GIT_CONFIG_KEY_{idx}"] = cfg_key
        env[f"GIT_CONFIG_VALUE_{idx}"] = cfg_val
    env["GIT_CONFIG_COUNT"] = str(len(final_pairs))
    env["GIT_PAGER"] = "cat"
    return env


class _WindowsProcessJob:
    """Lightweight Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) to reap grandchild trees reliably."""

    def __init__(self) -> None:
        self._handle: int | None = None
        if sys.platform != "win32":
            return
        try:
            k32 = ctypes.windll.kernel32
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
            k32.CreateJobObjectW.restype = ctypes.c_void_p
            k32.SetInformationJobObject.argtypes = [
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.c_uint32,
            ]
            k32.SetInformationJobObject.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int

            h_job = k32.CreateJobObjectW(None, None)
            if not h_job:
                return

            class _BasicLimit(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", ctypes.c_uint32),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", ctypes.c_uint32),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", ctypes.c_uint32),
                    ("SchedulingClass", ctypes.c_uint32),
                ]

            class _IOCounters(ctypes.Structure):
                _fields_ = [
                    ("ReadOperationCount", ctypes.c_uint64),
                    ("WriteOperationCount", ctypes.c_uint64),
                    ("OtherOperationCount", ctypes.c_uint64),
                    ("ReadTransferCount", ctypes.c_uint64),
                    ("WriteTransferCount", ctypes.c_uint64),
                    ("OtherTransferCount", ctypes.c_uint64),
                ]

            class _ExtendedLimit(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", _BasicLimit),
                    ("IoInfo", _IOCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            info = _ExtendedLimit()
            info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = k32.SetInformationJobObject(
                h_job, 9, ctypes.byref(info), ctypes.sizeof(info)
            )
            if ok:
                self._handle = int(h_job)
            else:
                k32.CloseHandle(h_job)
        except Exception:
            self._handle = None

    def assign_pid(self, pid: int | None) -> bool:
        if not self._handle or not pid or sys.platform != "win32":
            return False
        h_proc = None
        try:
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            k32.AssignProcessToJobObject.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            # PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
            h_proc = k32.OpenProcess(0x0101, 0, int(pid))
            if not h_proc:
                return False
            return bool(k32.AssignProcessToJobObject(ctypes.c_void_p(self._handle), h_proc))
        except Exception:
            return False
        finally:
            if h_proc:
                try:
                    ctypes.windll.kernel32.CloseHandle(h_proc)
                except Exception:
                    pass

    def close(self) -> None:
        handle = self._handle
        self._handle = None
        if handle and sys.platform == "win32":
            try:
                k32 = ctypes.windll.kernel32
                k32.CloseHandle.argtypes = [ctypes.c_void_p]
                k32.CloseHandle.restype = ctypes.c_int
                k32.CloseHandle(ctypes.c_void_p(handle))
            except Exception:
                pass


def attach_windows_process_job(pid: int | None) -> _WindowsProcessJob | None:
    """Create and attach a kill-on-close Windows Job Object to `pid` (no-op on non-Windows)."""
    if sys.platform != "win32" or not pid:
        return None
    job = _WindowsProcessJob()
    if job.assign_pid(pid):
        return job
    job.close()
    return None


async def kill_process_tree(
    proc: asyncio.subprocess.Process,
    *,
    job: Any = None,
) -> None:
    """Terminate a subprocess and its entire child/grandchild process tree across Windows and POSIX.

    Even when the top-level shell already exited (`proc.returncode is not None`), still terminates
    orphaned grandchildren via POSIX `killpg` or Windows Job Object close.
    """
    if job is not None:
        try:
            job.close()
        except Exception:
            pass

    pid = proc.pid
    if pid is not None:
        if sys.platform == "win32":
            if proc.returncode is None:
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
            # Always kill the entire process group (pid == pgid under start_new_session=True)
            # even if the parent shell already exited, so orphaned grandchildren are reaped.
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
    if proc.returncode is None:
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
        env = build_scrubbed_env()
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
        win_job = attach_windows_process_job(proc.pid)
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
            await kill_process_tree(proc, job=win_job)
            raise
        except asyncio.TimeoutError:
            await kill_process_tree(proc, job=win_job)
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
            # Always reap any orphaned grandchild processes when the foreground command finishes
            if win_job is not None:
                win_job.close()
            elif sys.platform != "win32" and proc.pid is not None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
